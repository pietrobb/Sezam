"""A re-key batch refused for a copy left live below a deleted folder.

Review f474fc4 R18-H3 (deep case 5): another device deleted a folder while
this one re-keyed a subfolder or item of it, which the server keeps refusing
('parent folder is deleted', nothing live may hang below one, review d150605
#1). The refused copies and what is live below them go to the trash with
that folder. As any tombstone the re-key does not touch, they stay on the key
they had before it, leave the batch and go out after it as ordinary deletes.
A device that holds only the folder's newest key (another device of the
account, a fresh one, an admin back in its role) still opens and restores
them: unlock_dek in dek.py falls back to _open_through_archive, which opens the old
key from the dek_archive row the re-key left under its successor
(tests/test_r18_case5_trash_exit.py).
"""

from __future__ import annotations

from ..crypto.aead import BlobKind, decrypt, encrypt, parse_envelope
from ..models import bytes_to_ulid, ulid_to_bytes
from . import outbox, pending_states

_COLUMNS = {
    "node": ("nodes", (("encrypted_meta", BlobKind.NODE_META),)),
    "entry": ("entries", (("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA))),
}


def below_deleted_folder(db, obj: dict) -> bool:
    """A live folder or item whose folder this device holds as deleted."""
    if obj.get("is_deleted") or obj.get("parent_ref") is None:
        return False
    return db.fetchone(
        "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 1", (obj["parent_ref"],)
    ) is not None


def refused_server_copy(db, object_id: str, conflict: dict) -> bool:
    """The server's copy in a push ``conflict`` is the one this device's pull
    did not apply (sync_writers REFUSED_COPIES_META)."""
    from .sync_writers import REFUSED_COPIES_META

    copy = (db.get_meta_json(REFUSED_COPIES_META) or {}).get(object_id)
    return copy is not None and [conflict.get("server_version"), conflict.get("server_payload_hash")] == list(copy)


def _subtree(db, refused: list[dict]) -> list[tuple[str, str]]:
    rows = [(obj["id"], obj["object_type"]) for obj in refused]
    folders = [obj["id"] for obj in refused if obj["object_type"] == "node"]
    if folders:
        marks = ",".join("?" * len(folders))
        rows += [(row["id"], row["kind"]) for row in db.fetchall(
            f"WITH RECURSIVE sub(id) AS (SELECT id FROM nodes WHERE id IN ({marks}) "
            "UNION SELECT n.id FROM nodes n JOIN sub ON n.parent_id = sub.id) "
            "SELECT id, 'node' AS kind FROM nodes WHERE parent_id IN (SELECT id FROM sub) "
            "AND is_deleted = 0 UNION ALL "
            "SELECT id, 'entry' AS kind FROM entries WHERE node_id IN (SELECT id FROM sub) "
            "AND is_deleted = 0",
            tuple(folders),
        )]
    return rows


def trash_below_deleted_folder(client, refused: list[dict], pending_rekey: dict) -> int:
    """Delete the refused copies and what is live below them, back on their
    keys from before the re-key and out of its batch; their count."""
    db = client._db
    old_of = {new: old for old, new in (pending_rekey.get("dek_map") or {}).items()}
    batch = set(pending_rekey.get("object_ids") or [])
    rekeyed = dict(pending_rekey.get("rekeyed_versions") or {})
    rows = _subtree(db, refused)
    for object_id, kind in rows:
        table, columns = _COLUMNS[kind]
        row = db.fetchone(
            f"SELECT version, base_version, {', '.join(c for c, _k in columns)}"
            + (", dek_id" if kind == "entry" else "") + f" FROM {table} WHERE id = ?",
            (object_id,),
        )
        new_id = bytes_to_ulid(parse_envelope(bytes(row[columns[0][0]])).dek_id)
        sets, params = ["is_deleted = 1"], []
        # The server holds this version live: its delete is a newer version.
        # Manual stateful-deep 46992891479 (SecondAdminMachine@66): a re-key
        # seals another writer's folder again at the version the server holds
        # (its write queued at that base); out of the batch at that version,
        # the delete was a conflict on every push and the admin could never
        # hand its role back.
        newer = not outbox.has_write(db, object_id) or row["version"] <= (row["base_version"] or 0)
        # Queued before the row changes: its base is the copy the server holds.
        outbox.queue_write(db, object_id)
        if object_id in batch and new_id in old_of:
            # Sealed by the re-key at its version: the same version on the key before it.
            new, old = client._dek_mgr.unlock_dek(new_id), client._dek_mgr.unlock_dek(old_of[new_id])
            oid = ulid_to_bytes(object_id)
            for column, blob_kind in columns:
                plain = decrypt(bytes(row[column]), new, oid, row["version"], expected_blob_kind=blob_kind)
                sets.append(f"{column} = ?")
                params.append(encrypt(
                    plaintext=plain, dek=old, dek_id=ulid_to_bytes(old_of[new_id]),
                    object_id=oid, version=row["version"], blob_kind=blob_kind,
                ))
            if kind == "entry" and row["dek_id"] == new_id:
                sets.append("dek_id = ?")
                params.append(old_of[new_id])
        if newer:
            sets.append("version = version + 1")  # its blobs stay sealed one below (sealed.py)
        db.execute(f"UPDATE {table} SET {', '.join(sets)} WHERE id = ?", (*params, object_id))
        batch.discard(object_id)
        rekeyed.pop(object_id, None)
        client._push_cache.pop(object_id, None)
    pending_states.set_rekey_batch(db, {
        **pending_rekey, "object_ids": sorted(batch), "rekeyed_versions": rekeyed,
    })
    return len(rows)
