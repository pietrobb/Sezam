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

from typing import Optional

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
    refused on its own (sync_writers REFUSED_COPIES_META).

    R13 d14-sa review 2 (B1): not one refused only for the folder above it
    (BELOW_REFUSED_WRITES_META): the core never judged that copy (core
    authority.rs returns at parent_blocked before any author check), and it
    can be another device's newer edit. Superseded, that edit was gone from
    every device with no conflict naming it. Its folder let in, the pull
    judges it and names the conflict."""
    from .sync_writers import BELOW_REFUSED_WRITES_META, REFUSED_COPIES_META

    if object_id in (db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}):
        return False
    copy = (db.get_meta_json(REFUSED_COPIES_META) or {}).get(object_id)
    return copy is not None and [conflict.get("server_version"), conflict.get("server_payload_hash")] == list(copy)


def refused_folder_above(db, object_id: str) -> Optional[str]:
    """The folder whose server copy the pulls refused on its own above the
    copy of ``object_id`` held back below a refused folder: its parent, or
    above through the folders held back alike (BELOW_REFUSED_WRITES_META)."""
    from .sync_writers import BELOW_REFUSED_WRITES_META

    below = db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}
    folder = (below.get(object_id) or {}).get("parent_ref")
    for _ in range(64):
        if folder not in below:
            break
        folder = below[folder].get("parent_ref")
    return folder


def refused_for_good(client, team, folder_id: str) -> bool:
    """The server's copy of ``folder_id`` the pulls refused is one the team log
    no longer takes: not one the core stores to apply once the log names its
    key (UNKNOWN_KEY_WRITES_META) or gives its signer write there
    (LOG_REFUSED_WRITES_META), unless that signer is a member the log held
    here removed.

    R13 d14-sa review 3 (B1): a server that withheld the log's tail (the
    phone removed Bob, which re-keyed F and Sub, then renamed Sub) served
    the laptop the phone's rename on a key its log did not name yet. The
    laptop's own item waited below it, and both ways out of that wait (the
    full resync's and the push's) sent the laptop's Sub over the rename:
    once the log came, the rename was gone on every device with nothing
    named. Such a copy waits for the log (the core applies it then), and
    the change below it is a conflict the pull names then. A withheld grant
    of write is the same (a member, or a new one, withheld): only a signer
    the log removed (Bob signing after his removal) is refused for good. A
    removed member comes back only by a readmit, on keys the log never saw
    (team_migration.readmit; add_member takes no revoked account), and a
    copy signed with those does not verify against the log held here: it
    is never stored as refused by this rule."""
    from .sync_writers import LOG_REFUSED_WRITES_META, UNKNOWN_KEY_WRITES_META

    db = client._db
    if folder_id in (db.get_meta_json(UNKNOWN_KEY_WRITES_META) or {}):
        return False
    held = (db.get_meta_json(LOG_REFUSED_WRITES_META) or {}).get(folder_id)
    if held is None:
        return True
    # No log, no such refusal (the log's rule refused it); a new member is not removed.
    removed = set() if team is None else {uid for uid, member in team.members.items() if not member.active}
    return client._signer_id(held) in removed


def supersede_refused_folder_above(client, object_id: str) -> bool:
    """A queued change of ``object_id`` conflicts with a server copy this
    device holds back below a folder its pull refused on its own (the
    copy's parent, or above through folders held back alike): this device's
    copy of that folder supersedes the refused one, as R18-H3 supersedes a
    refused copy of the object changed. Once it is the server's, the next
    pull judges the copy held back and names the conflict. In the push's
    transaction; whether the folder was queued.

    R13 d14-sa review 2 (B1): refused_server_copy no longer supersedes a copy
    held back only for its folder, so a change below a folder whose server
    copy stays refused (one no device sends again: resync_went_back sends
    only a newer one) conflicted on every push with nothing named. The user's
    change in the folder is what R18-H3 acts on: the folder this device holds
    goes up above the refused one (changed here too, R18-H3 seals it above
    that copy all the same)."""
    from .sync_writers import REFUSED_COPIES_META

    db = client._db
    folder = refused_folder_above(db, object_id)  # None unless that copy waits below one
    copies = db.get_meta_json(REFUSED_COPIES_META) or {}
    if folder not in copies or not refused_for_good(client, client.team_state(), folder):
        return False
    version, payload_hash = copies[folder]
    # Held here, and not sealed above that copy already (sent since).
    if db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND version <= ?", (folder, version)) is None:
        return False
    # As R18-H3 over a refused copy: its parent is not where the folder was
    # here (review 3, B2 R6); the base keeps no parent, the row's is judged.
    client._rebase_local(folder, "node", version, payload_hash)
    return True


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
