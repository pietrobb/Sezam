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

import time
from typing import Optional

from ..crypto.aead import BlobKind, decrypt, encrypt, parse_envelope
from ..models import bytes_to_ulid, ulid_to_bytes
from . import outbox, pending_states
from .misplaced import take_newer_contents
from .reseal_plan import confirmed_team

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


def _refused_folder_held_above(db, object_id: str, local: bool = False) -> Optional[tuple[str, int, str]]:
    """The folder above ``object_id``'s held-back server copy whose server copy
    the pulls refused on its own, with that copy's (version, hash), while this
    device holds the folder at or below that version (not sealed above it yet).
    With ``local``, for a change whose server copy is not held back (a new
    folder or item: web-p7 review 1 B4), the first folder above this device's
    copy whose server copy the pulls refused."""
    from .sync_writers import BELOW_REFUSED_WRITES_META, REFUSED_COPIES_META

    folder = refused_folder_above(db, object_id)  # None unless that copy waits below one
    copies = db.get_meta_json(REFUSED_COPIES_META) or {}
    if local and object_id not in (db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}):
        row = db.fetchone("SELECT node_id AS parent FROM entries WHERE id = ? UNION ALL "
                          "SELECT parent_id FROM nodes WHERE id = ?", (object_id, object_id))
        folder = row["parent"] if row else None
        for _ in range(64):
            if folder is None or folder in copies:
                break
            row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))
            folder = row["parent_id"] if row else None
    if folder not in copies:
        return None
    version, payload_hash = copies[folder]
    if db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND version <= ?", (folder, version)) is None:
        return None
    return folder, version, payload_hash


def supersede_refused_folder_above(client, object_id: str, chosen: bool = False) -> bool:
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
    that copy all the same).

    On its own only for a copy refused for good (refused_for_good): a log
    tail the server held back can be what refused a member's real move. With
    ``chosen`` (the user's ``conflicts resolve --keep local``, web-p7 review 1
    B4) also for one that may wait for the log."""
    db = client._db
    held = _refused_folder_held_above(db, object_id, local=chosen)
    if held is None:
        return False
    folder, version, payload_hash = held
    if not chosen and not refused_for_good(client, client.team_state(), folder):
        return False
    # As R18-H3 over a refused copy: its parent is not where the folder was
    # here (review 3, B2 R6); the base keeps no parent, the row's is judged.
    take_newer_contents(client, confirmed_team(db), {folder})
    client._rebase_local(folder, "node", version, payload_hash)
    return True


# web-p7 review 1 B4 (OPERATOR RULE): {object id: {object_type, server_version,
# server_payload_hash, detected_at}}: a queued change whose push conflicted
# with a copy held back below a folder the pulls refused, which the push did
# not supersede (refused_for_good: the log may still let it in). No pull
# conflict named it: the change conflicted on every push, "No sync
# conflicts", and only a full resync (the change into a file) ended it. It is
# a conflict the user resolves now (conflicts_below_refused, resolve_below_refused).
BELOW_REFUSED_CONFLICTS_META = "push_conflicts_below_refused_folders"


def note_conflict_below_refused(db, obj: dict, conflict: dict) -> None:
    """In the push's transaction, after supersede_refused_folder_above declined."""
    noted = db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {}
    # web-p7 review 7 B2: a change kept ('--keep local') that the server
    # refuses again, itself or the folder put back for it (a member who may
    # not write the tree the server's copy is in). It was named no longer
    # while every push failed; it is a conflict again, and '--keep server'
    # drops it (drop_refused.drop_change).
    again = [i for i, n in noted.items() if n.get("kept") and obj["id"] in (i, *n["kept"])]
    for object_id in again:
        noted[object_id]["refused_again"] = True
    if again:
        db.set_meta_json(BELOW_REFUSED_CONFLICTS_META, noted)
    if _refused_folder_held_above(db, obj["id"], local=True) is None:
        return
    version = conflict.get("server_version")
    noted[obj["id"]] = {
        "object_type": obj["object_type"],
        # Unsigned, shown only (the base the change builds on comes from the
        # refused copy this device's pull stored, never from this reply).
        "server_version": version if isinstance(version, int) and not isinstance(version, bool) else 0,
        "server_payload_hash": conflict.get("server_payload_hash") if isinstance(
            conflict.get("server_payload_hash"), str) else None,
        "detected_at": (noted.get(obj["id"]) or {}).get("detected_at") or int(time.time() * 1000),
    }
    db.set_meta_json(BELOW_REFUSED_CONFLICTS_META, noted)


def _below_refused_still(db, object_id: str, noted: dict):
    """(the refused folder above, this device's row) of a noted change while
    it still waits so: queued, below that folder; else None. Review 7 B2: a
    change kept ('--keep local') waits so once the server refused it again."""
    table = "nodes" if noted["object_type"] == "node" else "entries"
    row = db.fetchone(f"SELECT version, base_version, base_hash FROM {table} WHERE id = ?", (object_id,))
    if row is None or not outbox.has_write(db, object_id):
        return None
    if _shadowed(db, object_id):  # review 8 B1: the pull conflict names it (listed once)
        return None
    if noted.get("kept"):
        return (noted["kept"][0], row) if noted.get("refused_again") else None
    held = _refused_folder_held_above(db, object_id, local=True)
    if held is None:
        return None
    return held[0], row


def _shadowed(db, object_id: str) -> bool:
    """A queued change the pull holds a verified server copy of (its
    conflict shadow)."""
    return outbox.has_write(db, object_id) and db.fetchone(
        "SELECT 1 FROM sync_conflicts WHERE object_id = ?", (object_id,)) is not None


def conflicts_below_refused(db) -> list[dict]:
    """The noted changes that still wait below a refused folder, as
    get_pull_conflicts names a conflict (no server copy to take: the server's
    copy is one the pulls refused)."""
    out = []
    for object_id, noted in (db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {}).items():
        still = _below_refused_still(db, object_id, noted)
        if still is None:
            continue
        folder, row = still
        out.append({
            "id": object_id, "object_type": noted["object_type"], "local_version": row["version"],
            "server_version": noted["server_version"], "server_payload": b"", "server_parent_ref": None,
            "server_is_deleted": 0, "server_payload_hash": noted["server_payload_hash"],
            "server_commit_seq": None, "detected_at": noted["detected_at"], "below_refused_folder": folder,
            "kept_refused": bool(noted.get("kept")),
        })
    return out


def resolve_below_refused(client, object_id: str, keep: str):
    """``conflicts resolve`` of a change conflicts_below_refused names; False
    if it is none. ``local``: this device's copy of the refused folder above
    supersedes the server's (the user's choice, as the web's Keep my changes
    puts it back), and the next push and pull send the change on top of it.
    ``server`` (web-p7 review 7 B2): the change is dropped, and the folder
    ``local`` put back for it, each back to the last verified copy it
    builds on (review 8 B1: the pull's conflict shadow first, then the copy
    held, which a rebase onto a verified copy moves), after the vault is
    saved to a file (drop_refused.drop_change, which returns that file).
    A noted change the pull holds a shadow of is listed once, as the pull
    conflict; ``local`` of it is the regular rebase. Before, ``server``
    took back only a held-back server copy that was the change's base, and
    otherwise named ``local``: for a member who may not write the tree the
    server's copy is in, the server refused ``local`` on every push and
    nothing ended it."""
    from .drop_refused import drop_change

    db = client._db
    noted = (db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {}).get(object_id)
    if noted is not None and keep == "server" and _shadowed(db, object_id):
        # Review 8 B1: the pull holds a verified server copy of it (an honest
        # change since, the admin's repair): the drop takes that copy, and
        # puts back the folders '--keep local' put back for it. Before, the
        # regular path left them queued, or the drop went back to an older copy.
        pending_states.refuse_if_blocked(db, pending_states.RESOLVE_CONFLICT, object_id=object_id)
        table = "nodes" if noted["object_type"] == "node" else "entries"
        return drop_change(client, object_id, noted, db.fetchone(
            f"SELECT version, base_version, base_hash FROM {table} WHERE id = ?", (object_id,)))
    still = None if noted is None else _below_refused_still(db, object_id, noted)
    if still is None:
        return False
    pending_states.refuse_if_blocked(db, pending_states.RESOLVE_CONFLICT, object_id=object_id)
    if keep == "server":
        return drop_change(client, object_id, noted, still[1])
    if noted.get("kept"):  # review 7 B2: the server refused it again
        raise RuntimeError(
            f"The server refused your copy of {object_id} again: the team log gives this account no "
            "write access where the server holds it (or the folder above it). Drop your change: "
            f"'sezam conflicts resolve {object_id} --keep server' saves the vault to a file first, and "
            "this device keeps the copy it held."
        )
    with db.transaction(immediate=True):
        folder = still[0]
        supersede_refused_folder_above(client, object_id, chosen=True)  # held: _below_refused_still
        left = db.get_meta_json(BELOW_REFUSED_CONFLICTS_META) or {}
        left[object_id] = {**noted, "kept": [folder], "refused_again": False}
        db.set_meta_json(BELOW_REFUSED_CONFLICTS_META, left)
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
