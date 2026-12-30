"""The copy a queued change of a folder or item was made on (web-p7 review 7 B2).

A row with a queued write is the change; base_version and base_hash only
name the copy it builds on (schema.py). Dropping a change the server refuses
for good left nothing to go back to: a member who may not write the tree a
forged move put her folder in (Alice, Fin's writer, her S2 moved by Carol and
the server into Ops) could neither send her edit nor take the server's copy
(the log refuses it), and the full resync left her unsent edit in place.

Here the row as it was when its write was queued is kept, in vault_meta,
until that write leaves the outbox. The write is queued before the row
changes (as the base capture trigger relies on, schema.py), so this is the
copy this device held: the server's copy it took, or its own one the server
confirmed. Only this device's own earlier state is ever put back; no server
data is trusted for it. The triggers are TEMP (per connection, made at each
open, as INV-6's): an existing vault needs no new schema version.

Review 8 B1: the trigger fires on the first INSERT only, and a rebase
re-queues with INSERT OR IGNORE, so that copy did not follow the change's
base. The drop then went back to a copy older than one the device had taken
since, and the member stayed stale for good with nothing queued or listed.
Now the copy held is the last verified copy the change builds on: a rebase
onto a verified server copy (the pull conflict's shadow kept over, a pulled
copy adopted as the base) makes that copy the one held (follow), and a
verified copy the pull holds now (the conflict shadow) goes first
(verified_copy). A rebase onto a copy the pulls refused never does: the
held copy stays the older verified one.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from . import outbox
from .schema import row_payload_hash

PREFIX = "queued_base_copy:"

# vault_meta has no "main." where the body writes it: older SQLite (3.45 does,
# 3.53 does not) refuses such a trigger, and with it every vault, when it is
# made and at each open.
TRIGGERS_SQL = f"""
CREATE TEMP TRIGGER IF NOT EXISTS queued_base_copy AFTER INSERT ON main.outbox
WHEN NEW.kind = 'write' BEGIN
    INSERT OR REPLACE INTO vault_meta (key, value)
    SELECT '{PREFIX}' || id, json_object('object_type', 'node', 'parent', parent_id,
        'meta', hex(encrypted_meta), 'data', NULL, 'dek_id', dek_id, 'version', version,
        'is_deleted', is_deleted, 'sent', (SELECT s.payload_hash FROM main.object_sent_version s
            WHERE s.object_id = nodes.id AND s.version = nodes.version))
    FROM main.nodes WHERE id = NEW.object_id;
    INSERT OR REPLACE INTO vault_meta (key, value)
    SELECT '{PREFIX}' || id, json_object('object_type', 'entry', 'parent', node_id,
        'meta', hex(encrypted_meta), 'data', hex(encrypted_data), 'dek_id', dek_id, 'version', version,
        'is_deleted', is_deleted, 'sent', (SELECT s.payload_hash FROM main.object_sent_version s
            WHERE s.object_id = entries.id AND s.version = entries.version))
    FROM main.entries WHERE id = NEW.object_id;
END;
CREATE TEMP TRIGGER IF NOT EXISTS queued_base_copy_gone AFTER DELETE ON main.outbox
WHEN OLD.kind = 'write' BEGIN
    DELETE FROM vault_meta WHERE key = '{PREFIX}' || OLD.object_id;
END;
"""

NEEDED_TABLES = ("outbox", "vault_meta", "nodes", "entries", "object_sent_version")


def copy_of(db: Any, object_id: str) -> Optional[dict]:
    """The row of ``object_id`` as it was when its queued write was queued,
    while that write is queued; else None."""
    raw = db.get_meta(PREFIX + object_id)
    if not raw or not outbox.has_write(db, object_id):
        return None
    held = json.loads(raw)
    if "server" in held:  # a verified server copy (follow)
        held["server"]["payload"] = bytes.fromhex(held["server"]["payload"])
        return held
    held["meta"] = bytes.fromhex(held["meta"])
    held["data"] = None if held.get("data") is None else bytes.fromhex(held["data"])
    return held


def made_from(db: Any, object_id: str, base: Optional[tuple]) -> Optional[dict]:
    """The copy the queued change was made on as a row (version, parent,
    is_deleted, meta, data), or None: a copy of another version or hash than
    ``base`` (version, hash) is not the one the change builds on. ``base``
    None: whichever is held."""
    held = copy_of(db, object_id)
    if held is None:
        return None
    if "server" in held:
        name = held["hash"]
        meta, data = blobs(held["object_type"], held["server"]["payload"])
        held = {"version": held["version"], "parent": held["server"]["parent_ref"],
                "is_deleted": held["server"]["is_deleted"], "meta": meta, "data": data}
    else:
        name = row_payload_hash(held["meta"], held["data"])
        # A pull hangs below the root what it holds no folder of (_reattach_orphans).
        held["hung"] = held["parent"] == db.get_meta("root_node_id")
    return held if base is None or (held["version"], name) == tuple(base) else None


def blobs(object_type: str, payload: bytes) -> tuple[bytes, Optional[bytes]]:
    """(meta, data) of a server copy's payload, as its table row holds them."""
    cut = 4 + int.from_bytes(payload[:4], "big")
    return (payload, None) if object_type == "node" else (payload[4:cut], payload[cut:])


def place(db: Any, object_id: str, base: tuple) -> dict:
    """The folder and the delete mark of that copy, as the core's ``Base``
    names them; no folder for one that perhaps only hung below the root."""
    held = made_from(db, object_id, base)
    if held is None:
        return {}
    folder = {} if held.get("hung") else {"parent_ref": held["parent"] or None}
    return {"is_deleted": bool(held["is_deleted"]), **folder}


def carried_by_delete(db: Any, row) -> Optional[dict]:
    """The copy whose text and folder the request for a deleted folder or item
    carries: the one it was made on (package 3.2, section 5), also when it goes
    above a copy the pulls refused. None: it is not deleted, or there is no
    such copy, and it goes out like an edit."""
    from .rekey_trash import refused_server_copy

    if not row["is_deleted"]:
        return None
    base = (row["base_version"], row["base_hash"])
    above_refused = refused_server_copy(db, row["id"], {"server_version": base[0], "server_payload_hash": base[1]})
    return made_from(db, row["id"], None if above_refused else base)


def served_hash(db: Any, object_id: str, row) -> str:
    """The payload hash the server names a folder or item by that has no queued
    write. A delete went out with the text it had before (carried_by_delete),
    and what was typed stayed in the row: there it is the hash of the copy that
    verified or that the server took (held_signed), not the row's own."""
    held = row["is_deleted"] and db.fetchone(
        "SELECT payload_hash FROM held_signed WHERE object_id = ? AND version = ?", (object_id, row["version"]))
    return held["payload_hash"] if held else row_payload_hash(row["encrypted_meta"], row["encrypted_data"])


def queue_from_trash(db: Any, object_id: str) -> None:
    """Queue the write that brings a deleted folder or item back: it is made on
    the delete as the server holds it, or on nothing when that never left this
    device (leave_the_queue)."""
    if outbox.has_write(db, object_id):
        return
    for table, data in (("nodes", "NULL"), ("entries", "encrypted_data")):
        row = db.fetchone(f"SELECT version, is_deleted, encrypted_meta, {data} AS encrypted_data, "
                          f"base_version, base_parent FROM {table} WHERE id = ?", (object_id,))
        if row is None:
            continue
        outbox.queue_write(db, object_id)
        if row["base_version"] == row["version"]:  # the delete went out from the folder the server has it in
            db.execute(f"UPDATE {table} SET base_parent = COALESCE(?, base_parent) WHERE id = ?",
                       (row["base_parent"], object_id))
        db.execute(f"UPDATE {table} SET base_version = ?, base_hash = ? WHERE id = ?",
                   (row["version"], served_hash(db, object_id, row), object_id) if _left_this_device(db, object_id)
                   else (None, None, object_id))


def _left_this_device(db: Any, object_id: str) -> bool:
    """A server was sent this folder or item, or a pull brought it."""
    return db.fetchone("SELECT 1 FROM object_server_seq WHERE object_id = ? UNION ALL "
                       "SELECT 1 FROM object_sent_version WHERE object_id = ?", (object_id,) * 2) is not None


def leave_the_queue(db: Any) -> None:
    """A folder or item that never left this device is not sent when it is
    deleted: it leaves the queue at once, and the trash here keeps it, whatever
    queues it again (the move of its folder). (One a waiting re-key names goes
    with that re-key.) In the caller's transaction."""
    from . import pending_states

    batch = pending_states.rekey_batch(db).get("object_ids") or []
    for table in ("nodes", "entries"):
        for row in db.fetchall(f"SELECT id FROM {table} t WHERE is_deleted = 1 AND {outbox.queued('t')}"):
            if row["id"] not in batch and not _left_this_device(db, row["id"]):
                outbox.drop_write(db, row["id"])


def number_above_all(db: Any, object_id: str) -> int:
    """The number a new seal of this folder or item takes: above the one it lies under, the copy
    it builds on ("keep mine" leaves that one above it) and every one this device ever sent it
    under. One more than the last, as everything here counts until step 4.1 numbers by the time
    and asks the core (SPEC G6)."""
    return 1 + max(row["n"] or 0 for row in db.fetchall(
        "SELECT MAX(version, COALESCE(base_version, 0)) AS n FROM nodes WHERE id = ? UNION ALL "
        "SELECT MAX(version, COALESCE(base_version, 0)) FROM entries WHERE id = ? UNION ALL "
        "SELECT MAX(version) FROM object_sent_version WHERE object_id = ?", (object_id,) * 3))


def follow(db: Any, object_id: str, object_type: str, version: int, payload: bytes,
           parent_ref: Optional[str], is_deleted, payload_hash: Optional[str]) -> None:
    """Review 8 B1: the queued change of ``object_id`` now builds on this
    verified server copy (the pull judged it; of the ones it refused only a
    member's last edit that goes along, misplaced._under_the_queued_change): it
    becomes the copy held, so a drop goes back to it. In the caller's
    transaction, after the rebase queued the write."""
    if not outbox.has_write(db, object_id):
        return
    db.set_meta(PREFIX + object_id, json.dumps({
        "object_type": object_type, "version": version, "hash": payload_hash,
        "server": {"payload": payload.hex(), "parent_ref": parent_ref, "is_deleted": 1 if is_deleted else 0},
    }))


def verified_copy(db: Any, object_id: str) -> Optional[dict]:
    """Review 8 B1: what a drop of the queued change of ``object_id`` goes
    back to. The verified server copy the pull holds for it now (its
    conflict shadow: newer than any copy the change was made on), as the
    phone's takeServerVersion takes it first; else copy_of."""
    if not outbox.has_write(db, object_id):
        return None
    row = db.fetchone(
        "SELECT object_type, server_version, server_payload, server_parent_ref, server_is_deleted, "
        "server_payload_hash FROM sync_conflicts WHERE object_id = ?", (object_id,))
    if row is not None and row["object_type"] in ("node", "entry"):
        return {
            "object_type": row["object_type"], "version": row["server_version"],
            "hash": row["server_payload_hash"],
            "server": {"payload": bytes(row["server_payload"]), "parent_ref": row["server_parent_ref"],
                       "is_deleted": row["server_is_deleted"]},
        }
    return copy_of(db, object_id)


def put_back(db: Any, object_id: str, held: dict) -> None:
    """``object_id`` becomes ``held`` (copy_of, a row this device held) again
    and its write leaves the outbox: the change is dropped. What this device
    sent above that version (writes the server refused) is forgotten, as
    hygiene: the client keeps such rows elsewhere too, and no case is known
    where one left changes an outcome (review 8, AH6). That version is again
    one it sent when it was (a rebase forgot it: a later full resync then
    took the member's own folder for none of hers and dropped it). A
    verified server copy (follow, verified_copy) is applied instead
    (drop_refused.back_to). In the caller's transaction."""
    if held["object_type"] == "node":
        db.execute(
            "UPDATE nodes SET parent_id = ?, encrypted_meta = ?, dek_id = ?, version = ?, is_deleted = ?, "
            "base_version = NULL, base_hash = NULL, base_parent = NULL WHERE id = ?",
            (held["parent"], held["meta"], held["dek_id"], held["version"], held["is_deleted"], object_id),
        )
    else:
        db.execute(
            "UPDATE entries SET node_id = ?, encrypted_meta = ?, encrypted_data = ?, dek_id = ?, version = ?, "
            "is_deleted = ?, base_version = NULL, base_hash = NULL, base_parent = NULL WHERE id = ?",
            (held["parent"], held["meta"], held["data"], held["dek_id"], held["version"], held["is_deleted"],
             object_id),
        )
    for table in ("object_sent_version", "object_sent_base"):
        db.execute(f"DELETE FROM {table} WHERE object_id = ? AND version > ?", (object_id, held["version"]))
    if held.get("sent"):
        db.execute(
            "INSERT OR REPLACE INTO object_sent_version (object_id, version, payload_hash) VALUES (?, ?, ?)",
            (object_id, held["version"], held["sent"]),
        )
    db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (object_id,))
    outbox.drop_write(db, object_id)
