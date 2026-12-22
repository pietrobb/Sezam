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
"""

from __future__ import annotations

import json
from typing import Any, Optional

from . import outbox

PREFIX = "queued_base_copy:"

TRIGGERS_SQL = f"""
CREATE TEMP TRIGGER IF NOT EXISTS queued_base_copy AFTER INSERT ON main.outbox
WHEN NEW.kind = 'write' BEGIN
    INSERT OR REPLACE INTO main.vault_meta (key, value)
    SELECT '{PREFIX}' || id, json_object('object_type', 'node', 'parent', parent_id,
        'meta', hex(encrypted_meta), 'data', NULL, 'dek_id', dek_id, 'version', version,
        'is_deleted', is_deleted, 'sent', (SELECT s.payload_hash FROM main.object_sent_version s
            WHERE s.object_id = nodes.id AND s.version = nodes.version))
    FROM main.nodes WHERE id = NEW.object_id;
    INSERT OR REPLACE INTO main.vault_meta (key, value)
    SELECT '{PREFIX}' || id, json_object('object_type', 'entry', 'parent', node_id,
        'meta', hex(encrypted_meta), 'data', hex(encrypted_data), 'dek_id', dek_id, 'version', version,
        'is_deleted', is_deleted, 'sent', (SELECT s.payload_hash FROM main.object_sent_version s
            WHERE s.object_id = entries.id AND s.version = entries.version))
    FROM main.entries WHERE id = NEW.object_id;
END;
CREATE TEMP TRIGGER IF NOT EXISTS queued_base_copy_gone AFTER DELETE ON main.outbox
WHEN OLD.kind = 'write' BEGIN
    DELETE FROM main.vault_meta WHERE key = '{PREFIX}' || OLD.object_id;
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
    held["meta"] = bytes.fromhex(held["meta"])
    held["data"] = None if held.get("data") is None else bytes.fromhex(held["data"])
    return held


def put_back(db: Any, object_id: str, held: dict) -> None:
    """``object_id`` becomes ``held`` (copy_of) again and its write leaves the
    outbox: the change is dropped. What this device sent above that version
    (writes the server refused) is forgotten, so neither a later rebase nor
    a full resync counts it as the server's; that version is again one it
    sent when it was (a rebase forgot it: a later full resync then took the
    member's own folder for none of hers and dropped it). In the caller's
    transaction."""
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
