"""When a pull asks the server's list from 0 by itself (R13, seed 120504 x2).

A device's cursor says it has judged every copy the server committed up to
there. A server that once served another copy of an object in the true one's
place, or left it out, and then holds the true copy under its old commit
number has put that copy behind the cursor: no delta brings it.

x2: a second device was behind a re-key's copy of an entry. The server served
that version signed again by a key the team log retired, at a new commit
number; the device held it back (held_for_retired_key) and its cursor moved
there. The server then held the true copy again. The copy held back was never
the server's again and nobody vouches for it, the device's own change of the
entry was a version conflict on every push, and no pull brought the copy it
conflicted with: both waited for good, the second with no way out named.

Two things show a device that it is in that place, and each makes its next
pull ask the list from 0, as a 410 does (R11-P0-4): every copy the server
holds now is judged as any pulled copy, the queue stays, and what the list
leaves out stays and is named (R12-N1).

- A plain version conflict of a push names the server's copy (version and
  payload hash, unsigned). The delta after it brings that copy; if it does
  not and nothing else explains the conflict, the list from 0 is asked, once
  per copy named.
- A copy held back because a retired key signed it is the server's copy only
  as long as the server serves it. The delta after the pull that held it back
  brings the object again only if it changed; if it does not, the list from 0
  is asked, once per copy: the server serves that copy again (it waits on, as
  before) or it serves another one, which takes its place. A held delete the
  list no longer has was collected (without_collected). That mostly happens
  long after the one list, and no delta tells: a held delete the server's GC
  floor has reached is asked for again, once each time the floor moves.

All read unsigned server data as a hint only (INV-3): a lie costs one list
from 0, which a made-up 410 costs as well.

What that list is judged by (sync_pull's ``asked_at_rest``). It is asked where
a delta brought nothing, so an honest server's list ends at the commit of the
device's checkpoint; a 410's list never does, the server moved on. The
checkpoint's state hash cannot judge it there: the hash covers the device's
rows as they are, and since the checkpoint the device's own unsent work has
moved it, and what every pull tidies up here (a root filled before joining is
turned personal, an entry is sealed on a successor key). Read as "a same seq
with another state", an honest server was one that went back, on every pull:
a key change was refused and the user was sent to the full resync, which
takes unsent work out of the vault (review of this fix's first version). So
the list asked after a delta that brought nothing is refused only when it
ends below the checkpoint (a commit the device saw is gone), and that
warning names the full resync. Each copy in it is judged as any pulled copy,
by its signature and the team log. A delta that brings objects and does not
move the cursor is refused as before, whatever is asked after it.
"""

from __future__ import annotations

from typing import Optional

from . import outbox, pending_states

# {object id: [server version, server payload hash, asked]}: the server's copy
# in the last plain version conflict of this device's queued change; ``asked``
# once a list from 0 was applied for it.
PUSH_CONFLICTS_META = "push_conflicts_no_pull_explained"
# {object id: what _asked_as names the copy by}: copies held back for a retired
# key that a list from 0 was asked for, after they were held back, and that are
# held back still.
HELD_ASKED_META = "retired_key_holds_asked_from_zero"


def note_conflict(db, object_id: str, conflict: dict) -> None:
    """A push's plain version conflict of a queued folder or entry (in the
    push's transaction). A refusal with a code is not one: no copy to bring."""
    version, payload_hash = conflict.get("server_version"), conflict.get("server_payload_hash")
    if conflict.get("code") or isinstance(version, bool) or not isinstance(version, int) or (
        not isinstance(payload_hash, str)
    ):
        return
    noted = db.get_meta_json(PUSH_CONFLICTS_META) or {}
    if (noted.get(object_id) or [])[:2] != [version, payload_hash]:
        noted[object_id] = [version, payload_hash, False]
        db.set_meta_json(PUSH_CONFLICTS_META, noted)


def _explained(db, object_id: str, version: int, payload_hash: str) -> bool:
    """The change is no longer queued, a pull conflict names the server's
    copy, or the change builds on that copy now."""
    if not outbox.has_write(db, object_id):
        return True
    if db.fetchone("SELECT 1 FROM sync_conflicts WHERE object_id = ?", (object_id,)) is not None:
        return True
    return any(
        db.fetchone(
            f"SELECT 1 FROM {table} WHERE id = ? AND base_version = ? AND base_hash = ?",
            (object_id, version, payload_hash),
        ) is not None
        for table in ("nodes", "entries")
    )


def _signature(obj: dict) -> str:
    return str(obj.get("client_signature") or obj.get("signature") or "")


def _asked_as(obj: dict, gc_floor: int) -> str:
    """What HELD_ASKED_META names a held copy by: its signature, and for a
    delete the server's GC floor has reached that floor too. The server may
    have collected such a delete since the last list from 0 (R13 i19)."""
    seq = obj.get("commit_seq")
    reached = bool(obj.get("is_deleted")) and isinstance(seq, int) and seq <= gc_floor
    return f"{_signature(obj)}:gc{gc_floor}" if reached else _signature(obj)


def _held_not_asked(db, gc_floor: int) -> dict[str, str]:
    """id -> _asked_as of the copies held back for a retired key that no list
    from 0 was asked for yet."""
    asked = db.get_meta_json(HELD_ASKED_META) or {}
    return {
        object_id: _asked_as(obj, gc_floor)
        for object_id, obj in (db.get_meta_json(pending_states.RETIRED_KEY_HELD_META) or {}).items()
        if asked.get(object_id) != _asked_as(obj, gc_floor)
    }


def ask_from_zero(db, served: set, gc_floor: int) -> Optional[dict]:
    """Before a delta is applied: None, or (the list from 0 is to be asked
    instead) the held-back copies it is asked for, id -> _asked_as. ``served``:
    the ids the delta brought; what it brings is judged as it comes.
    ``gc_floor``: the delta's gc_floor_seq."""
    held = {i: s for i, s in _held_not_asked(db, gc_floor).items() if i not in served}
    conflict = any(
        not asked and object_id not in served and not _explained(db, object_id, version, payload_hash)
        for object_id, (version, payload_hash, asked) in (db.get_meta_json(PUSH_CONFLICTS_META) or {}).items()
    )
    return held if held or conflict else None


def without_collected(db, held: dict, listed: list) -> dict:
    """The copies held back for a retired key, without the deletes the server
    has collected since. ``listed``: the server's list from 0.

    R13 i19 (TeamLogMachine, seed 170002): a member's desktop held back the
    deletes a device behind its account's key change had sent, and the server
    collected them (tombstone GC) before that key change arrived. Nobody sends
    a collected delete again, so 'sezam status' waited for good. A held copy
    was never applied: a delete of an object this device does not hold leaves
    nothing to do. Everything else a list leaves out waits on, as before: the
    list is unsigned and proves no delete (R12-N1)."""
    ids = {obj.get("id") for obj in listed}
    tables = {"node": "nodes", "entry": "entries"}

    def collected(object_id: str, obj: dict) -> bool:
        table = tables.get(obj.get("object_type") or "")  # an envelope's delete is never collected
        return object_id not in ids and bool(obj.get("is_deleted")) and table is not None and db.fetchone(
            f"SELECT 1 FROM {table} WHERE id = ? AND is_deleted = 0", (object_id,)) is None

    return {object_id: obj for object_id, obj in held.items() if not collected(object_id, obj)}


def after_pull(db, from_zero: bool, asked_for: Optional[dict], gc_floor: int) -> None:
    """After a pull applied its batch, in its transaction. ``from_zero``: the
    batch was the server's list from 0; ``asked_for``: ask_from_zero's answer
    before it; ``gc_floor``: the batch's gc_floor_seq."""
    noted = db.get_meta_json(PUSH_CONFLICTS_META) or {}
    left = {
        object_id: [version, payload_hash, bool(asked or from_zero)]
        for object_id, (version, payload_hash, asked) in noted.items()
        if not _explained(db, object_id, version, payload_hash)
    }
    if left != noted:
        db.set_meta_json(PUSH_CONFLICTS_META, left)
    held = {
        object_id: _asked_as(obj, gc_floor)
        for object_id, obj in (db.get_meta_json(pending_states.RETIRED_KEY_HELD_META) or {}).items()
    }
    before = db.get_meta_json(HELD_ASKED_META) or {}
    # Held back still, the very copy: the server serves it again, or left the
    # object out of its list (withheld; the copy waits on, as before).
    asked = {
        object_id: copy for object_id, copy in held.items()
        if before.get(object_id) == copy or (from_zero and (asked_for or {}).get(object_id) == copy)
    }
    if asked != before:
        db.set_meta_json(HELD_ASKED_META, asked)


def forget(db) -> None:
    """A full resync or a reseed: the server's state was taken, or sent, whole.
    What a full resync holds back is asked for again by the next pull."""
    db.execute("DELETE FROM vault_meta WHERE key IN (?, ?)", (PUSH_CONFLICTS_META, HELD_ASKED_META))
