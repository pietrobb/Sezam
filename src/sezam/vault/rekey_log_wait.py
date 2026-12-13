"""A member re-key that waits for a folder key the team log names.

R16-Z SM26c (team_log_state.rekey_waiting_for_log_key): another device of this
account re-keyed a folder of this device's pending batch first, the server
went back to a backup and lost that re-key's objects, and the team log got
its folder.key back (INV-7). The log refuses this batch for good
(folder_key_moved), and the folder's current key is on one device only until
that device sends it again; the pull then binds the folder to it and the
batch is dropped as superseded (rekey_abandon.superseded_rekey).

Deep run d11 (saq1, SecondAdminMachine), plan WP6: until then the batch is
left as it is and holds back only its own folders. Whether it waits is the
one decision key_wait.rekey_wait (a key held elsewhere: the log's, or one the
rebase found missing, dek.KeyUnavailable); 'sezam status' names the holder.

- Nothing is rebased (sync_rekey._rebase_pending_rekey). The rebase opens the
  batch's old keys to seal the server's copies again; an old key a former
  admin made is held only through their envelope, which the log no longer
  takes once it names them removed (teamlog.superseded_envelope_valid), and
  the archive that opens it lies under the very key this device waits for:
  every push raised KeyError 'DEK not found' and nothing of the device went
  out any more. The rebased batch could not have landed either.
- What is outside the batch's folders goes out (push_outside_waiting_rekey),
  as it does beside a batch too large to send and beside an item that waits
  for its folder's key (review 9 E3): the wait can last until the user of the
  other device runs a full resync.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..crypto.aead import parse_envelope
from ..models import ulid_to_bytes
from . import pending_states
from .sync_common import _payload_len
from .sync_limits import payload_too_large, split_for_push

if TYPE_CHECKING:
    from .sync_client import SyncClient


def held_back_ids(db, batch: dict, user_id: str) -> set[str]:
    """What stays here with a waiting batch: its sync unit (its objects, keys,
    archives, withdrawn envelopes and this account's unsent audit records, as
    sync_push's in_unit), every folder it sealed again or moved to a new key
    with all below it, anything sealed with one of its new keys, and the keys
    and envelopes of those folders."""
    dek_map = batch.get("dek_map") or {}
    new_raw = {ulid_to_bytes(new) for new in dek_map.values()}
    keys = set(dek_map) | set(dek_map.values())
    held = set(batch.get("object_ids") or []) | set(batch.get("archive_ids") or []) | keys
    held |= {item["id"] for item in batch.get("envelope_tombstones") or []}

    def sealed_new(blob) -> bool:
        try:
            return parse_envelope(bytes(blob)).dek_id in new_raw
        except ValueError:
            return False

    nodes = db.fetchall("SELECT id, parent_id, dek_id, encrypted_meta FROM nodes")
    folders = {
        row["id"] for row in nodes
        if row["id"] in held or row["dek_id"] in keys or sealed_new(row["encrypted_meta"])
    }
    while True:
        below = {row["id"] for row in nodes if row["parent_id"] in folders} - folders
        if not below:
            break
        folders |= below
    held |= folders
    held |= {
        row["id"] for row in db.fetchall("SELECT id, node_id, encrypted_meta FROM entries")
        if row["node_id"] in folders or sealed_new(row["encrypted_meta"])
    }
    keys |= {row["id"] for row in db.fetchall("SELECT id, node_id FROM deks") if row["node_id"] in folders}
    held |= keys
    held |= {row["id"] for row in db.fetchall("SELECT id, dek_id FROM access_envelopes") if row["dek_id"] in keys}
    held |= {row["id"] for row in db.fetchall("SELECT id, replaced_by FROM dek_archive") if row["replaced_by"] in keys}
    held |= {row["id"] for row in db.fetchall("SELECT id FROM audit_log WHERE actor_id = ?", (user_id,))}
    return held


def push_outside_waiting_rekey(client: "SyncClient") -> dict:
    """Send what the waiting batch does not hold back, in a normal push.

    Called right after the pull that found the batch waiting
    (sync_rekey._rekey_batch_conflict), so the server's history was checked.
    A batch that goes with a password or identity change is one unit with
    the account's keys and waits whole.
    """
    db = client._db
    batch = pending_states.rekey_batch(db)
    resp: dict = {"accepted": [], "conflicts": []}
    if client.has_pending_key_change() or batch.get("identity_rotation") or not batch.get("dek_map"):
        return resp
    held = held_back_ids(db, batch, client._user_id) | set(getattr(client, "_reseal_waits", None) or ())
    objects = [obj for obj in client._collect_dirty_objects() if obj["id"] not in held]
    too_large = {obj["id"] for obj in objects if payload_too_large(_payload_len(obj))}
    resp["conflicts"] = [
        {"id": obj_id, "error": "exceeds the server's 1 MiB limit per object"} for obj_id in sorted(too_large)
    ]
    key_epoch = int(db.get_meta("key_epoch") or "0")
    for chunk in split_for_push([obj for obj in objects if obj["id"] not in too_large]):
        part = client._send_push(chunk, False, key_epoch, {}, False, set())
        resp = {
            **part,
            "accepted": resp["accepted"] + list(part.get("accepted", [])),
            "conflicts": resp["conflicts"] + list(part.get("conflicts", [])),
        }
    return resp
