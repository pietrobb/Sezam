"""What a device seals again on a folder's current key, and who does it (plan WP3).

R13 deep run d12-sa1. A server restored to before a re-key holds a team
folder's items sealed with the key the re-key replaced, while the team log,
put back by the devices, still names the re-key. The reseal
(sync_rekey._reseal_under_successors) took its candidates from the mirror
("deks rows of scope folder bound to no folder") and, for another writer's
item, asked the re-key's archive for proof that the key was replaced. A full
resync prunes both (the restored server serves neither), so nothing was
sealed again: the folder's items stayed on the replaced key, on the server and
on the owner's desktop, and no other device ever showed them.

Here the log decides (INV-1, INV-9):

- ``replaced_in_log``: a key the confirmed team log names an earlier
  generation of its folder, or one this device's own unsent re-key batch
  replaces (the log after that batch lands), is a candidate. The target is
  the core's ``reseal_targets`` answer with the confirmed log
  (sync_rekey._successor_targets), not ``dek_archive``.
- Keys the log does not name (personal keys, folded keys, the personal root)
  keep the mirror rule and the archive proof (``DEKManager.successor_of``).
  The append-only lineage of review C12 is a follow-up
  (docs/ZNAME_OBMEDZENIA.md).
- ``may_reseal``: who seals again (review C13), today's rules kept.
- ``server_holds_this_reseal``: the second desktop of the owner that sealed
  the same server copy again gives way to it (sibling lone-admin, review of
  its first pass).
"""

from __future__ import annotations

import struct
from typing import Iterable, Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import BlobKind, decrypt, parse_envelope
from ..models import bytes_to_ulid, ulid_to_bytes
from . import outbox, pending_states
from .sealed import open_sealed
from .sync_common import logger
from .team_log_local import local_team_state


def confirmed_team(db):
    """The confirmed team log, or None while this device waits for one (it
    left an earlier log: TeamLogMismatch). Then no key counts as named by
    the log and the mirror's rule decides, as before plan WP3; a pull or
    push in that state names the wait itself (INV-7)."""
    from .team_log_state import TeamLogMismatch

    try:
        return local_team_state(db)
    except TeamLogMismatch:
        return None


def batch_replaced(db) -> set[str]:
    """The keys this device's own unsent re-key batch replaces (old ids)."""
    return set((pending_states.rekey_batch(db).get("dek_map") or {}))


def replaced_in_log(team, batch_old: set[str], dek_id: str) -> Optional[bool]:
    """Whether ``dek_id`` is no longer its folder's current key in the
    confirmed team log ``team``, the own unsent re-key batch applied: True or
    False for a key the log names, None for one it does not name (a personal
    key: the mirror and its archives decide, as before)."""
    if team is None or dek_id not in team.dek_index:
        return None
    if dek_id in batch_old:
        return True
    folder = team.dek_index[dek_id][0]
    return teamlog.key_generation(team, folder, dek_id)[0] == "old"


class Candidates:
    """Which header keys the reseal seals away from (plan WP3), asked once
    per key. ``team`` is the confirmed log (None: none held)."""

    def __init__(self, db, team) -> None:
        self.team, self.batch_old = team, batch_replaced(db)
        # The mirror's rule, for the keys the log does not name.
        self.mirror = {row["id"] for row in db.fetchall(
            "SELECT id FROM deks WHERE scope = 'folder' AND node_id IS NULL")}
        self._asked: dict[tuple[str, bool], Optional[bool]] = {}
        self._admin: Optional[bool] = None

    def idle(self) -> bool:
        return not self.mirror and not self.batch_old and not (
            self.team is not None and any(len(gens) > 1 for gens in self.team.folders.values()))

    def logged(self, dek_id: str, tomb: bool = False) -> Optional[bool]:
        """replaced_in_log; for a tombstone only on the confirmed log's word
        (an unsent re-key batch decided itself which tombstones it carries)."""
        if (dek_id, tomb) not in self._asked:
            self._asked[(dek_id, tomb)] = replaced_in_log(self.team, set() if tomb else self.batch_old, dek_id)
        return self._asked[(dek_id, tomb)]

    def owns(self, foreign: set[str], user_id: Optional[str], target: str) -> bool:
        """Review C13 (``owner`` of may_reseal): this account owns the folder
        whose current key is ``target``. Today's rule is that the key is no
        key another account shares with this one (not in ``foreign``). For a
        key the confirmed log names that was the admin's: only an admin makes
        a team folder's keys. A key a member made as an interim admin is its
        own too, yet the member is no owner: it may not seal the admin's item
        again (a read grant cannot write at all; the server refused it on
        every push for good, review 1 B1). So the log decides: its admin."""
        if target in foreign:
            return False
        if self.team is None or target not in self.team.dek_index:
            return True
        if self._admin is None:
            self._admin = bool(user_id) and teamlog.is_admin(self.team, user_id)
        return self._admin

    def retired(self, blob: bytes, tomb: bool = False) -> Optional[bytes]:
        """The raw header key of ``blob`` when it is sealed again, else None.
        A tombstone under a key the log does not name stays (R18-H3)."""
        try:
            dek_id = parse_envelope(blob).dek_id
        except ValueError:
            return None
        named = self.logged(bytes_to_ulid(dek_id), tomb)
        if named is None:
            return dek_id if not tomb and bytes_to_ulid(dek_id) in self.mirror else None
        return dek_id if named else None


def retired_pair(db, team, batch_old: set[str], dek_id: str) -> bool:
    """For sync_rekey._successor_targets: a key the log replaced needs no
    mirror row (a full resync prunes it); one the log names current is not
    retired; one it does not name is retired when the mirror says so."""
    named = replaced_in_log(team, batch_old, dek_id)
    if named is not None:
        return named
    row = db.fetchone("SELECT scope, node_id FROM deks WHERE id = ?", (dek_id,))
    return row is not None and row["scope"] == "folder" and not row["node_id"]


def narrows_to(db, team, batch_old: set[str], dek_id: str, folder_id: str, current_id: Optional[str]) -> bool:
    """For sync_rekey._successor_targets: whether an item on ``dek_id``, a
    replaced key of a team folder it is not in, goes under ``current_id``, the
    key of the folder it is in: only if nobody reads it there who may not read
    it now (OtherReaders otherwise: it waits for the user's move). Carol
    removed from both folders, the own batch's key of the one it sits in took
    what the other one's readers alone may read (r2-launder review 1).
    Not directly in the root: a pull hangs there what it holds no folder of
    (the log is withheld), nobody moved it; the core is asked, as before."""
    from .misplaced import sealed_for_readers_here

    if folder_id == db.get_meta("root_node_id") or team is None or dek_id not in team.dek_index:
        return False
    return sealed_for_readers_here(db, team, dek_id, folder_id) and current_id is not None and not retired_pair(
        db, team, batch_old, current_id)


def may_reseal(*, mine: bool, owner: bool, folder_deleted: bool, trashed: bool,
               tombstone: bool, unsent: bool, current_held: bool) -> bool:
    """Review C13: who seals an item on a replaced key again, today's rules.

    - ``mine``: this device's own write (queued, or the version it sent is
      the one held): the writer seals its own items again.
    - ``owner``: this account owns the folder (Candidates.owns: the current
      key is not in ``foreign_dek_ids``, and for a key the log names this
      account is the log's admin): the folder's owner finishes the re-key
      for any writer's live item (capability review run 134).
    - Another writer's live item below a deleted folder is not sealed again
      as live (R15 #441: its re-seal revived the folder), unless this device
      deleted the folder and the item goes to the trash with it (``trashed``).
    - A foreign target (another account's folder) is never sealed here.
    - A tombstone is sealed again only while it is this device's own unsent
      delete (``unsent``: it goes out anyway, and goes out on the current key,
      not readable with the key a removed member holds), and only when the
      folder's current key is held here (``current_held``). Otherwise it
      stays on its key (R18-H3) and nothing waits for it. A delete the server
      already holds is not written again by anyone: sealed again it was a new
      write that raced another device's revival of the folder, and the
      settle's 'keep local' deleted the folder over the revival (pinned
      TeamLogMachine@66). key_store keeps its key (R1).
    """
    if tombstone:
        return current_held and mine and unsent
    if mine:
        return True
    if not owner:
        return False
    return trashed or not folder_deleted


def tombstone_opens(dek_mgr, row, old_id: str) -> bool:
    """Do the blobs of tombstone ``row`` (a nodes or entries row) open with
    ``old_id``? One that does not stays as it is (R18-H3) instead of failing
    the whole reseal."""
    blobs = [(row["encrypted_meta"], BlobKind.NODE_META)] if "parent_id" in row.keys() else [
        (row["encrypted_meta"], BlobKind.ENTRY_META), (row["encrypted_data"], BlobKind.ENTRY_DATA)]
    try:
        for blob, kind in blobs:
            open_sealed(bytes(blob), dek_mgr.unlock_dek(old_id), row["id"], row["version"], kind, deleted=True)
    except (CryptoError, KeyError, ValueError, TypeError):
        return False
    return True


def opens_here(dek_mgr, row, old_id: str, tomb: bool) -> bool:
    """Whether ``row`` can be sealed again: a tombstone by tombstone_opens, a
    live one if it opens whole. A damaged live item (a writer with the server
    makes one) failed every push and pull once its key was replaced."""
    if tomb:
        return tombstone_opens(dek_mgr, row, old_id)
    from .misplaced import opens_whole

    if opens_whole(dek_mgr, row, old_id):
        return True
    logger.warning("%s does not open or has no version left; it stays on its replaced key", row["id"])
    return False


def held_now(dek_mgr, ids: Iterable[str]) -> set[str]:
    """The keys of ``ids`` this device opens now: the authority check, the
    mirror, then the append-only key_store with ``held_key_use == Open``
    (DEKManager.unlock_dek). Not the mirror's ``deks`` rows, which a full
    resync prunes (d12-sa1)."""
    held = set()
    for dek_id in set(ids):
        try:
            dek_mgr.unlock_dek(dek_id)
        except (KeyError, CryptoError, ValueError):
            continue
        held.add(dek_id)
    return held


def _blobs(kind: str, meta: bytes, data: bytes) -> list[tuple[bytes, BlobKind]]:
    if kind == "node":
        return [(bytes(meta), BlobKind.NODE_META)]
    return [(bytes(meta), BlobKind.ENTRY_META), (bytes(data), BlobKind.ENTRY_DATA)]


def server_holds_this_reseal(client, obj: dict, payload: bytes) -> bool:
    """Is the queued write of folder or item ``obj["id"]`` no more than this
    device's own seal of what the verified pulled copy ``obj`` holds? Then
    the write is dropped and the caller applies the copy, as 'keep the
    server's copy' of a conflict does; True.

    Every desktop of the folder's owner that holds both keys seals the same
    server copy again, each at the same version with its own nonce. The one
    that sends second was refused ('conflict') and kept a conflict to settle
    by hand, one per item, with the same content on both sides.

    The pulled copy passed the pull's checks before it came here (signed by
    an account the team log lets write there, under the folder's current
    key: sync_writers._unauthorized_writes). Asked here: both sides live,
    the same parent, each blob sealed with the same key
    on both sides, the name's key the one the log names current for its
    folder, and the very same plaintext. Anything else, a key this device
    does not open included, stays the conflict it was (False): the user
    decides. A row of this device's unsent re-key batch stays queued (it
    carries the batch's new key; SecondAdminMachine@40).
    """
    kind, obj_id = obj["object_type"], obj["id"]
    if kind not in ("node", "entry") or client._dek_mgr is None:
        return False
    table, parent, data = (
        ("nodes", "parent_id", "NULL") if kind == "node" else ("entries", "node_id", "encrypted_data")
    )
    db = client._db
    row = db.fetchone(
        f"SELECT {parent} AS parent, version, is_deleted, encrypted_meta, {data} AS encrypted_data "
        f"FROM {table} WHERE id = ?", (obj_id,),
    )
    if row is None or row["is_deleted"] or obj.get("is_deleted"):
        return False
    if (row["parent"] or None) != (obj.get("parent_ref") or None):
        return False
    if obj_id in (pending_states.rekey_batch(db).get("object_ids") or []):
        return False
    if kind == "node":
        pulled_meta, pulled_data = payload, b""
    else:
        if len(payload) < 4 or 4 + struct.unpack(">I", payload[:4])[0] > len(payload):
            return False
        cut = 4 + struct.unpack(">I", payload[:4])[0]
        pulled_meta, pulled_data = payload[4:cut], payload[cut:]
    mine = _blobs(kind, row["encrypted_meta"], row["encrypted_data"] or b"")
    raw_id = ulid_to_bytes(obj_id)
    theirs = _blobs(kind, pulled_meta, pulled_data)
    try:
        name_key = bytes_to_ulid(parse_envelope(theirs[0][0]).dek_id)
        team = confirmed_team(db)
        found = team.dek_index.get(name_key) if team is not None else None
        if found is None or teamlog.current_key(team, found[0]) != name_key:
            return False
        for (held, blob_kind), (pulled, _kind) in zip(mine, theirs):
            dek_id = parse_envelope(held).dek_id
            if dek_id != parse_envelope(pulled).dek_id:
                return False
            dek = client._dek_mgr.unlock_dek(bytes_to_ulid(dek_id))
            if decrypt(held, dek, raw_id, row["version"], expected_blob_kind=blob_kind) != decrypt(
                    pulled, dek, raw_id, obj.get("version", 1), expected_blob_kind=blob_kind):
                return False
    except (CryptoError, KeyError, ValueError):
        return False
    logger.info(
        "The server holds %s %s sealed again as here (version %s); this device's own seal gives way",
        kind, obj_id, obj.get("version"),
    )
    # The seal given up was never a write the server took.
    for sent in ("object_sent_version", "object_sent_base"):
        db.execute(f"DELETE FROM {sent} WHERE object_id = ? AND version = ?", (obj_id, row["version"]))
    outbox.drop_write(db, obj_id)
    db.execute(f"UPDATE {table} SET version = 0 WHERE id = ?", (obj_id,))
    db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (obj_id,))
    client._push_cache.pop(obj_id, None)
    return True
