"""This account's re-key the server took while its team log records were lost.

R13 deep run d15-sa (SecondAdminMachine). Device B of the admin account
removed member m7 and re-keyed folder F1 (K1 -> K2); the server took the batch
and its records (member.remove, folder.key) but the reply was lost. The
server then lost its team log, and device A put back its own copy, which
ended before B's two records. B's batch was later closed as sent (the server
held K2), so nothing ever sent those records again:

- the log named K1 current and m7 a member with write access, while the
  server's F1 and everything below it were sealed with K2, a key no log
  named: every device refused those copies ('sealed with a key the team log
  does not know');
- the re-key had withdrawn m6's envelope of K1 and given them K2, which the
  log did not know: m6 (read access) lost the folder;
- after the admin role went to m6 and m6 removed m7, m6 had to re-key K1,
  which it could no longer open: every sync of m6 raised CryptoError 'No
  authorized team envelope opens this key', and the folder waited for a
  re-key nobody could make.

``put_back_lost_own_rekeys``: the admin's device puts the records back
(INV-7, as log_put_back does for records its own copy holds). Only from what
this account made and the log lets it decide:

- the new key is this account's own (its KEK opens it) and its archive, under
  the new key, opens to exactly the key the log names current for the folder:
  the account's own re-key of that very key;
- the server holds the new key (its word only decides whether to try; the
  records are the admin's own decision and the log's rules judge them);
- only a removal's re-key the log still owes: the archive's removal tag
  (dek.archive_removed, keyed by the new key) names a member the log still
  lets in, who is removed with it (the re-key was this account's removal of
  them, lost with the log; the server's account status, restored with the
  log, is no proof either way), or one it removed who leaves the folder
  waiting for the re-key. A re-key that removed nobody (a handover's) stays
  as before: another device of the account may re-key the same folder
  meanwhile (pinned SecondAdminMachine@46, @60), and the new admin's handover
  re-key comes again;
- the tag is no secret of this account: the lost batch sealed the new key to
  every remaining member of the folder, and any of them can sign an archive
  under it carrying a tag for anyone (review 2 B1: a reader, with a lying
  server, made the admin remove a member of their choice, or put back a
  handover's re-key); and the signer of an archive proves nothing either
  (review 3 B1: a reseed re-sent Bob's archive under the admin's signature,
  a new admin device never saw Bob's, and it removed the member Bob chose).
  So the tag only links the new key to a member, and counts only for the
  member this account's own signed record of that re-key names. The re-key
  signs one 'rekey' audit record right after its keys, {"revoked_user": X}
  under a key of the account's own (the details' envelope names it: the
  audit key, or the page's root key), signed over its id, time and detail; it
  goes everywhere with that signature (a reseed re-sends only records that
  verify) and nobody else can make one. Its record is the first verified
  'rekey' record of this account at or after the new key's ULID time,
  within REKEY_RECORD_WINDOW_MS. The log has no time, so "after
  X's last admission" follows from the order instead: an admission before
  the removal is older than the record, and one after it would follow the
  lost member.remove in the log, so it was lost too (one that gave X the
  folder again sealed the new key to X: the envelope check below);
- no envelope of the new key this vault holds is for the member it removed
  (a member granted the new key again, as a readmission does, was not left
  removed): otherwise nothing is put back;
- the new key becomes current only if every envelope of it this vault holds
  is for a member the log (with this device's queued changes) lets hold it,
  and the folder waits for a re-key for nobody but the members the lost
  re-key removed. Review 1 B1: A revoked m6 after the loss, and the lost
  batch had sealed the new key to m6 while m6 was in (A's removal had
  already taken that envelope row out here); put back, the log said the
  folder was re-keyed past m6 and m6 held its current key for good. Then
  only the proven member.remove goes back, and the revocation re-key from
  the log's current key (which this device opens, checked first) re-keys
  the folder for all of them.

The member.remove is the account's own decision, proven by its own signed
record of the re-key; it is
put back without asking even if the admin, seeing the member listed after
the loss, meant to keep them (they can add them again). The push names it.

The web page (review 5 B1, correcting review 4's "not covered"): its
revocation (buildWebRekeyBatch) now signs the same 'rekey' record in its
atomic batch, so a removal it made whose records the server lost with its
log is put back here too. Without that record (the page signed none before,
or the record is withheld) it was an x1, not a gap: a reader who had not
pulled since the grant lost the folder, and once handed the admin role
every sync of theirs raised CryptoError. What does not rest on the record:
the handover seals the folder's current key to the new admin when this vault
holds no envelope of it for them (team_migration.hand_over_admin), a re-key
the admin cannot make leaves the rest of its push going and names the way
out (revocation.rekeys_this_device_cannot_make: the role to a member who
holds the key), and a new tab revoking again before the put-back seals
again the copies the lost re-key sealed (review 5 B2). The page seals the
record's details with the audit key the server labels so when that key is
its account's own and names no folder, else with the account's own root key
(review 6 B1: a server from before the label stores the audit key with no
scope, and an account made on the web has no audit key; the page signed no
record there and the item the lost re-key sealed was lost after a
handover). The phone revokes no member. What still fails closed: a record
the server withholds (a lying server), and a backward wall-clock jump
between the key's ULID time and the record's timestamp: nothing goes back.
"""

from __future__ import annotations

import hmac

import json
from typing import Optional

from nacl.exceptions import CryptoError
from ulid import ULID

from .. import teamlog
from ..crypto.aead import BlobKind, decrypt, parse_envelope
from ..models import bytes_to_ulid, ulid_to_bytes
from . import pending_states, unnamed_removal
from .dek import archive_removed
from .reseal_plan import confirmed_team
from .sync_common import logger


def _own_successors(client, team) -> dict[str, bytearray]:
    """{own key the log does not name: the key its own archive says it
    replaced}. Only keys this account's KEK opens (never one held through an
    envelope) and not one this device's pending re-key batch still sends."""
    db, dek_mgr = client._db, client._dek_mgr
    batch_new = set((pending_states.rekey_batch(db).get("dek_map") or {}).values())
    found: dict[str, bytearray] = {}
    for row in db.fetchall(
        "SELECT DISTINCT d.id FROM deks d JOIN dek_archive a "
        "ON a.replaced_by = d.id WHERE d.scope IN ('folder', 'tier2') ORDER BY d.id"
    ):
        new_id = row["id"]
        if new_id in team.dek_index or new_id in batch_new:
            continue
        try:
            # This KEK only: a key held through an envelope is not this account's.
            found[new_id] = dek_mgr.open_replaced_by_own(new_id)
        except (KeyError, CryptoError, ValueError):
            continue
    return found


class RemovedMemberIsBack(RuntimeError):
    """The log lets in a member this account's own re-key removed (rule P)."""


def removed_and_back(vault, team, dek_ids, withheld=()):
    """Yields (one of ``dek_ids``, member) for whom rule P speaks: the log lets
    in, this account's own re-key after that key removed, and this account did
    not let in again: it sealed no envelope to them after that re-key."""
    db, dek_mgr = vault._db, vault._dek_mgr
    successors = _own_successors(vault, team)
    for dek_id in dek_ids:
        chain, raws = [dek_id], {}
        for key_id in chain:
            raws[key_id] = raw = dek_mgr.unlock_dek(key_id) if successors else b""
            chain += [n for n, old in successors.items() if n not in chain and hmac.compare_digest(old, raw)]
        for key_id in chain[1:]:
            for archive in db.fetchall("SELECT id FROM dek_archive WHERE replaced_by = ?", (key_id,)):
                for user_id, member in team.members.items():
                    if member.active and user_id not in withheld and archive_removed(
                            archive["id"], key_id, bytes(raws[key_id]), user_id) and not any(
                            row["id"][:10] > archive["id"][:10] for row in db.fetchall(
                                "SELECT id FROM access_envelopes WHERE user_id = ? AND created_by = ? AND dek_id IN "
                                f"({','.join('?' * len(chain))})", (user_id, vault._user_id, *chain))):
                        yield dek_id, user_id


def refuse_if_removed_is_back(vault, team, dek_ids, withheld) -> None:
    """Rule P (DECISIONS.md D4 (2), leak L2): before ``dek_ids`` get new keys.

    This account's own archive under a key the log does not name says whom
    that re-key removed. The server lost the record, so its log lets the
    member in, and a re-key now would seal to them what was written since.
    They have to be removed again first (``withheld``: they are), unless this
    account let them in again: an envelope it sealed to them after that
    re-key. The tag alone is enough here: a false one costs one removal.

    So nothing seals a key to them by itself: that envelope would be the proof
    (I7: they rotated their identity, and the key sealed again for the new one
    brought them the next key too)."""
    for _dek_id, user_id in removed_and_back(vault, team, dek_ids, withheld):
        raise RemovedMemberIsBack(
            f"this account removed {user_id} before, but the team log on the server does not know "
            f"it and still lets them in; remove {user_id} again first ('sezam revoke-user {user_id}')")


# A re-key makes its keys, then signs its one 'rekey' record (crud._rekey_rows).
REKEY_RECORD_WINDOW_MS = 15 * 60 * 1000


def _own_rekey_removal(client, new_id: str) -> Optional[str]:
    """The member this account's own signed record of the re-key that made
    ``new_id`` names as removed, or None (a handover's re-key names a former
    admin; no record here; none verifies).

    Review 3 B1: a removal tag is no proof (any holder of the new key makes
    one, and a reseed re-sends the archive under this account's signature).
    The re-key signs one 'rekey' audit record right after it made its keys
    (detail {"revoked_user": X}, under a key of the account's own, opened by
    the key the details' envelope names), signed over
    its id, time and detail; a reseed re-sends only records that verify
    (reseed.py, _verify_audit_payload). The record of this re-key is the first such
    record of this account at or after the key was made (the key's ULID time,
    the same device's clock in the same call), within the window."""
    db, dek_mgr, me = client._db, client._dek_mgr, client._user_id
    try:
        start = ULID.from_str(new_id).milliseconds
    except ValueError:
        return None
    end = start + REKEY_RECORD_WINDOW_MS
    named = []
    for row in db.fetchall(
        "SELECT id, parent_ids, actor_id, action, encrypted_details, timestamp, signature FROM audit_log "
        "WHERE actor_id = ? AND action = 'rekey' AND timestamp >= ? AND timestamp <= ? ORDER BY timestamp, id",
        (me, start, end),
    ):
        try:
            # Its own signature (the actor, action and time are signed).
            record = client._verify_audit_payload(row["id"], client._serialize_audit_row(row))
            blob = record["encrypted_details"]
            detail = json.loads(decrypt(
                blob, dek_mgr.unlock_dek(bytes_to_ulid(parse_envelope(blob).dek_id)), ulid_to_bytes(row["id"]), 1,
                expected_blob_kind=BlobKind.AUDIT_DETAILS,
            ))
        except (KeyError, CryptoError, ValueError):
            continue
        removed = detail.get("revoked_user") if isinstance(detail, dict) else None
        named.append(removed if isinstance(removed, str) else None)
    # The first verified record is this re-key's: it decides.
    return named[0] if named else None


def _team_with_queue(client, team):
    """The log as this device's queued changes leave it (a member.remove
    queued, not sent yet, already leaves the folder waiting), or None when
    the rules refuse the queue (the push's flush refuses it the same way)."""
    pending = client.pending_team_changes()
    if not pending:
        return team
    try:
        return teamlog.replay(client.team_log_records(pending), team)
    except teamlog.TeamLogError:
        return None


def _lost_rekey(client, team, folder: str, me: str, successors: dict[str, bytearray]) -> list[list]:
    """The records of this account's re-key of ``folder``'s current key the
    log lacks: [member.remove..., folder.key], or [] when there is none; only
    [member.remove...] when someone else the log does not let hold the
    folder's key may hold the new one. ``team`` is the log with this device's
    queued changes."""
    db, dek_mgr = client._db, client._dek_mgr
    current = teamlog.current_key(team, folder)
    try:
        # Cached by the key manager: not zeroed here. This device opens the
        # current key, so the revocation re-key a removal-only put-back leaves
        # owed is one it can make (never rekey_after_revocation's unopenable key).
        current_raw = dek_mgr.unlock_dek(current)
    except (KeyError, CryptoError, ValueError):
        return []
    found = [new_id for new_id, replaced in successors.items() if hmac.compare_digest(replaced, current_raw)]
    if len(found) != 1:
        return []
    new_id = found[0]
    new_raw = dek_mgr.unlock_dek(new_id)
    # Review 2 and 3 B1: any member holding the new key can make a removal
    # tag and sign an archive carrying it, and a reseed re-sends that archive
    # under this account's signature. The tag counts only for the member this
    # account's own signed record of the re-key names, which nobody else can
    # make or re-sign.
    recorded = _own_rekey_removal(client, new_id)
    archives = [r["id"] for r in db.fetchall("SELECT id FROM dek_archive WHERE replaced_by = ?", (new_id,))]
    tagged = {
        user_id for user_id in team.members
        if user_id != me and user_id == recorded
        and any(archive_removed(archive_id, new_id, bytes(new_raw), user_id) for archive_id in archives)
    }
    removed = sorted(user_id for user_id in tagged if team.members[user_id].active)
    stale = set(team.stale.get(folder, ()))
    if not removed and not tagged & (stale | unnamed_removal.unnamed(db)):
        # Only a removal's re-key the log still owes: one that removed nobody
        # the log lets in (a handover's, untagged) stays as before. A member
        # removed while the log did not name them (R13 lost grant A) leaves
        # nothing waiting, and the log did not name this folder then either:
        # its lost key, made again, froze it for good.
        return []
    holders = {
        r["user_id"] for r in db.fetchall(
            "SELECT DISTINCT user_id FROM access_envelopes WHERE dek_id = ? AND user_id != ?", (new_id, me))
    }
    if holders & set(removed):
        # The member the re-key removed holds the new key again (a readmission
        # the log lost): not left removed, nothing goes back.
        return []
    reply = client._request("POST", "/api/objects/held", {"ids": [new_id]}, auth=True) or {}
    if not any(
        obj.get("id") == new_id and obj.get("object_type") == "dek" and not obj.get("is_deleted")
        for obj in reply.get("objects") or []
    ):
        return []
    removals = [["member.remove", {"user_id": user_id}] for user_id in removed]
    if stale - tagged or any(
        not (team.access.get(folder, {}).get(user_id) or teamlog.is_admin(team, user_id)) for user_id in holders
    ):
        # Review 1 B1: someone the log does not let hold the folder's key may
        # hold the new key (the lost batch sealed it while they were in; a
        # removal since took the envelope row out here): it never becomes
        # current. The proven removal goes back alone, and the revocation
        # re-key from the current key re-keys the folder for all of them.
        return removals
    return removals + [["folder.key", {"folder": folder, "dek_id": new_id, "prev_dek_id": current}]]


def puts_back(client, team, folders) -> set[str]:
    """Those of ``folders`` whose lost re-key the next push puts back."""
    successors = _own_successors(client, team)
    try:
        return {f for f in folders if successors and _lost_rekey(client, team, f, client._user_id, successors)}
    finally:
        for raw in successors.values():
            raw[:] = bytes(len(raw))


def put_back_lost_own_rekeys(client) -> int:
    """Queue the records of this account's re-keys the server's team log lost
    (see the module docstring). Only on a device of the log's admin; returns
    the folders put back."""
    db, me = client._db, client._user_id
    team = confirmed_team(db) if client._dek_mgr is not None else None
    if team is None or not teamlog.is_admin(team, me) or not client.team_log_trusted(team):
        return 0
    successors = _own_successors(client, team)
    if not successors:
        return 0
    put_back = 0
    try:
        for folder in sorted(team.folders):
            # The log with what is queued, again after each put-back: one
            # removal re-keyed every folder of the member, it goes once; a
            # queued folder.key moved the folder's current key, so a lost
            # re-key can only follow it (prev), never go over it.
            queued_team = _team_with_queue(client, team)
            if queued_team is None:
                break
            changes = _lost_rekey(client, queued_team, folder, me, successors)
            if not changes:
                continue
            try:
                client.queue_team_changes(changes)
            except teamlog.TeamLogError as exc:
                logger.warning("The re-key of folder %s the server's team log lost stays out: %s", folder, exc)
                continue
            logger.warning(
                "Put back the re-key of folder %s that the server's team log lost (%s)",
                folder, ", ".join(
                    f"{kind} {data['user_id']}" if kind == "member.remove" else kind for kind, data in changes),
            )
            put_back += 1
    finally:
        for raw in successors.values():
            raw[:] = bytes(len(raw))
    return put_back
