"""Granting and revoking a team member's access, shared by the CLI and the desktop GUI."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Callable, Optional

from .. import teamlog
from ..models import new_ulid
from . import oplock, outbox, pending_states, sync_core, unnamed_removal
from .crud import RekeyBlockedByConflicts
from .lost_log_key import lost_log_keys
from .lost_rekey_record import RemovedMemberIsBack
from .misplaced import SEALED_FOR_OTHERS
from .rekey_abandon import UNPULLED, meet_server
from .rekey_net import stay_lines
from .sync_client import CONFIRMED_MEMBER_KEYS_META
from .sync_limits import SyncUnitTooLarge
from .sync_writers import LOG_REFUSED_ENVELOPES_META, UNKNOWN_KEY_ENVELOPES_META
from .sync_common import (
    ADMIN_WAITS_FOR_LOG, NO_LOG_ADMIN_WAITS, SERVER_ROLLBACK_META, TEAM_LOG_REQUIRED, ServerError,
    queued_for_removal, server_error,
)
from .team_log_local import (
    TeamLogMismatch,
    discard_set_aside,
    local_team_state,
    projected_team_state,
    set_aside_changes,
    unlogged_folder_keys,
)
from .team_log_state import keep_aside

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from .crud import Vault
    from .sync_client import SyncClient


class RekeyPending(RuntimeError):
    """The member is revoked on the server; the folder re-key is not there yet."""


class QueuedRekeysBlocked(RekeyBlockedByConflicts):
    """Queued members whose folders hold open conflicts; the others were
    re-keyed (``done``) - review 526419e S4."""

    def __init__(
        self, done: dict[str, int], blocked: dict[str, list[str]],
        too_large: Optional[dict[str, str]] = None,
    ):
        super().__init__(sorted({oid for ids in blocked.values() for oid in ids}))
        self.done = done
        self.blocked = blocked
        # Review d150605 S1: members whose re-key the server can never take
        # (member -> the reason and the way out).
        self.too_large = too_large or {}


class MemberKeyUnconfirmed(RuntimeError):
    """The member's key fingerprint was never confirmed by this admin."""

    def __init__(self, user_id: str, fingerprint: str):
        super().__init__(
            f"The key fingerprint of member {user_id} has not been confirmed: "
            f"{fingerprint}. Compare it with the one the member sees "
            "('sezam fingerprint' on their device) before sharing a folder."
        )
        self.user_id = user_id
        self.fingerprint = fingerprint


@oplock.held  # review 8bc70f7 #3: the re-grant's batch and the check before it
def grant_member(
    vault: Vault,
    client: SyncClient,
    user_id: str,
    node_id: str,
    access_level: str = "read",
    confirm_fingerprint: Optional[Callable[[str], bool]] = None,
) -> str:
    """Share a folder's DEK with an approved member and push the envelope.

    The member must be active on the server (a pending invitee gets
    nothing) and the envelope is sealed for the encryption key pinned with
    the member's signing key. The first time, that pinned key is only what
    the server said, so its fingerprint must be confirmed out of band:
    ``confirm_fingerprint(fp)`` is asked, and without a yes nothing is sealed
    (MemberKeyUnconfirmed; review 688edcb, low). An envelope the server
    refuses is withdrawn locally, so the folder is never shown as shared
    when it is not. Returns the envelope id.
    """
    # S6: decided on the pulled log, as revoke_member (b18d7ac). On a stale
    # one the grant sealed for a member key the log has replaced (review
    # 688edcb #270) or under a folder key another admin's re-key superseded,
    # which the server refuses (409 team_log_envelope; Review 10 follow-up,
    # withheld_archive_then_a_stale_grant). Offline: the local log.
    # R12 (review 12, seed 7070707): that pull may pin the server's word for
    # the member on first contact (an object it signed); a fingerprint the
    # admin then refuses must not stay pinned either.
    pinned_before = vault.db.fetchone("SELECT 1 FROM known_keys WHERE user_id = ?", (user_id,)) is not None
    try:
        client.pull()
    except (RuntimeError, OSError) as exc:
        logger.warning("Grant to %s decided without a pull: %s", user_id, exc)
    if vault.db.get_meta(SERVER_ROLLBACK_META) is not None:
        # R12 seed 120504: the server went back. No push sends anything until
        # the full resync, which takes the server's state (rule (b)) and puts
        # a grant sealed now only in its saved file: reported done, the member
        # never got the folder.
        raise RuntimeError(
            "The server went back (restored from a backup), so nothing was shared: "
            "run 'sezam pull --full-resync' first, then share the folder again."
        )
    team = local_team_state(vault.db)
    if team is not None:
        return _grant_in_team_log(
            vault, client, team, user_id, node_id, access_level, confirm_fingerprint, pinned_before
        )
    # ROOT_CAUSE_PLAN S6.2 (INV-9): no grant outside the team log. Before, a
    # share sealed without a log went to the server as a bare envelope and a
    # later log had to adopt or withdraw it.
    raise RuntimeError(
        "The organisation has no team log yet: start it ('sezam team-log init') before sharing a folder."
    )


def _push_grant(vault: Vault, client: SyncClient, envelope_id: str) -> str:
    try:
        result = client.push()
    except (RuntimeError, OSError) as exc:
        raise RuntimeError(
            f"The access envelope was not sent ({exc}); it goes with the next push"
        ) from exc
    refused = [c for c in result.get("conflicts", []) if c.get("id") == envelope_id]
    if refused:
        vault.withdraw_unsent_grant(envelope_id)
        raise RuntimeError(f"The server refused the access envelope: {refused[0].get('error')}")
    return envelope_id


def _add_to_team_log(
    vault: Vault, client: SyncClient, user_id: str, confirm_fingerprint: Optional[Callable[[str], bool]],
    pinned_before: bool,
) -> None:
    from .team_migration import _member_keys, add_member

    if not any(u.get("id") == user_id and u.get("status") == "active" for u in client.list_users()):
        raise ValueError("Only an approved member can be given access to a folder")
    _, _, fingerprint = _member_keys(vault, client, user_id)
    confirmed = dict(vault.db.get_meta_json(CONFIRMED_MEMBER_KEYS_META) or {})
    if confirmed.get(user_id) != fingerprint and (
        confirm_fingerprint is None or not confirm_fingerprint(fingerprint)
    ):
        if not pinned_before:
            client.unpin_member_key(user_id)  # as for a grant before the log (review 7c10379)
        raise MemberKeyUnconfirmed(user_id, fingerprint)
    add_member(vault, client, user_id, lambda fp: fp == fingerprint)


def _grant_in_team_log(
    vault: Vault, client: SyncClient, team, user_id: str, node_id: str, access_level: str,
    confirm_fingerprint: Optional[Callable[[str], bool]],
    pinned_before: bool,
) -> str:
    """A grant once the organisation has a team log (docs/DESIGN_TEAM_LOG.md §4.3.1).

    The member and their key come from the log (an admin added them with a
    confirmed fingerprint), never from /api/users; the access is an
    ``access.set`` record that lands before the envelope, the first grant of a
    folder also records its key (``folder.key`` gen 0). An approved account
    the log never named is added first (ROOT_CAUSE_PLAN S6): its fingerprint
    is confirmed as for 'sezam team-log add-member', or MemberKeyUnconfirmed.
    """
    from .. import teamlog

    if not client.team_log_trusted(team):
        raise RuntimeError(
            "This device has not confirmed the fingerprint of the admin who founded the "
            "team log; nothing is shared until it has ('sezam team-log status')."
        )
    # docs/SYNC_SINGLE_SOURCE.md 3.5: decided on the log after this device's
    # queued changes land. On the server's log alone, a grant made while a
    # member's removal waited was sealed under the key that removal retires;
    # reported as "goes with the next push", it then never reached the member.
    projected = projected_team_state(vault.db, vault.db.get_meta("user_id"))
    member = projected.members.get(user_id)
    if member is None and user_id not in queued_for_removal(vault.db):
        _add_to_team_log(vault, client, user_id, confirm_fingerprint, pinned_before)
        team = local_team_state(vault.db)
        projected = projected_team_state(vault.db, vault.db.get_meta("user_id"))
        member = projected.members.get(user_id)
    if member is None or not member.active:
        if user_id in queued_for_removal(vault.db):
            raise ValueError("This member is queued for removal and gets no new key")
        raise ValueError(
            "Only a member of the team log can be given access to a folder "
            "('sezam team-log add-member')"
        )
    unnamed_removal.refuse_half_a_removal(projected, user_id)
    row = vault.db.fetchone(
        "SELECT d.id FROM nodes n JOIN deks d ON d.id = n.dek_id "
        "WHERE n.id = ? AND n.is_deleted = 0 AND d.node_id = n.id",
        (node_id,),
    )
    if row is None:
        raise ValueError("This folder has no key of its own to share")
    changes = []
    if not teamlog.is_team_folder(team, node_id):
        changes.append(("folder.key", {"folder": node_id, "dek_id": row["id"], "prev_dek_id": None}))
        # Review e443cbc R15 (goal #429): a folder below with a key of its own
        # goes into the log with it (unlogged_folder_keys); left out, every
        # client refused what it sealed, the admin's own items there too.
        # Those the log lacks, not the queue: another waiting grant that
        # records them may leave it (_withdraw_dead_envelopes), and the next
        # push sealed a private subfolder under this folder's key (R13 i23).
        changes.extend(
            ("folder.key", {"folder": folder, "dek_id": dek_id, "prev_dek_id": None})
            for folder, dek_id in unlogged_folder_keys(vault.db, team.dek_index, node_id)
            if folder != node_id
        )
    elif teamlog.current_key(projected, node_id) != row["id"]:
        raise RuntimeError(
            "This folder's key here is not its current key in the team log; pull first."
        )
    elif not teamlog.may_seal(projected, node_id):
        raise RuntimeError(
            "This folder waits for the re-key of a member's removal; nothing is sealed "
            "under its old key. Sync first ('sezam push'), then share it."
        )
    changes.append(("access.set", {"folder": node_id, "user_id": user_id, "level": access_level}))
    client.set_aside_refused_team_changes()  # a stale queued change does not refuse this one
    held = vault.db.fetchone(
        "SELECT id FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (row["id"], user_id)
    )
    current_level = team.access.get(node_id, {}).get(user_id)
    level_change = held is not None and current_level not in (None, access_level)
    # R16-N6: lowered from write to read, the log marks the folder stale and
    # nothing more is sealed under its key (teamlog.may_seal; the server
    # refuses it as 'folder waits for a re-key'); the re-key of the downgrade
    # (rekey_after_handover) seals the member's new envelope at 'read'.
    # R13 lost grant D: anything else replaces an envelope at another level,
    # also where the log has the level already, or nothing yet (a re-key by a
    # device whose log lacked the raise sealed it): the log decides, and
    # 'sezam grant-access ... --write', printed after a full resync, failed on
    # "already has read access".
    relevel = not level_change or access_level == "write"
    client.team_log_records(client.pending_team_changes() + changes)  # refused by the rules: nothing is made
    if not relevel:
        client.append_team_log(changes)
        return held["id"]
    # Only the level changes (review 8595ec1, R10-C: the way to show items a
    # founding hid): the member keeps the current key. R16-N5 (gate 26 on
    # 7429bfc): sent as the access.set alone, the envelope kept its old level;
    # every client and the server judge an envelope by the log's level
    # (envelope_valid), so the admin's other devices refused it, and a removal
    # made there never withdrew it - the removed member kept a live envelope.
    # The held envelope is replaced at the new level in the access.set's
    # atomic request, as a re-grant over a dead one.
    envelope_id = vault.grant_folder_access(
        node_id, user_id, bytes.fromhex(member.encryption_pk), access_level, relevel=relevel
    )
    if level_change and envelope_id == held["id"]:
        # Already at that level here and on the server (made so on this device).
        client.append_team_log(changes)
        return envelope_id
    # Review 1141a20 H4: the access.set (and a first folder.key) go only in
    # the atomic request of the envelope. Sent before it on their own, a
    # refused envelope left the member in the log, a recipient of every later
    # key, while the grant was reported refused.
    try:
        batch = pending_states.rekey_batch(vault.db)
        if envelope_id in batch.get("object_ids", []):
            # A re-grant replacing a dead envelope is already an atomic unit.
            pending_states.set_rekey_batch(vault.db, {
                **batch, "team_changes": [[kind, data] for kind, data in changes],
            })
        else:
            client.queue_team_grant(envelope_id, changes)
    except Exception:
        vault.withdraw_unsent_grant(envelope_id)
        raise
    return _push_grant(vault, client, envelope_id)


def queued_revocations(vault: Vault) -> list[str]:
    """Members revoked on the server whose folders still wait for their re-key."""
    return pending_states.revocation_queue(vault.db)


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def queue_revoked_holders(vault: Vault, client: SyncClient) -> None:
    """Queue the re-key of members revoked elsewhere whose envelopes this device holds.

    Stateful test SM23: the re-key finds a member's folders through the
    envelopes the device holds. Revoked from a device that had not seen the
    grant, nothing was re-keyed there, and the device that made the grant
    never learned it had to: the member's envelope stayed live and new items
    kept going under the key they had.
    """
    me = vault.db.get_meta("user_id")
    lost = dict(outbox.items(vault.db, outbox.WITHDRAWAL, outbox.HELD))
    # Only envelopes this account sealed: re-keying (and listing users) is the
    # granting admin's job, never a member's.
    holders = {
        row["user_id"] for row in vault.db.fetchall(
            "SELECT DISTINCT user_id FROM access_envelopes WHERE created_by = ? AND user_id != ?",
            (me, me),
        )
    }
    # Stateful test SM24a: and the members whose grant went without a re-key
    # while a folder here is still on that key.
    former = pending_states.withdrawn_holder_keys(vault.db)
    holders |= {u for users in former.values() for u in users}
    stale_removed = _stale_removed_members(vault)
    if not holders and not lost and not stale_removed:
        return
    # The member list is the admin's: first the server's team log, which says
    # who that is (INV-1). One that is not this device's raises its mismatch
    # (INV-7: the way out) instead of the "Admin required" its admin gets.
    team_logged = local_team_state(vault.db) is not None
    if team_logged:
        client._refresh_team_log()
        # Stateful test SM14 (R16-Z): a former admin's envelopes are the new
        # admin's to re-key (the handover re-keys them); the user list is not
        # this account's any more, and asking for it failed every push.
        if not teamlog.is_admin(local_team_state(vault.db), me):
            return
    try:
        users = client.list_users()
    except ServerError as exc:
        if not (vault.key_change_unpushed() and server_error(exc, 403)):
            raise
        # Review e443cbc R15 (goal #442): a rotation the server lost gives a
        # session that may only send it again, not list the users; the push
        # after it queues them. Only then: a rotation that merely failed to
        # go out still has a session that lists them, and a member another
        # admin revoked meanwhile must be withheld from a full resync's
        # re-seal (test_a_full_resync_does_not_reseal_a_member_queued_for_removal).
        return
    # R13 lost grant (A): and those the log holds as removed, though it never
    # named them before, whatever the server's list says.
    revoked = {u.get("id") for u in users if u.get("status") == "revoked"} | unnamed_removal.unnamed(vault.db)
    # Review 7c10379 R7-G (state machine: a revoked member keeps a live
    # envelope): one this account withdrew and a restored server holds live
    # again goes back in for the re-key, which withdraws it once more. Only
    # for a revoked member: an active one's stays ignored (review d615826 H2).
    revive = {
        envelope_id: row for envelope_id, row in sorted(lost.items())
        if row["user_id"] in revoked
        and vault.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (row["dek_id"],))
    }
    if revive:
        with vault.db.transaction():
            for envelope_id, row in revive.items():
                vault.db.execute(
                    "INSERT OR REPLACE INTO access_envelopes (id, dek_id, user_id, created_by, "
                    "access_level, encrypted_dek) VALUES (?, ?, ?, ?, ?, ?)",
                    (envelope_id, row["dek_id"], row["user_id"], me, row["access_level"],
                     bytes.fromhex(row["encrypted_dek"])),
                )
                outbox.sent(vault.db, outbox.ENVELOPE, envelope_id)
                outbox.sent(vault.db, outbox.WITHDRAWAL, envelope_id)
                vault.db.execute("DELETE FROM withdrawn_envelopes WHERE envelope_id = ?", (envelope_id,))
                holders.add(row["user_id"])
    queue = queued_revocations(vault)
    pending = (pending_states.rekey_batch(vault.db)).get("revoked_user_id")
    new = sorted((holders & revoked) - set(queue) - {pending})
    revived = {row["user_id"] for row in revive.values()}
    if [u for u in new if u not in revived] and team_logged:
        team = local_team_state(vault.db)
        new = [u for u in new if u in revived or _rekey_due(vault, team, me, u)]
    # Review 13 (06c2adf): after a reseed the server lost the re-key, and
    # this device the member's envelopes and its queue (full resync,
    # abandon-rekey): the log kept the folder waiting for the re-key, so
    # every write there was refused ('folder waits for a re-key') for good.
    new = sorted(set(new) | (_stale_removed_members(vault) - set(queue) - {pending}))
    if new:
        pending_states.set_revocation_queue(vault.db, queue + new)


def _stale_removed_members(vault: Vault) -> set[str]:
    """Members removed in the log who leave a folder waiting for its re-key,
    where this device holds the folder's current key (it can make the re-key)."""
    team = local_team_state(vault.db)
    if team is None or not teamlog.is_admin(team, vault.db.get_meta("user_id")):
        return set()
    found = set()
    for folder, users in team.stale.items():
        removed = {u for u in users if (m := team.members.get(u)) is None or not m.active}
        # R13 d15-sa review 5 B1: a row of the key is not enough; one this
        # device does not open queued the removal again on every push, whose
        # re-key then raised CryptoError.
        if removed and vault.db.fetchone(
            "SELECT 1 FROM deks WHERE id = ?", (teamlog.current_key(team, folder),)
        ) and vault.opens_key(teamlog.current_key(team, folder)):
            found |= removed
    return found


def _rekey_due(vault: Vault, team, me: str, user_id: str) -> bool:
    """Whether a member revoked elsewhere still holds a key of this account's
    that is some folder's current one (by the server's team log, ``team``).

    Conformance scenario client_revokes_member: another device of the account
    revoked the member and re-keyed. This device, not pulled yet, still held
    the member's envelope on the old key, queued the re-key again before its
    pull, and the team log refused it (folder_key_moved): the sync failed on
    every try and told the user to 'sezam abandon-rekey'. The pull withdraws
    the envelope; a key the log does not know is re-keyed as before."""
    keys = [row["dek_id"] for row in vault.db.fetchall(
        "SELECT DISTINCT dek_id FROM access_envelopes WHERE created_by = ? AND user_id = ?", (me, user_id)
    )]
    keys += [k for k in sorted(pending_states.withdrawn_holder_keys(vault.db, user_id)) if k not in keys]
    return sync_core.call("rekey_due", team=sync_core.team_input(team, me, keys), keys=keys)


def _rekey_without(vault: Vault, client: Optional[SyncClient], user_id: str) -> int:
    """The re-key after removing ``user_id``. Refused for a member an earlier
    re-key removed and the log lets in (rule P), a push goes first: it puts
    that removal back when this account's own record proves it
    (put_back_lost_own_rekeys); refused again, the admin removes them."""
    if client is None:
        return vault.rekey_after_revocation(user_id)
    client.pin_envelope_holder_keys(exclude=(user_id,))  # stateful test SM46
    try:
        return vault.rekey_after_revocation(user_id)
    except RemovedMemberIsBack:
        client.push()
        return vault.rekey_after_revocation(user_id)


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def finish_queued_revocations(vault: Vault, client: SyncClient) -> dict[str, int]:
    """Re-key and send the folders of every queued member, one batch at a time.

    Only one re-key batch can be pending, so it must land before the next one
    starts. A member leaves the queue only once their batch is accepted; the
    first push that fails raises and leaves the rest queued (a re-key already
    made stays pending). Returns folders re-keyed per member.

    A member whose folders hold open conflicts stays queued while the members
    after them are re-keyed; QueuedRekeysBlocked then names the waiting ones
    and carries the rest (review 526419e S4: the first one blocked them all).
    """
    client.flush_team_log()
    done: dict[str, int] = {}
    blocked: dict[str, list[str]] = {}
    too_large: dict[str, str] = {}
    redone: set[str] = set()
    pulled: set[str] = set()
    while True:
        queue = queued_revocations(vault)
        pending = pending_states.rekey_batch(vault.db)
        if not pending and vault.key_change_unpushed():
            break  # review 526419e V4: re-keyed after the password change landed
        waiting = [u for u in queue if u not in blocked and u not in too_large]
        user_id = pending.get("revoked_user_id") if pending else (waiting[0] if waiting else None)
        if user_id is None or user_id not in queue or user_id in too_large:
            break  # nothing queued, or an unrelated (or refused) batch waits
        if pending:
            client.requeued_rekey = None
            result = client.push()
            if pending_states.rekey_batch(vault.db):
                if result.get("rollback_warning") or result.get("rekey_waits"):
                    # Stateful test SM85: it waits for the full resync named;
                    # R16-Z SM26c: for the device holding the log's folder key.
                    break
                raise RuntimeError("The re-key batch was not accepted")
            if client.requeued_rekey == user_id and user_id not in redone:
                # Review 8595ec1 (#377, reviewer's seed): the push dropped a
                # batch another device of this account superseded, and the
                # member still holds an envelope. Counted as landed, they left
                # the queue and kept a live key: re-key again on the current
                # folder keys.
                redone.add(user_id)
                continue
            count = pending.get("folders_rekeyed", 0)
        else:
            try:
                count = _rekey_without(vault, client, user_id)
            except RekeyBlockedByConflicts as exc:
                blocked[user_id] = exc.object_ids  # nothing re-keyed; stays queued
                continue
            except (RemovedMemberIsBack, SyncUnitTooLarge) as exc:
                # Review d150605 S1: refused before a batch exists (it was made
                # and failed on every sync); the member stays queued and the
                # members after them go on.
                too_large[user_id] = str(exc)
                continue
            batch = pending_states.rekey_batch(vault.db)
            if batch.get("dek_map") and user_id not in pulled:
                # Review 4acfdde R11 #3: before its first send the batch meets
                # what the server holds (rekey_abandon.meet_server); one
                # another re-key superseded is dropped and the next round
                # re-keys what the member still holds on the current keys.
                # Marked first: if the pull fails, every push meets it (R16-Z).
                pulled.add(user_id)
                pending_states.set_rekey_batch(vault.db, {**batch, UNPULLED: True})
                if meet_server(client):
                    break  # the server went back: the batch waits for the full resync
                continue
            if count > 0 or pending_states.rekey_batch(vault.db):
                continue  # the batch is now pending: the next round sends it
        done[user_id] = count
        pending_states.set_revocation_queue(vault.db, [u for u in queued_revocations(vault) if u != user_id]
        )
    if blocked or too_large:
        raise QueuedRekeysBlocked(done, blocked, too_large)
    return done


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def finish_queued_into(
    vault: Vault, client: SyncClient, rekeyed: dict[str, int], blocked: dict[str, list[str]],
    too_large: Optional[dict[str, str]] = None,
) -> Optional[str]:
    """finish_queued_revocations, collecting the re-keyed and the members that
    wait for conflicts (``blocked`` is replaced) or whose re-key the server
    can never take (``too_large``, replaced) instead of raising for them.

    Review c02cc47 R17-N4 (INV-7 rule 1): a refused team log holds back only
    the queue, which is the team's part: the refusal is returned (the queue
    stays as it is) and the push of the personal tree goes on."""
    if too_large is None:
        too_large = {}

    def add(done: dict[str, int]) -> None:
        # A member re-keyed, then queued again for a re-sealed grant the
        # pre-send pull brought (R11 #3), reports both rounds, not the last.
        for user_id, count in done.items():
            rekeyed[user_id] = rekeyed.get(user_id, 0) + count

    try:
        queue_revoked_holders(vault, client)
        add(finish_queued_revocations(vault, client))
        blocked.clear()
        too_large.clear()
    except QueuedRekeysBlocked as exc:
        add(exc.done)
        blocked.clear()
        blocked.update(exc.blocked)
        too_large.clear()
        too_large.update(exc.too_large)
    except TeamLogMismatch as exc:
        return str(exc)
    return None


def _rekey_and_push(vault: Vault, client: SyncClient, user_id: str, rekey, done: dict[str, int]) -> bool:
    """One re-key after a handover, or over a lost key; False: the next has to wait."""
    if pending_states.rekey_batch(vault.db) or vault.key_change_unpushed():
        return False  # one batch at a time; after a password change lands
    try:
        count = rekey()
    except (RekeyBlockedByConflicts, RemovedMemberIsBack, SyncUnitTooLarge) as exc:
        logger.warning("Re-key of the folders %s made keys of or held as admin waits: %s", user_id, exc)
        return True
    if count:
        client.push()
        if not pending_states.rekey_batch(vault.db):  # else the next push sends it again
            done[user_id] = count
    return True


def finish_lost_key_rekeys(vault: Vault, client: SyncClient) -> dict[str, int]:
    """Admin: the next key of every team folder whose current key the server
    lost and this device never held (lost_log_key), one author's keys at a
    time. Before any other re-key: the log refuses one that replaces the key
    before the lost one. The caller holds the oplock (INV-6). Returns folders
    re-keyed per author of a lost key.
    """
    done: dict[str, int] = {}
    team = local_team_state(vault.db)
    if team is None or not teamlog.is_admin(team, vault.db.get_meta("user_id")) or not client.team_log_trusted(team):
        return done
    lost = lost_log_keys(vault, client, team)
    author = {key: team.folders[team.dek_index[key][0]][-1][1] for key in lost}
    for made_by in sorted(set(author.values())):
        keys = {key: old for key, old in lost.items() if author[key] == made_by}
        if not _rekey_and_push(vault, client, made_by,
                                lambda: vault.rekey_after_revocation(made_by, handover=True, lost=keys), done):
            break
    return done


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def finish_handover_rekeys(vault: Vault, client: SyncClient) -> dict[str, int]:
    """Admin: re-key the folders a former admin still holds only as admin.

    Review c78fd19 (R13-8): handing the role over left the former admin with
    every folder key they made and the log's write exception for them
    (``former_admins``) until a re-key nobody made. The new admin's push makes
    it, one former admin at a time, after the queued removals; folders with
    open conflicts or too large to send wait for a later push. Returns folders
    re-keyed per former admin.
    """
    from .. import teamlog

    done = finish_lost_key_rekeys(vault, client)
    team = local_team_state(vault.db)
    me = vault.db.get_meta("user_id")
    if team is None or not teamlog.is_admin(team, me) or not client.team_log_trusted(team):
        return done
    # Review e443cbc R15 (goal #429): a member lowered from write to read is
    # stale in the log the same way; the same re-key keeps their read access.
    downgraded = {
        u for users in team.stale.values() for u in users
        if (member := team.members.get(u)) is not None and member.active
    }
    # R16-N19: and members a share the log would not take left holding a key.
    leaked = {u for users in pending_states.leaked_grant_keys(vault.db).values() for u in users}
    candidates = {u for users in team.former_admins.values() for u in users} | downgraded | leaked
    for former in sorted(candidates - {me}):
        if not _rekey_and_push(vault, client, former, lambda: vault.rekey_after_handover(former), done):
            break
    return done


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def push_with_queued_revocations(vault: Vault, client: SyncClient) -> dict:
    """The push of 'sezam push' and the GUI (review c02cc47 R17-N4: one entry
    point): it also finishes the revocation queue (review 526419e S4: the GUI
    never did) and the re-key after an admin handover. Returns the push
    result plus ``rekeyed`` (member -> folders), ``blocked`` (member ->
    conflict ids), ``too_large``, ``handover_rekeyed`` (former admin, or who
    made a key the server lost -> folders) and, when a refused team log held the queue back,
    ``queue_refused`` (the refusal)."""
    rekeyed: dict[str, int] = {}
    blocked: dict[str, list[str]] = {}
    too_large: dict[str, str] = {}
    try:
        lost = finish_lost_key_rekeys(vault, client)  # else the queue's re-keys wait for the lost key
    except TeamLogMismatch:
        lost = {}  # the queue meets the same refusal and returns it; the personal tree goes out
    refused = finish_queued_into(vault, client, rekeyed, blocked, too_large)
    result = dict(client.push())
    refused = finish_queued_into(vault, client, rekeyed, blocked, too_large) or refused
    if refused:
        result["queue_refused"] = refused
    result["handover_rekeyed"] = {**lost, **finish_handover_rekeys(vault, client)}
    result["rekeys_not_here"] = rekeys_this_device_cannot_make(vault)
    batch = pending_states.rekey_batch(vault.db)
    if batch and not result.get("rekey_waits") and not result.get("rollback_warning"):
        # Deep run d11 (saq1), plan WP6: a re-key made above (after the
        # handover, or by the queue) is sent by a push of its own, whose
        # result is not this one; a wait it met is told now, not by a later
        # push.
        from .key_wait import rekey_wait
        from .reseal_plan import confirmed_team

        waits = rekey_wait(vault.db, confirmed_team(vault.db), batch, client._user_id)
        if waits is not None:
            result["rekey_waits"] = waits
    result["rekeyed"] = rekeyed
    result["blocked"] = blocked
    result["too_large"] = too_large
    return result


def rekeys_this_device_cannot_make(vault: Vault) -> dict[str, dict]:
    """R13 d15-sa review 5 B1: the team folders that wait for a re-key this
    admin device cannot make, because it does not open the folder's current
    key ({folder: {"dek_id", "holders"}}, holders: who else the log lets hold
    it). They are left out of the re-key (it raised CryptoError on every push
    before); the way out is the admin role to one of the holders
    (hand_over_admin lets it go), whose push makes the re-key."""
    from .key_wait import holders_of

    team = local_team_state(vault.db)
    me = vault.db.get_meta("user_id")
    if team is None or not teamlog.is_admin(team, me):
        return {}
    waiting = {}
    for folder in sorted(folder for folder, users in team.stale.items() if users):
        key = teamlog.current_key(team, folder)
        if vault.holds_unopenable_key(key):
            waiting[folder] = {"dek_id": key, "holders": [u for u in holders_of(team, key) if u != me]}
    return waiting


ORG_RECOVERY_REWRAP_WARNING = (
    "Warning: the server still holds the org recovery blob of the old password, so "
    "the shares do not work there (web) yet. The next 'sezam push' sends the new one; "
    "'sezam status' shows it while it waits."
)


def push_report(vault: Vault, result: dict) -> list[tuple[bool, str]]:
    """What ``push_with_queued_revocations`` did and what waits, as
    (is_warning, line): one list for 'sezam push' and the GUI's Finish
    Re-keys (review 9 E3: the GUI dropped the handover re-keys, the re-key
    waits, the rollback and org recovery warnings 'sezam push' shows)."""
    from .org_recovery_server import SUPERSEDED_NOTE
    from .personal_root import PERSONAL_ROOTS_WAITING_META
    from .sync_client import pull_warnings

    lines: list[tuple[bool, str]] = []
    if result.get("rollback_warning"):
        # Review 7c10379 Y7: nothing was sent and the push said only that.
        lines += [(True, w) for w in pull_warnings({"rollback_warning": result["rollback_warning"]})]
    if result.get("org_recovery_rewrap_pending"):
        lines.append((True, ORG_RECOVERY_REWRAP_WARNING))
    if result.get("org_recovery_superseded"):
        lines.append((True, f"Warning: {SUPERSEDED_NOTE}"))
    if vault.db.get_meta_json(PERSONAL_ROOTS_WAITING_META):
        # Review 4acfdde R11 (low): a server older than this app.
        lines.append((True,
            "Warning: your personal folder(s) stay on this device: the server is older than "
            "this app and takes no personal folder of a member yet ('sezam status')."
        ))
    # R17-N4: the personal tree went out; the team's part waits.
    for reason in dict.fromkeys((result.get("team_log_refused"), result.get("queue_refused"))):
        if reason:
            lines.append((True, f"Warning: the team's changes wait for the team log: {reason}"))
    if any(c.get("code") == TEAM_LOG_REQUIRED for c in result.get("conflicts") or []):
        waits = NO_LOG_ADMIN_WAITS if local_team_state(vault.db) is None else ADMIN_WAITS_FOR_LOG
        lines.append((True, f"Warning: {waits}"))
    blocked, too_large = result.get("blocked") or {}, result.get("too_large") or {}
    lines += [(True, f"Warning: {blocked_message(user_id, ids)}") for user_id, ids in blocked.items()]
    if result.get("rekey_waits"):
        lines.append((True, f"Warning: {result['rekey_waits']['message']}"))
    waits = set(result.get("reseal_waits") or ())
    move = [i for i in sorted(waits | {c["id"] for c in result.get("conflicts") or []}) if vault.waits_for_a_move(i)]
    if move:
        lines.append((True, f"Warning: {', '.join(move)} not sent. {SEALED_FOR_OTHERS}"))
    if waits - set(move):
        lines.append((True,
            f"Warning: {len(waits - set(move))} change(s) wait for their folder's new key, "
            "which this device does not hold yet; they go out with a later sync."
        ))
    lines += [(True, f"Warning: {line}") for line in stay_lines(vault.db)]
    lines += [
        (True, f"Warning: the re-key of revoked user {user_id} waits: {reason}")
        for user_id, reason in too_large.items()
    ]
    lines += [
        (True, f"Warning: team folder {folder} waits for a re-key this device cannot make (it does not "
               f"open the folder's key {wait['dek_id']}). Hand the admin role to a member who holds it "
               f"('sezam team-log hand-over USER_ID'; the team log lets "
               f"{', '.join(wait['holders']) or 'nobody else'} hold it); their next push re-keys it.")
        for folder, wait in (result.get("rekeys_not_here") or {}).items()
    ]
    lines += [
        (False, f"Re-keyed {count} folder(s) after revoking user {user_id}.")
        for user_id, count in (result.get("rekeyed") or {}).items()
    ]
    lines += [
        (False, f"Re-keyed {count} folder(s) the former admin {user_id} held." if user_id != vault.db.get_meta("user_id")
         else f"Re-keyed {count} folder(s) whose key the server had lost.")
        for user_id, count in (result.get("handover_rekeyed") or {}).items()
    ]
    return lines


def blocked_message(user_id: str, object_ids: list[str]) -> str:
    return (
        f"The re-key of revoked user {user_id} waits for unresolved sync conflicts "
        f"({', '.join(object_ids)}); settle them and push again."
    )


def _handover_rekey_before_removal(vault: Vault, client: SyncClient, team, user_id: str) -> None:
    """Make the handover re-key of a former admin before removing them.

    R16-N10 (TeamLogMachine deep run on 9ce3f9e): a folder key the former
    admin made reaches the admins only through their envelope, valid while
    they are active (teamlog.envelope_valid). Removed before the new admin's
    push re-keyed it (finish_handover_rekeys), no admin device could open the
    folder any more, nor re-key it for the removal. Not landed, the batch
    waits and the removal's re-key is queued behind it; the removal itself
    still goes now. The local log may predate the handover (another device
    of this account took it), so the log is read again first, and only for
    a former admin are the folders pulled.

    Manual stateful-deep 46855934415 (R19): with this device's password
    change or another batch not sent yet, the re-key was skipped and the
    removal went on, which ended the only envelope of the key. They go
    first now; if they cannot, the removal is refused while a folder still
    waits for this re-key (RekeyPending, nothing sent).
    """
    try:
        client._refresh_team_log()
        team = local_team_state(vault.db) or team
        if not any(user_id in users for users in team.former_admins.values()):
            return
        if pending_states.rekey_batch(vault.db) or vault.key_change_unpushed():
            try:
                client.push()  # the password change or the earlier batch goes first
            except (RekeyBlockedByConflicts, SyncUnitTooLarge, RuntimeError, OSError) as exc:
                logger.warning("The push before removing %s did not land: %s", user_id, exc)
        if pending_states.rekey_batch(vault.db) or vault.key_change_unpushed():
            team = local_team_state(vault.db) or team
            if teamlog.is_admin(team, vault.db.get_meta("user_id")) and vault._handover_rekey_rows(team, user_id):
                raise RekeyPending(
                    f"{user_id} was the admin for a while and made keys the admins hold only through "
                    "them; removed now, nobody could open those folders. Nothing was sent: "
                    "'sezam push' first, then remove them again."
                )
            return
        client.pull()
        team = local_team_state(vault.db)
        if pending_states.rekey_batch(vault.db) or team is None \
                or not teamlog.is_admin(team, vault.db.get_meta("user_id")):
            return
        if vault.rekey_after_handover(user_id):
            client.push()
    except RekeyPending:
        raise
    except (RekeyBlockedByConflicts, SyncUnitTooLarge, RuntimeError, OSError) as exc:
        logger.warning("The re-key after the handover of %s did not land before the removal: %s", user_id, exc)


@oplock.held  # INV-6: writes the revocation queue (oplock.require)
def revoke_member(vault: Vault, client: Optional[SyncClient], user_id: str) -> int:
    """Revoke ``user_id`` on the server, then re-key the folders they could open.

    The server revocation comes first and does not wait for the re-key: it
    stops the member at once (lockout review #8), while the re-key can be
    refused by a concurrent edit or a network error. A re-key that could not
    be sent stays pending, goes with the next push and raises RekeyPending.
    While an earlier member's re-key is pending, this member is queued and
    re-keyed right after it lands - here or by the next ``sezam push``
    (review 688edcb #8b: before, the member was revoked on the server but
    their folders were never re-keyed, while the message said they would be).
    Without a server only the local re-key runs. Returns the folders re-keyed.
    """
    if client is not None:
        # S6: another device of an admin may have granted the member a folder
        # since this one pulled. Decided on a stale log, the removal went out
        # as a bare revocation the server refuses for a logged member; and
        # without the envelopes the re-key cannot withdraw them (SM23). An
        # envelope of this account's to a member already removed that the
        # pull refused is queued for its re-key, which withdraws it (R16-N8).
        # A pull that fails (offline, as flush_team_log below) leaves the
        # removal decided on the local log and queued, as before the pull.
        try:
            client.pull()
            finish_lost_key_rekeys(vault, client)  # else this removal's re-key waits for the lost key
            queue_revoked_holders(vault, client)
        except (RuntimeError, OSError) as exc:
            logger.warning("Removal of %s decided without a pull: %s", user_id, exc)
        team = local_team_state(vault.db)
        member = team.members.get(user_id) if team is not None else None
        if member is not None and member.active:
            if not teamlog.is_admin(team, vault.db.get_meta("user_id")):
                # Deep run on 84d55f2 (also on 18c300f): an account the server
                # flags admin but the log does not hold as one cannot sign the
                # removal; before, the raw TeamLogError escaped. As the web.
                raise RuntimeError(
                    f"This account is not an admin in the team log, so it cannot remove {user_id}. "
                    "Pull first; if it still is not, an admin the team log names has to revoke."
                )
            unnamed_removal.note_removed_keys(client, team, user_id)
            _handover_rekey_before_removal(vault, client, team, user_id)
            # A signed member.remove (the server revokes the account with
            # it); kept for the next push if it cannot be sent now.
            _send_removal(vault, client, user_id, [("member.remove", {"user_id": user_id})])
            _forget_set_aside_removals(vault, user_id)
        elif team is None or not teamlog.is_admin(team, vault.db.get_meta("user_id")):
            client.revoke_user(user_id)
        else:
            _remove_unnamed(vault, client, team, user_id)
        _queue_refused_grants(vault, client, user_id)
    pending = pending_states.rekey_batch(vault.db)
    queue = queued_revocations(vault)
    if not pending and vault.key_change_unpushed():
        # Review 526419e V4: pushed with the password change, the re-key was
        # refused for good. It is queued and follows the push that sends it.
        if user_id not in queue:
            pending_states.set_revocation_queue(vault.db, queue + [user_id])
        raise RekeyPending(
            "The user is revoked on the server, but their folders are not re-keyed "
            "yet: this device's password change has to reach the server first. "
            "'sezam push' sends it and then re-keys the folders."
        )
    if (pending and pending.get("revoked_user_id") != user_id) or queue:
        if client is None:
            raise RuntimeError(
                "An earlier re-key is still pending; connect to the server and push it first"
            )
        if user_id not in queue:
            queue.append(user_id)
            pending_states.set_revocation_queue(vault.db, queue)
        try:
            if pending and pending.get("revoked_user_id") not in queue:
                client.push()  # the earlier member's batch has to land first
            return finish_queued_revocations(vault, client).get(user_id, 0)
        except QueuedRekeysBlocked as exc:
            if user_id in exc.done:
                return exc.done[user_id]  # an earlier member waits for conflicts
            reason = exc.too_large.get(user_id) or next(iter(exc.too_large.values()), None)
            raise RekeyPending(
                "The user is revoked on the server, but their folders are not re-keyed: "
                f"{reason or exc}"
            ) from exc
        except Exception as exc:
            raise RekeyPending(
                "The user is revoked on the server, but their folders are not re-keyed "
                f"on the server yet ({exc}): an earlier member's re-key has to land "
                "first. Both stay queued and are sent with the next push."
            ) from exc
    try:
        if pending:
            rekey_count = pending.get("folders_rekeyed", 0)
        else:
            rekey_count = _rekey_without(vault, client, user_id)
        if client is not None and (pending or rekey_count > 0):
            client.push()
    except (RekeyBlockedByConflicts, SyncUnitTooLarge) as exc:
        if client is None:
            raise
        # Review e4cd15a #3 (and d150605 S1 for an item too large to send):
        # queued, so the next push re-keys once the
        # conflicts are settled (nothing was re-keyed yet).
        if user_id not in queue:
            pending_states.set_revocation_queue(vault.db, queue + [user_id])
        raise RekeyPending(
            f"The user is revoked on the server, but their folders are not re-keyed: {exc}"
        ) from exc
    except Exception as exc:
        if client is None:
            raise
        raise _rekey_not_sent(vault, user_id, exc) from exc
    return rekey_count


def _send_removal(vault: Vault, client: SyncClient, user_id: str, changes: list) -> None:
    client.queue_team_changes(changes)
    try:
        client.flush_team_log()
    except (RuntimeError, OSError) as exc:
        queue = queued_revocations(vault)
        if user_id not in queue:
            pending_states.set_revocation_queue(vault.db, queue + [user_id])
        raise RekeyPending(
            f"The server has NOT confirmed removal of {user_id} ({exc}). "
            "Removal stays queued and locally blocked; retry 'sezam push'."
        ) from exc


def _forget_set_aside_removals(vault: Vault, user_id: str) -> None:
    """The log holds the removal now: one it did not take before is done. Left
    aside, it withheld the keys from the member let in again later."""
    member = local_team_state(vault.db).members.get(user_id)
    if member is not None and not member.active:
        done = [number for number, item in enumerate(set_aside_changes(vault.db), 1)
                if item["change"][0] in ("member.add", "member.remove") and item["change"][1]["user_id"] == user_id]
        if done:
            discard_set_aside(vault.db, done)


def _remove_unnamed(vault: Vault, client: SyncClient, team, user_id: str) -> None:
    """Remove a member the log does not hold as one (unnamed_removal): the
    server may have lost, or cut, the records that let them in. Signed as their
    member.add and member.remove in one append, so that every device takes it
    from the log. Without a record the desktop re-keyed nothing, and a device
    with the longer log let them in again.

    The member.add names the keys the log named before, or keys nobody holds
    (teamlog.removal_keys): never the server's word for them, and nothing is
    sealed to them. An invitation nobody approved is no member anywhere and is
    revoked on the server alone, as before; an account a key was sealed to is
    none, whatever the server calls it. One the log removed is not removed
    again when the server revoked it too, or knows no such account; one it
    calls active was let in again in the part the log lost."""
    unnamed_removal.note_removed_keys(client, team, user_id)
    status = next((u.get("status") for u in client.list_users() if u.get("id") == user_id), None)
    holds_a_key = vault.db.fetchone("SELECT 1 FROM access_envelopes WHERE user_id = ?", (user_id,)) or any(
        obj.get("target_user_id") == user_id for meta in (LOG_REFUSED_ENVELOPES_META, UNKNOWN_KEY_ENVELOPES_META)
        for obj in (vault.db.get_meta_json(meta) or {}).values())
    known = team.members.get(user_id)
    if (status in (None, "revoked")) if known else (status in (None, "pending") and not holds_a_key):
        client.revoke_user(user_id)
        return
    keys = teamlog.removal_keys(user_id) if known is None else {
        "signing_pk": known.signing_pk, "encryption_pk": known.encryption_pk}
    batch = new_ulid()  # set aside together or not at all
    pair = [["member.add", {"user_id": user_id, "role": "member", **keys, "_seen": "removed", "_batch": batch}],
            ["member.remove", {"user_id": user_id, "_batch": batch}]]
    try:
        _send_removal(vault, client, user_id, pair)
    except teamlog.TeamLogError as exc:
        # The log cannot hold it: kept aside, so that their folders are
        # re-keyed (unnamed_removal.unnamed) and 'sezam status' names it.
        refusal = str(exc)
        keep_aside(vault.db, pair, refusal)
    else:
        refusal = next((item["reason"] for item in client.set_aside_team_changes()
                        if item["change"][1].get("_batch") == batch), None)
    if refusal is None:
        _forget_set_aside_removals(vault, user_id)
        return
    client.revoke_user(user_id)
    raise RekeyPending(
        f"The server revoked {user_id} but the team log does not hold the signed removal ({refusal}), so another device "
        f"of yours may let them in again: run 'sezam revoke-user {user_id}' once more. Their folders are re-keyed "
        "with the next push."
    )


def _queue_refused_grants(vault: Vault, client: SyncClient, user_id: str) -> None:
    """Queue the removed member's re-key for a grant whose envelope this
    device refused and kept (sync_writers.LOG_REFUSED_ENVELOPES_META).

    R13 (r12 sa, review probe): the server lost its team log and took back
    this device's shorter copy, without a grant another device of the account
    had made; the member was removed here before that device made the grant
    again. The log named no access of theirs and this device held no envelope
    of theirs, so the removal re-keyed nothing: the member kept a live envelope
    of the folder's current key for as long as the other device stayed away.
    With the member removed, the pull judges the kept envelope again and holds
    it for the re-key (_apply_envelope, R16-N8), which this removal then makes.
    A pull that fails leaves it to the next sync, which does the same."""
    kept = vault.db.get_meta_json(LOG_REFUSED_ENVELOPES_META) or {}
    if not any(obj.get("target_user_id") == user_id for obj in kept.values()):
        return
    try:
        client.pull()
        queue_revoked_holders(vault, client)
    except (RuntimeError, OSError) as exc:
        logger.warning("The refused grant to %s waits for the next sync: %s", user_id, exc)


def _rekey_not_sent(vault: Vault, user_id: str, exc: Exception) -> RekeyPending:
    """Say what really happened to a re-key that did not land (review 526419e S7).

    "It stays pending" was said also when the re-key itself failed and nothing
    was pending - e.g. the vault locked under the background revocation.
    """
    try:
        pending = pending_states.rekey_batch(vault.db)
        if pending.get("revoked_user_id") == user_id:
            return RekeyPending(
                "The user is revoked on the server, but the folder re-key was not "
                f"synchronized ({exc}). It stays pending and is sent with the next push."
            )
        queue = queued_revocations(vault)
        if user_id not in queue:
            pending_states.set_revocation_queue(vault.db, queue + [user_id])
    except Exception:  # noqa: BLE001 - the vault is locked: nothing could be kept
        return RekeyPending(
            f"The user is revoked on the server, but their folders were NOT re-keyed ({exc}) "
            "and nothing is pending. Unlock the vault and revoke the user again."
        )
    return RekeyPending(
        f"The user is revoked on the server, but their folders are not re-keyed yet ({exc}). "
        "They are queued; the next push re-keys them."
    )
