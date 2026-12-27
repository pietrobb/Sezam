"""Desktop copy of the signed team log (docs/DESIGN_TEAM_LOG.md §6-7, TL4).

The device keeps every record it accepted in ``team_log`` and replays them
with ``sezam.teamlog``. On every pull it fetches what came after its own
head; a server whose log is shorter, has another record at a seq this device
saw, or another genesis is refused (rollback / fork), never followed.

Trust anchor (§7): the genesis is pinned on first sight. It is trusted when
this account founded it or the founder's fingerprint is one this device
confirmed (``confirmed_member_keys``). Until then nothing is sealed to anyone
from the log (callers ask ``team_log_trusted``).
"""

from __future__ import annotations

import logging
from typing import Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from . import oplock, outbox, pending_states, sync_core, team_log_fork, team_log_withdrawn
from ..models import new_ulid
from .sync_common import (
    ATOMIC_BATCH_CONFLICT,
    KEY_ROTATION_REQUIRED,
    TEAM_LOG_HEAD_MOVED,
    TEAM_LOG_REFUSED,
    _batch_conflicts,
    _RevokedEnvelopesRefused,
    server_error,
)
from .team_log_state import (  # noqa: F401 - re-exported: callers import these from here
    GENESIS_META,
    CONFIRMED_GENESIS_META,
    ACCOUNT_ANCHOR_META,
    FORGOTTEN_GENESIS_META,
    _GENESIS,
    SERVER_WRAP_META,
    IDENTITY_CONTINUATION_META,
    _CONTINUATION_AAD,
    FETCH_PAGES,
    TEAM_LOG_APPEND_MAX,
    TEAM_LOG_WHOLE_MAX,
    MISMATCH_CAUSES,
    RISK_MARKER,
    LOST_LOG_HINT,
    TeamLogMismatch,
    queued_changes,
    _set_queued_changes,
    _drop_sent_changes,
    set_aside_changes,
    _set_aside,
    retry_set_aside,
    discard_set_aside,
    _refusal_from_server,
    LOCAL_DAMAGED_HINT,
    FORGOTTEN_DAMAGED_WAY_OUT,
    forgotten_genesis,
    readable_forgotten_genesis,
    local_team_state,
    no_log_held,
    held_team_head,
    team_key_ids,
    team_folder_at_or_above,
    unlogged_folder_keys,
    keys_below_team_folders,
    projected_team_state,
    received_envelope_sender,
    held_genesis,
    local_refusal,
    record_account_anchor,
    keep_identity_continuation,
    identity_continuation,
    drop_identity_continuation,
    kept_keypair_named,
    settle_lost_rotation_keys,
    member_keys_record,
    import_account_anchor,
    log_admins,
    founder_key_lineage,
    log_trusted,
    publishable_anchor,
    resolve_change,
    rekey_changes,
)

logger = logging.getLogger(__name__)

class TeamLogMixin:
    """Mixed into SyncClient (``_db``, ``_request``, ``_user_id``, ``_keypair``)."""

    # Set by team_migration.found_team_log around its pull: the user founding
    # the team's new log is the one who left the old one.
    _founding_team_log = False

    # ── Local copy ──────────────────────────────────────────────────

    def team_state(self) -> Optional[teamlog.TeamState]:
        """The replayed local log, or None while this device holds none."""
        if self._db.fetchone("SELECT 1 FROM team_log LIMIT 1") is None:
            # Founding the new log is the way out of left_earlier_log.
            return None if self._founding_team_log else no_log_held(self._db)
        return local_team_state(self._db)

    def _named_by_team_log(self, keypair) -> bool:
        """The local team log names this account as a current member with ``keypair``."""
        state = self.team_state()
        member = state.members.get(self._user_id) if state is not None else None
        return bool(member and member.active and member.signing_pk == bytes(keypair.signing_pk).hex())

    def _log_member_key_ring(self, user_id: str) -> tuple[bytes, ...]:
        """The signing keys the trusted team log named for member ``user_id``,
        the current one first; empty without a trusted log naming it.

        Manual stateful-deep 46855934415 on 7ec9040 (R19): after a reseed the
        emptied server has no account for a member until its own 'sezam
        server rejoin'. Another member's rejoin pulled the audit record of a
        re-key that member made while it was the admin; with no key pinned and
        none served the record was 'Invalid audit signature' and the rejoin,
        and every sync after it, failed. The log is where the server's keys are
        checked against anyway (_pin_log_member_keys); its key records link
        each key to the one before it, as the archived keys' certificates do."""
        try:
            state = self.team_state()
            trusted = state is not None and self.team_log_trusted(state)
        except (TeamLogMismatch, teamlog.TeamLogError):
            return ()
        member = teamlog.member_with_keys(state, user_id) if trusted else None
        if member is None:
            return ()
        named = [member.signing_pk]
        for row in self._db.fetchall("SELECT body FROM team_log ORDER BY seq DESC"):
            body = teamlog.parse_body(row["body"])
            data = body.get("data") or {}
            if (body.get("type") in ("member.add", "member.keys") and data.get("user_id") == user_id
                    and isinstance(data.get("signing_pk"), str) and data["signing_pk"] not in named):
                named.append(data["signing_pk"])
        return tuple(bytes.fromhex(pk) for pk in named)

    def _log_retired_key(self, user_id: str, signing_pk: bytes) -> bool:
        """The local log retired ``signing_pk`` although the server calls it current.

        A server restored from before the rotation (or lying) still serves the
        retired key; it vouches for nothing (capability run 294). The one
        exception: this account's own old key while this device re-sends its
        rotation the restore lost - this device signed that rotation with it and
        verifies its own history under it until the rotation lands. Every other
        device keeps refusing the key.
        """
        if not teamlog.signing_key_retired(self.team_state(), user_id, bytes(signing_pk).hex()):
            return False
        if user_id == self._user_id and bytes(signing_pk) == bytes(self._keypair.signing_pk):
            # Review 8595ec1 (R10-F): the account's own keypair here, the device
            # with the log's key lost. It reads its history (pushed before the
            # rotation: the server takes nothing else from a retired key) to
            # rotate to fresh keys on an admin's grant; others still refuse it.
            return False
        return not (
            user_id == self._user_id
            and self._rotation_authorizer == bytes(signing_pk)
            and self._pending_identity() is not None
        )

    def _server_lost_own_rotation(self, server_keypair, local) -> bool:
        """The local team log retired the server's keypair for the one held here."""
        state = self.team_state()
        member = state.members.get(self._user_id) if state is not None else None
        server_pks = (server_keypair.signing_pk.hex(), server_keypair.encryption_pk.hex())
        local_pks = (local.signing_pk.hex(), local.encryption_pk.hex())
        return (
            member is not None and member.active and server_pks != local_pks
            and (member.signing_pk, member.encryption_pk) == local_pks
            and all(state.seen_keys.get(pk) == self._user_id for pk in server_pks)
        )

    def _current_key_prover(self):
        """Signs the proof of the log's current key at a login with a retired one:
        the keys held here, or the kept ones the log names (kept_keypair_named)."""
        try:
            state = self.team_state()
        except TeamLogMismatch:
            state = None
        member = state.members.get(self._user_id) if state is not None else None
        if member is not None and member.signing_pk != self._keypair.signing_pk.hex():
            kept = kept_keypair_named(member.signing_pk, self._continuation_old_keypair())
            if kept is not None:
                try:
                    return kept.to_nacl_signing_key()
                finally:
                    kept.zeroize()
        return self._keypair.to_nacl_signing_key()

    def _server_lost_anchored_rotation(self, server_keypair, held) -> bool:
        """R12-N7d (review 12, seed 7070707): the server went back to a backup
        holding this device's keys from before its pending rotation, sealed
        before it had the anchor. Taking them over is the downgrade
        rebind_server_identity refuses, and every push stopped; the rotation
        goes out again from them, anchored."""
        if server_keypair.confirmed_genesis is not None or held.confirmed_genesis is None:
            return False
        old = self._pending_old_keypair()
        if old is None:
            return False
        try:
            return (old.signing_pk, old.encryption_pk) == (server_keypair.signing_pk, server_keypair.encryption_pk)
        finally:
            old.zeroize()

    def _server_lost_rotation_before_pending(self, server_keypair):
        """R16-N12: the pending rotation's old keypair when the server went back to
        a backup from before the committed rotation to it (the log names those
        keys, so the check against the held ones never matched: 401); else None."""
        old = self._pending_old_keypair()
        if old is not None and not self._server_lost_own_rotation(server_keypair, old):
            old.zeroize()
            return None
        return old

    def team_log_trusted(self, state: Optional[teamlog.TeamState] = None) -> bool:
        """Is the pinned genesis anchored (own, or the founder's key confirmed)?"""
        state = state or self.team_state()
        if log_trusted(self._db, self._user_id, self._keypair, state):
            return True
        # A pending identity rotation still anchors the log with its old key,
        # as does the kept one of a rotation taken over without the log.
        for old in (self._pending_old_keypair(), self._continuation_old_keypair()):
            if old is None:
                continue
            try:
                if log_trusted(self._db, self._user_id, old, state):
                    return True
            finally:
                old.zeroize()
        return False

    def _continuation_old_keypair(self):
        dek_mgr = getattr(self, "_dek_mgr", None)
        return identity_continuation(self._db, dek_mgr._kek if dek_mgr is not None else None, self._user_id)

    def continue_identity_in_log(self) -> None:
        """Link the account's current keys to the ones the log names.

        Review e443cbc R15 (goal #429): the server lost the log, and a device
        of this account that never held it rotated the identity: no
        member.keys. This device took the new keys over holding the old ones
        (IDENTITY_CONTINUATION_META) and signs that member.keys now, as the
        rotating device would have. Until then every pull and push stopped
        with 'founder is not confirmed'.
        """
        from .sync_common import TEAM_LOG_HEAD_MOVED, server_error

        for attempt in range(2):
            record = self._identity_link(self.team_state())
            if record is None:
                return
            if not self._token:
                self.authenticate()
            try:
                self._request("POST", "/api/team-log", {"records": [record]}, auth=True)
            except RuntimeError as exc:
                if attempt == 0 and server_error(exc, 409, TEAM_LOG_HEAD_MOVED):
                    self._refresh_team_log()  # puts back what the server lost, with the link
                    continue
                raise
            self.accept_own_team_log([record])
            drop_identity_continuation(self._db)
            return

    def _identity_link(self, state: Optional[teamlog.TeamState]) -> Optional[dict]:
        """member.keys from the kept keys onto ``state``, or None (dropped once moot)."""
        if self._db.get_meta(IDENTITY_CONTINUATION_META) is None:
            return None
        if self._pending_identity() is not None:
            # R16-N12: the server takes the link only with the rotation to the
            # held keys; it goes in that push (add_identity_team_record).
            return None
        old = self._continuation_old_keypair()
        if old is None:
            drop_identity_continuation(self._db)
            return None
        try:
            member = state.members.get(self._user_id) if state is not None else None
            if (
                member is None or not member.active
                or member.signing_pk != old.signing_pk.hex()
                or teamlog.signing_key_retired(state, self._user_id, old.signing_pk.hex())
            ):
                drop_identity_continuation(self._db)  # linked, or no longer this key's to link
                return None
            return member_keys_record(state, self._user_id, old, self._keypair)
        finally:
            old.zeroize()

    def _landed_rotation_link(self, state: teamlog.TeamState) -> Optional[dict]:
        """member.keys of this device's pending rotation the server took, or None.

        R16-Z SM19b: the rotation landed, its reply was lost, and the server
        then lost its log. Put back as this copy held it, the log gave the
        account the keys before the rotation: refused ('keys the account does
        not sign in with'), and every sync stopped for good.
        """
        if not self._signs_in_rotated:
            return None
        old = self._pending_old_keypair()
        if old is None:
            return None
        try:
            member = state.members.get(self._user_id)
            if member is None or not member.active or member.signing_pk != old.signing_pk.hex():
                return None
            return member_keys_record(state, self._user_id, old, self._keypair)
        finally:
            old.zeroize()

    def require_trusted_team_log(self) -> None:
        if self.team_state() is None and self._db.get_meta(CONFIRMED_GENESIS_META) is not None:
            # Review e443cbc R15 (goal #429): a pin without its log (the anchor
            # came with account keys taken over from another device, or
            # 'team-log confirm-founder' before the first pull) stopped every
            # push and invitation until a pull. The log is fetched and checked
            # against the pin here.
            self._refresh_team_log()
        if self.team_state() is None and self._db.get_meta(CONFIRMED_GENESIS_META) is not None:
            raise RuntimeError("The independently confirmed team log is not downloaded yet; pull it first.")
        if self.team_state() is not None and not self.team_log_trusted():
            raise RuntimeError(
                "The team log's founder is not confirmed on this device; "
                "compare their fingerprint out of band and use 'sezam team-log confirm-founder'."
            )

    def _store_team_log(self, records: list[dict], state: teamlog.TeamState) -> None:
        # The envelopes of a member these records remove lose their authority.
        self.carry_keys_of_removed({
            body["data"]["user_id"] for body in (teamlog.parse_body(r["body"]) for r in records)
            if body["type"] == "member.remove"
        })
        start = state.head_seq - len(records) + 1
        stored = {}
        for offset, record in enumerate(records):
            stored[start + offset] = teamlog.record_hash(record)
            self._db.execute(
                "INSERT INTO team_log (seq, body, sig, hash) VALUES (?, ?, ?, ?)",
                (start + offset, record["body"], record["sig"], stored[start + offset]),
            )
        team_log_withdrawn.note_stored(self._db, stored)
        if self._db.get_meta(GENESIS_META) is None:
            self._db.set_meta(GENESIS_META, state.genesis_hash)

    def _drop_access_removed_since(self, records: list[dict]) -> None:
        """A removal among ``records`` (pulled: made after everything waiting
        here) takes the access this device still has waiting for that member.

        R17-N8, capability finding 689: 0c5bf83 voided a waiting access.set
        only while the log held the member as removed. Another device of the
        admin removed Bob and later added him back: the raise to write waiting
        here went out with its envelope and gave back what the removal took
        (or, the removed member's folder waiting for its re-key, the server
        refused the batch on every push). What was queued after a queued
        removal of the member (a readmit made here) was made knowing it: kept.
        """
        removed = {
            body["data"]["user_id"] for body in (teamlog.parse_body(r["body"]) for r in records)
            if body["type"] == "member.remove"
        }
        if not removed:
            return

        def kept(changes: list) -> list[bool]:
            out, readmitted, handed = [], set(), set()
            own_id = self._db.get_meta("user_id")
            for kind, data in changes:
                if kind == "member.remove":
                    readmitted.add(data.get("user_id"))
                user_id, batch = data.get("user_id"), data.get("_batch")
                # R13 lost grant (A): so does it a member.add made again after
                # a fork (it carries no _seen, by which the core refuses any
                # other): sent, it let them in again. And a hand-over to them,
                # both halves; refused, it took the changes made again with it.
                taken = user_id in removed and user_id not in readmitted and (
                    kind == "access.set" or kind == "member.add" and "_seen" not in data
                    or kind == "member.role")
                if kind == "member.role" and data.get("role") == "admin":
                    if taken:
                        handed.add(batch)
                elif kind == "member.role" and user_id == own_id and batch in handed - {None}:
                    taken = True
                out.append(not taken)
            return out

        def note(change) -> None:
            logger.warning("A removal pulled from the team log takes the waiting %s %s", change[0], change[1])

        queued = queued_changes(self._db)
        keep = kept(queued)
        if not all(keep):
            for change, k in zip(queued, keep):
                if not k:
                    note(change)
            _set_queued_changes(self._db, [c for c, k in zip(queued, keep) if k])
        aside = set_aside_changes(self._db)
        keep = kept([item["change"] for item in aside])
        if not all(keep):
            _set_aside(self._db, [item for item, k in zip(aside, keep) if k])
        batch = pending_states.rekey_batch(self._db)
        changes = [list(c) for c in batch.get("team_changes") or []]
        keep = kept(changes)
        if not all(keep):
            for change, k in zip(changes, keep):
                if not k:
                    note(change)
            pending_states.set_rekey_batch(
                self._db, {**batch, "team_changes": [c for c, k in zip(changes, keep) if k]})
        self._withdraw_batch_envelopes_to(removed)
        for envelope_id, grant in sorted(self.pending_team_grants().items()):
            if all(kept(grant)):
                continue
            note(("grant", envelope_id))
            row = self._db.fetchone("SELECT dek_id, user_id FROM access_envelopes WHERE id = ?", (envelope_id,))
            if outbox.is_pending(self._db, outbox.ENVELOPE, envelope_id):
                self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                outbox.sent(self._db, outbox.ENVELOPE, envelope_id)
            elif row is not None:  # the server holds it alone (as a refused grant, _push_team_grants)
                pending_states.note_leaked_grant(self._db, row["dek_id"], row["user_id"])
            self.drop_team_grant(envelope_id)
            self._push_cache.pop(envelope_id, None)

    # ── Following the server ────────────────────────────────────────

    @oplock.held  # INV-6 (R17-L): restores, re-sends and withdraws, from any caller
    def _sync_team_log(self, server_head: Optional[dict]) -> Optional[teamlog.TeamState]:
        """Bring the local copy up to ``server_head`` (from the pull answer).

        Raises TeamLogMismatch when the server's log is not a continuation of
        what this device accepted. A damaged local copy (INV-7) is fetched
        again whole, held to the same pins: its genesis, and the head it saw
        (``held``), at whose seq the server's record must be the one stored.
        """
        held = None
        team_log_fork.wait_ended(self._db)  # a fork still refused names it again (follow_fork)
        _raise_refused(sync_core.call("team_log_head_check", head=server_head) or {})
        forgotten_genesis(self._db)  # unreadable: no fetch mends it (FORGOTTEN_DAMAGED_WAY_OUT)
        try:
            local = self.team_state()
        except TeamLogMismatch as exc:
            if exc.cause == "left_earlier_log":
                local = None  # the team's new log is followed below
            elif exc.cause != "local_damaged":
                raise
            else:
                local, held = None, held_team_head(self._db)
        pinned = self._db.get_meta(GENESIS_META)
        confirmed = self._db.get_meta(CONFIRMED_GENESIS_META)
        if local is not None and (server_head is None or server_head.get("seq", -1) < local.head_seq):
            # Restored from a backup (or moved): records this device accepted
            # are missing at the end. It puts them back; any other server log
            # (fork, another genesis, a refused upload) stays a mismatch below.
            restored = self._restore_server_team_log(local, server_head)
            if restored is not False:
                server_head = restored
        pins = [{"seq": held[0], "hashes": sorted(held[1])}] if held is not None else []
        plan = sync_core.call(
            "team_log_follow_plan", head=server_head, local=_tip(local), pins=pins, pinned_genesis=pinned,
            confirmed_genesis=confirmed, left_earlier_log=bool(forgotten_genesis(self._db)) and not self._founding_team_log,
        )
        if "check_served" in plan:
            self._refuse_as_served(server_head, plan["check_served"])
        if "none" in plan:
            return None
        try:
            _raise_refused(plan)  # went back, or differs at a head seen: maybe a fork to follow
            if "same" in plan:
                return local
            return self._catch_up_team_log(local, pins, server_head, plan["fetch"])
        except TeamLogMismatch as exc:
            if local is None or not sync_core.call("team_log_fork_follows", cause=exc.cause):
                raise
            adopted, reason = team_log_fork.follow_fork(self, local, server_head)
            if adopted is None:
                if reason:
                    raise TeamLogMismatch(f"{exc} It forks from this device's copy and is not followed: "
                                          f"{reason}.", exc.cause) from exc
                raise
            return adopted

    def _catch_up_team_log(self, local, pins: list, server_head: dict, fetch: dict) -> teamlog.TeamState:
        """Fetch the records the core's plan names and store them once the
        core accepts what they reach (core/src/teamlog/follow.rs)."""
        local_seq, upto = fetch["since"], fetch["upto"]
        state = local
        fetched: list[dict] = []
        error = None
        for _ in range(FETCH_PAGES):
            since = state.head_seq if state is not None else -1
            resp = self._request("GET", f"/api/team-log?since={since}", auth=True)
            # Appended after this pull's head: the next pull takes it (as the
            # page and the phone do, goal #440).
            records = (resp.get("records") or [])[:max(upto - since, 0)]
            if not records:
                break
            try:
                # prev of the first record must be this device's head: a fork
                # at an earlier seq is refused here.
                state = teamlog.replay(records, state)
            except teamlog.TeamLogError as exc:
                error = str(exc)
                break
            fetched.extend(records)
            if state.head_seq >= upto:
                break
        _raise_refused(sync_core.call(
            "team_log_follow_caught_up", head=server_head, since=local_seq, pins=pins,
            fetched=[teamlog.record_hash(r) for r in fetched], replay_error=error,
            state=_tip(state) or {"seq": -1, "hash": None, "genesis_hash": None},
            withdrawn=sorted(team_log_withdrawn.withdrawn(self._db)),
            admin_refusal=teamlog.admin_policy_refusal(state) if state is not None else None,
        ))
        with self._db.transaction(immediate=True):
            # Another process of this vault may have stored part of it meanwhile.
            stored = local.head_seq if local is not None else pins[0]["seq"] if pins else -1
            raced = self._local_head_seq() != stored
            if not raced:
                if pins:
                    self._db.execute("DELETE FROM team_log")  # the damaged copy, fetched again above
                self._store_team_log(fetched, state)
                if local is not None and not pins:  # ``fetched``: what was made after this copy
                    self._drop_access_removed_since(fetched)
        if raced:
            return self._sync_team_log(server_head)
        return state

    def _refuse_as_served(self, server_head: Optional[dict], check: dict):
        """The core's ``check_served`` (a cause that offers to forget the pin)
        held to the first record the server serves, never to its unsigned head
        alone (goal #440)."""
        records = self._request("GET", "/api/team-log?since=-1", auth=True).get("records") or []
        first = None
        if records:
            try:
                first = {"genesis": teamlog.replay(records[:1]).genesis_hash}
            except teamlog.TeamLogError as exc:
                first = {"error": str(exc)}
        _raise_refused(sync_core.call(
            "team_log_follow_served", check=check, head_shown=server_head is not None, first=first))

    def _put_back_lost_team_log(self, server_head: Optional[dict]) -> None:
        """A server restored from a backup gets the log records it lost now.

        Review 8595ec1 #4: the pull stops at the rollback (full resync), and a
        password change waiting to go out first is authorized by the recovery
        key the lost records name; without them it was refused for good.
        """
        if sync_core.call("team_log_head_check", head=server_head) is not None:
            return  # refused by _sync_team_log (malformed_head)
        local = self.team_state()
        if local is not None and (server_head is None or server_head.get("seq", -1) < local.head_seq):
            self._restore_server_team_log(local, server_head)

    def _restore_server_team_log(self, local: teamlog.TeamState, server_head: Optional[dict]):
        """Upload the records the server lost; its new head, or False.

        Only onto a server log that is a prefix of this device's: no log at
        all, or the same genesis and the same hash at the server's head.
        """
        server_seq = -1 if server_head is None else server_head.get("seq", -1)
        if server_head is not None:
            row = self._db.fetchone("SELECT hash FROM team_log WHERE seq = ?", (server_seq,))
            if (
                row is None or row["hash"] != server_head.get("hash")
                or server_head.get("genesis_hash") != local.genesis_hash
            ):
                return False
        rows = self._db.fetchall(
            "SELECT body, sig FROM team_log WHERE seq > ? AND seq <= ? ORDER BY seq",
            (server_seq, local.head_seq),
        )
        head = server_head
        # The server takes back no log naming keys this account does not sign
        # in with: the link to the ones taken over goes with it (R15, #429).
        link = self._identity_link(local) or self._landed_rotation_link(local)
        bodies = [teamlog.parse_body(r["body"]) for r in rows]
        start = 0
        # R13 i10: onto no log at all, the server takes another account's founding
        # only from the admin the upload ends with: it goes whole.
        whole = (server_head is None and bodies and bodies[0]["author"] != self._user_id
                 and teamlog.is_admin(local, self._user_id))
        while start < len(rows):
            # R17-L: a part ends nowhere inside a readmit (its share links).
            end = teamlog.restore_part_end(bodies, start, TEAM_LOG_WHOLE_MAX if whole else TEAM_LOG_APPEND_MAX)
            part = [{"body": r["body"], "sig": r["sig"]} for r in rows[start:end]]
            if link is not None and end >= len(rows):
                part.append(link)
            start = end
            try:
                head = self._request("POST", "/api/team-log/restore", {"records": part}, auth=True).get("head")
            except RuntimeError as exc:
                # 409: its head is not the one it announced (another device
                # put them back meanwhile, or a lie): the next pull compares again.
                level = logging.WARNING if server_error(exc, 409, TEAM_LOG_HEAD_MOVED) else logging.ERROR
                logger.log(level, "The server did not take back the team log records it lost: %s", exc)
                return False
            logger.warning("Put back team log records the server had lost (now at %s)", (head or {}).get("seq"))
            if start < len(rows) and any(
                b["type"] == "member.keys" and (b.get("data") or {}).get("user_id") == self._user_id
                for b in bodies[:start]
            ):
                # Stateful test (TeamLogMachine, p515 resync-log-went-back):
                # the server's log names this account's new key now and the
                # session proved the retired one; the next part signs in anew.
                self._token = None
        if link is not None:
            self.accept_own_team_log([link])
            drop_identity_continuation(self._db)
        if rows:
            # Review c78fd19 #2: the admin's own device puts back its lost
            # rotation; its session proved the key the log named before, which
            # is retired now. The next request signs in proving the log's key.
            self._token = None
        return head

    def _local_head_seq(self) -> int:
        row = self._db.fetchone("SELECT MAX(seq) AS seq FROM team_log")
        return row["seq"] if row is not None and row["seq"] is not None else -1

    # ── Changing the team ───────────────────────────────────────────

    def team_log_records(self, changes) -> list[dict]:
        """Sign ``changes`` ((type, data) pairs) onto the local head.

        A change the log already holds is left out (a resend after a lost
        reply). Raises TeamLogError when the rules refuse one: nothing is
        built that this device's own replay would not accept.
        """
        return [record for _, record in self._indexed_team_log_records(changes)]

    def _indexed_team_log_records(self, changes) -> list[tuple[int, dict]]:
        """``team_log_records`` with the index of the change each record is for."""
        self.require_trusted_team_log()
        state = self.team_state() or teamlog.TeamState()
        signing_key = self._log_signing_key(state)
        # R16-N2: a first grant's subfolder keys as this log has them now.
        first_keys = {d["folder"] for k, d in changes if k == "folder.key" and d.get("prev_dek_id") is None}
        below = set().union(*(
            keys_below_team_folders(self._db, state.dek_index, d["folder"])
            for k, d in changes if k == "access.set" and d["folder"] in first_keys
        ))
        records = []
        for index, (kind, data) in enumerate(changes):
            if kind == "folder.key" and data.get("prev_dek_id") is None and data["folder"] in below:
                continue
            resolved = resolve_change(state, kind, data)
            if resolved is None:
                continue
            record = teamlog.sign_record(teamlog.next_body(state, kind, self._user_id, resolved), signing_key)
            state = teamlog.replay([record], state)
            records.append((index, record))
        return records

    def _log_signing_key(self, state: teamlog.TeamState):
        """The key the log names for this account signs its records.

        Review e443cbc R15 (goal #429): while this device's identity rotation
        has not landed the log names the old key, and member.keys goes last
        (add_identity_team_record). A grant signed with the new key came
        before it: the device's own replay refused it (bad_signature) and
        the grant could not be made until the rotation was pushed.
        """
        member = state.members.get(self._user_id)
        if member is not None and member.signing_pk != self._keypair.signing_pk.hex():
            for old in (self._pending_old_keypair(), self._continuation_old_keypair()):
                if old is None:
                    continue
                try:
                    if old.signing_pk.hex() == member.signing_pk:
                        return old.to_nacl_signing_key()
                finally:
                    old.zeroize()
        return self._keypair.to_nacl_signing_key()

    def add_identity_team_record(self, records: list[dict]) -> list[dict]:
        """Rebuild the two-key proof on each CAS attempt, inside the epoch push."""
        from . import pending_states

        journal = pending_states.key_change_journal(self._db)
        if not journal.get("identity"):
            return records
        state = self.team_state()
        if state is None:
            return records
        if records:
            state = teamlog.replay(records, state)
        member = state.members.get(self._user_id)
        if member is None:
            return records
        spk = self._keypair.signing_pk.hex()
        epk = self._keypair.encryption_pk.hex()
        if (member.signing_pk, member.encryption_pk) == (spk, epk):
            return records  # The response was lost and the accepted record was pulled.
        old = self._pending_old_keypair()
        if old is None:
            raise RuntimeError("The team identity rotation has no old signing key")
        if old.signing_pk.hex() != member.signing_pk:
            # R16-N12: the rotation goes from the server's keys, the log names the kept ones.
            kept = kept_keypair_named(member.signing_pk, self._continuation_old_keypair())
            if kept is not None:
                old.zeroize()
                old = kept
        if teamlog.signing_key_retired(state, self._user_id, bytes(old.signing_pk).hex()):
            # Review 8595ec1 (R10-F): rotating away from a key the log already
            # retired (a restore, the device with the log's key lost) on an
            # admin's key-reset grant. Nobody holds the key that could sign
            # member.keys; the admin readmits the new keys instead.
            old.zeroize()
            return records
        try:
            record = member_keys_record(state, self._user_id, old, self._keypair)
            teamlog.replay([record], state)
            records.append(record)
            return records
        finally:
            old.zeroize()

    def pending_team_changes(self) -> list[list]:
        return queued_changes(self._db)

    def set_aside_team_changes(self) -> list[dict]:
        return set_aside_changes(self._db)

    def retry_set_aside_team_changes(self) -> tuple[int, list[dict]]:
        return retry_set_aside(self._db)

    def discard_set_aside_team_changes(self, numbers: Optional[list[int]] = None) -> list[dict]:
        return discard_set_aside(self._db, numbers)

    def _log_names_another_own_key(self, state: Optional[teamlog.TeamState]) -> bool:
        """The local log names another signing key of this account than the
        one it holds: an identity rotation taken over from another device that
        this copy of the log is not past yet."""
        own = state.members.get(self._user_id) if state is not None else None
        return own is not None and own.signing_pk != self._keypair.signing_pk.hex()

    def _refused_team_changes(self, changes) -> dict[int, str]:
        """Index -> reason of each change the rules refuse on the local head."""
        state = self.team_state() or teamlog.TeamState()
        # R13 (d9-sa91): judged with the key the records are built with
        # (_log_signing_key). While this device's own identity rotation waits,
        # the log names the old key, which the device holds; judged by nobody,
        # a change the log can never take (a re-key the server's log replaced
        # after a reseed, made again by a fork follow) stopped every push:
        # the builder refused it, nothing set it aside.
        signing_key = self._log_signing_key(state)
        own = state.members.get(self._user_id)
        if own is not None and own.signing_pk != signing_key.verify_key.encode().hex():
            # Review e443cbc R15 (goal #429): the log names a key of this
            # account the device does not hold (a rotation taken over, the
            # log not past it yet). Signed with the current key every change
            # failed as bad_signature and was set aside for good, though the
            # rules refuse none of them. They wait (flush_team_log pulls the
            # log first).
            return {}
        refused = {}
        lost_founding = None
        for index, (kind, data) in enumerate(changes):
            if lost_founding is not None:
                # Queued on that founding (there was no log): not onto another one.
                refused[index] = f"part of a founding that did not land: {lost_founding}"
                continue
            try:
                resolved = resolve_change(state, kind, data)
                if resolved is not None:
                    body = teamlog.next_body(state, kind, self._user_id, resolved)
                    state = teamlog.replay([teamlog.sign_record(body, signing_key)], state)
            except teamlog.TeamLogError as exc:
                refused[index] = str(exc)
                if kind == "genesis":
                    lost_founding = str(exc)
        return refused

    @staticmethod
    def _with_batch_partners(pending: list, refused: dict[int, str]) -> dict[int, str]:
        """``refused`` plus every change queued in one append with one of them.

        Review 4acfdde R11 #4: a readmit is member.remove + member.add of one
        member. With only the refused member.add set aside, the removal went
        out on its own: the member was removed, lost write_acl and share
        links, and a second readmit no longer found them. A hand-over
        (member.role twice) must not split either.
        """
        refused = dict(refused)
        for index in list(refused):
            batch = pending[index][1].get("_batch")
            if batch is None:
                continue
            for partner, (_kind, data) in enumerate(pending):
                if partner not in refused and data.get("_batch") == batch:
                    refused[partner] = f"goes with a refused change made with it: {refused[index]}"
        return refused

    def _set_aside(self, pending: list, refused: dict[int, str]) -> bool:
        """Move the ``refused`` changes of ``pending`` out of the queue."""
        if not refused:
            return False
        refused = self._with_batch_partners(pending, refused)
        with self._db.transaction(immediate=True):
            now = self.pending_team_changes()
            if now[:len(pending)] != pending:
                return False  # the queue changed meanwhile: the next flush looks again
            aside = set_aside_changes(self._db)
            for index in sorted(refused):
                logger.error("Team change %s set aside: %s", pending[index], refused[index])
                aside.append({"change": pending[index], "reason": refused[index]})
            _set_aside(self._db, aside)
            _set_queued_changes(self._db, [c for i, c in enumerate(now) if i not in refused])
        return True

    def set_aside_refused_team_changes(self) -> None:
        """A queued change the log no longer takes stops holding up the rest."""
        pending = self.pending_team_changes()
        if pending:
            self._set_aside(pending, self._refused_team_changes(pending))

    def _server_refused_team_changes(self, pending: list, exc: BaseException) -> dict[int, str]:
        """The queued change whose record the server refused (by seq), if it is one."""
        detail = _refusal_from_server(exc)
        if detail is None:
            return {}
        for index, record in self._indexed_team_log_records(pending):
            if teamlog.parse_body(record["body"])["seq"] == detail["seq"]:
                return {index: f"the server refused it: {detail.get('message') or detail}"}
        return {}

    @oplock.held
    def queue_team_changes(self, changes) -> None:
        """Keep ``changes`` for the next push; refused now if the rules would.

        Review c78fd19 #3: 'sezam revoke' queued while the GUI pushed; the
        push then emptied the whole queue and the member.remove was gone (CLI
        said removed). The queue is read and written in one BEGIN IMMEDIATE
        under the sync lock, so it waits for a push; a push removes only what
        it sent.
        """
        with self._db.transaction(immediate=True):
            self._queue_team_changes(changes)

    def fold_unlogged_folder_keys(self) -> None:
        """Below a team folder, no folder keeps a key the log does not know.

        Stateful run on ab915bc (goal #429): B made a subfolder, with a key
        of its own, in a folder whose grant (made on A) it had not pulled yet;
        the grant logged only the subfolders A knew (unlogged_folder_keys).
        Every client refuses what an unlogged key seals below a team folder,
        so each item put there stayed unpushed for good. As a move into a
        team folder does (moved_subtree_keys), what such a key seals is
        resealed under the folder's parent's key, which the folder then uses.
        A folder another device already folded only takes the parent's key
        here (nothing is sealed with its old one); logging the old key would
        have made it a team folder under a key that seals nothing.
        """
        from .personal_root import moved_subtree_keys, reseal_moved_subtree

        state, me = self.team_state(), self._db.get_meta("user_id")
        # Only an admin's devices make folder keys; a member holds rows of the
        # admin's it cannot open.
        if self._dek_mgr is None or state is None or not teamlog.is_admin(state, me):
            return
        # R13 r2-launder: a folder a pull moved here is no such subfolder; what
        # it held stays with its readers (personal_root.follow_pulled_move).
        self._follow_pulled_moves()
        projected = projected_team_state(self._db, me)
        missing = {
            folder
            for team_folder in projected.folders
            for folder, _ in unlogged_folder_keys(self._db, projected.dek_index, team_folder)
            if folder not in projected.folders
        }

        def outermost(folder: str) -> bool:
            row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))
            while row is not None and row["parent_id"] is not None:
                if row["parent_id"] in missing:
                    return False
                row = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (row["parent_id"],))
            return True

        for folder in self._unless_retired_signed(sorted(f for f in missing if outermost(f))):
            logger.warning("Folder %s below a team folder takes its parent's key", folder)
            try:
                with self._db.transaction(immediate=True):
                    parent = self._db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))["parent_id"]
                    changes = moved_subtree_keys(
                        self._db, folder, self._dek_mgr.get_dek_for_node(parent)[0], False, projected.dek_index
                    )
                    # Not the trash the server holds: a new device cannot tell a
                    # folder of the admin's own that a member's forged move put
                    # here, and sealed what he had deleted in it for the readers
                    # of the team folder (r2-launder review 2).
                    reseal_moved_subtree(self._db, self._dek_mgr, folder, changes, trash=False)
            except CryptoError:
                # #513 (stateful-deep 46519984300): the key is a former
                # admin's, made before it handed the role over; only its KEK
                # opens it. That admin folds it once the role is back.
                logger.warning("Folder %s keeps its key: this account cannot open it", folder)

    def _queue_team_changes(self, changes) -> None:
        self.set_aside_refused_team_changes()
        state = self.team_state()

        def seen(user_id: str) -> str:
            member = state.members.get(user_id) if state is not None else None
            return "absent" if member is None else ("active" if member.active else "removed")

        removed_here: set[str] = set()  # a re-add after its removal in one batch (readmit)
        pending = self.pending_team_changes()
        for kind, data in changes:
            if kind == "member.add":
                user_id = data["user_id"]
                data = {"_seen": "removed" if user_id in removed_here else seen(user_id), **data}
            elif kind == "member.remove":
                removed_here.add(data["user_id"])
            pending.append([kind, data])
        self.team_log_records(pending)  # TeamLogError: nothing is queued
        _set_queued_changes(self._db, pending)

    def pending_team_grants(self) -> dict[str, list]:
        return dict(outbox.items(self._db, outbox.TEAM_GRANT))

    def queue_team_grant(self, envelope_id: str, changes) -> None:
        """Keep a grant's ``changes`` to go with its envelope; refused now if the rules would."""
        self.set_aside_refused_team_changes()
        grants = self.pending_team_grants()
        grants.pop(envelope_id, None)
        queued = [change for kept in grants.values() for change in kept]
        added = [[kind, data] for kind, data in changes]
        self.team_log_records(self.pending_team_changes() + queued + added)
        with self._db.transaction():
            outbox.sent(self._db, outbox.TEAM_GRANT, envelope_id)
            outbox.put(self._db, outbox.TEAM_GRANT, added, envelope_id)

    def drop_team_grant(self, envelope_id: str) -> None:
        outbox.sent(self._db, outbox.TEAM_GRANT, envelope_id)

    def _push_team_grants(self) -> list[dict]:
        """Send each queued grant: its envelope and its log records, all or nothing.

        A refused grant is withdrawn here (it never was shared); one the server
        took alone before (R16-N19) stays, noted for its folder's re-key. One that
        could not be sent stays queued. After a lost reply the resend finds its
        records in the log and sends the envelope alone."""
        from .. import teamlog

        grants = self.pending_team_grants()
        if not grants:
            return []
        if self.has_pending_key_change():
            return []  # it goes after the key change landed
        refused = []
        key_epoch = int(self._db.get_meta("key_epoch") or "0")
        # Manual stateful-deep 46855934415 (R19, TeamLogMachine@55): a grant on
        # a key the log already replaced (this device's copy of the folder
        # still on it, a conflict waiting), or on a new key of this device's
        # re-key the server has not taken, was refused ('team log gives this
        # account no access to the key') and dropped: the member lost the
        # folder. It waits: once the folder is on the current key here it goes
        # there (_grant_again_on_successors), a dropped batch seals it again on
        # the folder's key.
        team = self.team_state()
        batch_keys = set((pending_states.rekey_batch(self._db).get("dek_map") or {}).values())

        def waits(dek_id: str) -> bool:
            logged = team.dek_index.get(dek_id) if team is not None else None
            if logged is None:
                return dek_id in batch_keys
            keys = team.folders.get(logged[0]) or []
            return bool(keys) and keys[-1][0] != dek_id
        for envelope_id, changes in sorted(grants.items()):
            row = self._db.fetchone(
                "SELECT ae.id, ae.dek_id, ae.user_id, ae.access_level, ae.encrypted_dek, "
                f"{outbox.pending(outbox.ENVELOPE, 'ae.id')} AS unsent "
                "FROM access_envelopes ae WHERE ae.id = ?",
                (envelope_id,),
            )
            if row is None:
                self.drop_team_grant(envelope_id)
                continue
            if waits(row["dek_id"]):
                continue
            try:
                if not row["unsent"] and not self.team_log_records(changes):
                    self.drop_team_grant(envelope_id)
                    continue
                result = self._send_push(
                    [self._envelope_object(row)], True, key_epoch, {}, False, {envelope_id},
                    team_changes=changes,
                )
                if result.get("rollback_warning"):
                    # R15 #441 (saved seed TeamLogMachine@7): the server was restored
                    # and applied nothing. Dropped as sent, the access.set was lost
                    # while the envelope stayed queued, and the full resync then
                    # sent it alone: refused on every push for good.
                    return refused
            except (RuntimeError, _RevokedEnvelopesRefused, teamlog.TeamLogError) as exc:
                if not (
                    isinstance(exc, (_RevokedEnvelopesRefused, teamlog.TeamLogError))
                    or isinstance(exc.__cause__, teamlog.TeamLogError)
                    or server_error(exc, 409, ATOMIC_BATCH_CONFLICT)
                    or server_error(exc, 400)
                    or str(exc) == "Atomic re-key batch was not fully accepted"
                ):
                    raise  # not sent: it stays queued for the next push
                if self._grant_waits_for_rejoin(exc, row, team):
                    continue
                logger.error("The server refused the grant %s: %s", envelope_id, exc)
                with self._db.transaction():
                    if row["unsent"]:
                        self._db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope_id,))
                    else:
                        pending_states.note_leaked_grant(self._db, row["dek_id"], row["user_id"])
                    self.drop_team_grant(envelope_id)
                self._push_cache.pop(envelope_id, None)
                refused.append({"id": envelope_id, "error": str(exc)})
                continue
            self.drop_team_grant(envelope_id)
        return refused

    def _grant_waits_for_rejoin(self, exc: Exception, row, team) -> bool:
        """R13 (default TeamLogMachine on the tl5 fix): a grant refused only
        because the server has no account for its member ('unknown target
        user': the server lost its database and the member has not rejoined).
        Withdrawn as refused, the member lost the folder, and on the reseed
        the refusal stopped it before its closing pull. A member the log names
        keeps the grant queued; it goes with the first push after the rejoin
        and 'status' names whom it waits for, as an envelope (R18-M7)."""
        conflicts = _batch_conflicts(exc) or _batch_conflicts(exc.__cause__)
        member = team.members.get(row["user_id"]) if team is not None else None
        if not conflicts or not all(c.get("error") == "unknown target user" for c in conflicts):
            return False
        if member is None or not member.active or not row["unsent"]:
            return False
        waiting = self._db.get_meta_json(pending_states.ENVELOPES_WAITING_FOR_REJOIN_META) or {}
        self._db.set_meta_json(
            pending_states.ENVELOPES_WAITING_FOR_REJOIN_META, {**waiting, row["id"]: row["user_id"]})
        self._push_cache.pop(row["id"], None)
        return True

    def send_handover(self, envelope_ids: list[str], changes: list) -> None:
        """An admin handover: the new admin's envelopes and the member.role
        records in one atomic request, or nothing (review 8bc70f7 M1; the
        server judges the envelopes on the log after the records). Not queued:
        a request that fails leaves no record to go out later on its own."""
        if not envelope_ids:
            self._send_team_records(
                lambda records: self._request("POST", "/api/team-log", {"records": records}, auth=True),
                changes,
            )
            return
        rows = [
            self._db.fetchone(
                "SELECT id, dek_id, user_id, access_level, encrypted_dek FROM access_envelopes WHERE id = ?",
                (envelope_id,),
            )
            for envelope_id in envelope_ids
        ]
        key_epoch = int(self._db.get_meta("key_epoch") or "0")
        result = self._send_push(
            [self._envelope_object(row) for row in rows], True, key_epoch, {}, False, set(envelope_ids),
            team_changes=changes,
        )
        if result.get("rollback_warning"):
            raise RuntimeError(result["rollback_warning"])  # nothing was handed over

    @oplock.held  # R17-L: 'team-log status', 'confirm-founder', 'forget-pin'
    def _refresh_team_log(self) -> None:
        if not self._token:
            self.authenticate()
        resp = self._request("GET", f"/api/team-log?since={self._local_head_seq()}", auth=True)
        self._sync_team_log(resp.get("head"))

    def team_log_refusal(self) -> Optional[TeamLogMismatch]:
        """Why this device refuses the server's team log now (INV-8: forgetting
        the pin asks this), or None: it follows the server's log."""
        try:
            self._refresh_team_log()
        except TeamLogMismatch as exc:
            return exc
        return None

    def _send_team_records(self, send, extra=()) -> None:
        """Build the pending changes (+ ``extra``) and ``send(records)``.

        The server appends only onto its head; when it moved, the log is
        pulled and the records built once more. On success they are stored
        here and the queue is emptied.
        """
        from .sync_common import TEAM_LOG_HEAD_MOVED, server_error

        self._send_queue_overflow(len(extra))
        for attempt in range(2):
            pending = self.pending_team_changes()
            records = self.team_log_records(pending + [list(c) for c in extra])
            try:
                result = send(records)
            except BaseException as exc:
                team_log_withdrawn.note_not_taken(self._db, records, exc)  # R16-H1
                if not isinstance(exc, RuntimeError):
                    raise
                if attempt == 0 and server_error(exc, 409, TEAM_LOG_HEAD_MOVED):
                    self._refresh_team_log()
                    continue
                if server_error(exc, 400, TEAM_LOG_REFUSED) and pending:
                    # A refusal is not an acknowledgement: dropping a removal
                    # would give this member the next generation's key again.
                    logger.error("The server refused queued team changes %s: %s", pending, exc)
                    # Keep the queue until the change is accepted or explicitly resolved.
                raise
            if records:
                self.accept_own_team_log(records)
            if pending:
                _drop_sent_changes(self._db, pending)
            return result
        raise AssertionError("unreachable")

    def _send_queue_overflow(self, extra: int) -> None:
        """Append the queue's head on its own while it exceeds one append.

        The server takes at most TEAM_LOG_APPEND_MAX records per request; a
        longer queue (founding a large organisation) was refused whole on
        every push. Each accepted part is stored and leaves the queue, so a
        failure keeps only what has not landed. The last part (with
        ``extra`` and an identity record) goes with the caller's request.
        """
        from .sync_common import TEAM_LOG_HEAD_MOVED, server_error

        moved = 0
        while True:
            pending = self.pending_team_changes()
            built = self._indexed_team_log_records(pending)
            if len(built) + extra + 1 <= TEAM_LOG_APPEND_MAX:
                return
            part = built[:TEAM_LOG_APPEND_MAX]
            records = [record for _, record in part]
            try:
                self._request("POST", "/api/team-log", {"records": records}, auth=True)
            except BaseException as exc:
                team_log_withdrawn.note_not_taken(self._db, records, exc)  # R16-H1
                if not isinstance(exc, RuntimeError):
                    raise
                if moved < 2 and server_error(exc, 409, TEAM_LOG_HEAD_MOVED):
                    moved += 1
                    self._refresh_team_log()
                    continue
                raise
            self.accept_own_team_log(records)
            with self._db.transaction(immediate=True):
                now = self.pending_team_changes()
                if now[:len(pending)] == pending:  # what another process queued meanwhile stays
                    _set_queued_changes(self._db, now[part[-1][0] + 1:])

    @oplock.held  # INV-6 (R15-P5): reads, sends and rewrites the queue
    def flush_team_log(self) -> None:
        """Send queued team changes on their own (before a push)."""
        if not self.pending_team_changes():
            return
        if not self._token:
            self.authenticate()
        if self._log_names_another_own_key(self.team_state()):
            # The changes are judged and built on the log that names this
            # account's current key (R15, goal #429).
            self._refresh_team_log()

        def post(records):
            if not records:
                return
            try:
                self._request("POST", "/api/team-log", {"records": records}, auth=True)
            except RuntimeError as exc:
                if not server_error(exc, 409, TEAM_LOG_HEAD_MOVED):
                    raise
                self._refresh_team_log()  # the next round judges the queue on it
                raise teamlog.TeamLogError(TEAM_LOG_HEAD_MOVED, None) from exc

        # Review 8595ec1 #2: a change the log or the server refuses is set
        # aside (status shows it), the rest goes out and the push goes on.
        for _ in range(len(self.pending_team_changes()) + 2):
            self.set_aside_refused_team_changes()
            if not self.pending_team_changes():
                return
            try:
                self._read_the_keys_of_who_is_removed()
                self._send_team_records(post)
                return
            except teamlog.TeamLogError:
                continue  # the log moved on (pulled on 409): what it no longer takes goes aside
            except RuntimeError as exc:
                if server_error(exc, 403, KEY_ROTATION_REQUIRED) and pending_states.key_change_pending(self._db):
                    # R13 finding 1114 (rec_f0): the server lost this account's
                    # identity rotation and signs it in for that alone; the
                    # push sends the rotation, the queue goes after it lands.
                    return
                if self._drop_refused_org_recovery(exc):
                    continue
                pending = self.pending_team_changes()
                if not self._set_aside(pending, self._server_refused_team_changes(pending, exc)):
                    raise
        raise RuntimeError("The queued team changes were refused again and again; see 'sezam team-log queue'.")

    def _read_the_keys_of_who_is_removed(self) -> None:
        """Before the removal of a former admin goes out: pull the folders' current
        keys this device does not open yet, while the log still lets it.

        R13 i21: C ordered a member's removal, which could not be sent. Another
        device made that member the admin for a while; they re-keyed the
        folders and handed the role back, and nobody had pulled that yet. C's
        next push sent the removal, which ended the only envelopes of those
        keys (R16-N10): no admin device opened the folders again. revoke_member
        pulls first; the queue goes out long after it. What the pull does not
        bring holds up no removal. Nobody else's removal waits for a pull: it
        stops them at once, also from a device behind a password change."""
        team = self.team_state()
        if team is None or self._dek_mgr is None:
            return
        removed = {data["user_id"] for kind, data in self.pending_team_changes() if kind == "member.remove"}
        for folder in sorted(f for f, former in team.former_admins.items() if former & removed):
            try:
                self._dek_mgr.unlock_dek(teamlog.current_key(team, folder))
            except (KeyError, CryptoError, ValueError):
                if warning := self.pull().get("rollback_warning"):
                    raise RuntimeError(warning)  # the full resync it names comes first
                return

    def accept_own_team_log(self, records: list[dict]) -> teamlog.TeamState:
        """Store records the server accepted (it answered 200 on them)."""
        local = self.team_state()
        state = teamlog.replay(records, local)
        with self._db.transaction(immediate=True):
            if self._local_head_seq() != (local.head_seq if local is not None else -1):
                # Another process pulled them (or more) meanwhile; the next
                # pull replays them from the server.
                return self.team_state()
            self._store_team_log(records, state)
        return state

    @oplock.held  # INV-6 (R15-P5): what is set aside is read before and after the send
    def append_team_log(self, changes) -> teamlog.TeamState:
        """Queue ``changes`` and send them now; kept for the next push if that fails.

        Raises RuntimeError when the log or the server refused one of them
        (it is set aside, not lost: 'sezam team-log queue').
        """
        before = len(self.set_aside_team_changes())
        if len(changes) > 1:
            batch = new_ulid()  # set aside together or not at all (review 4acfdde R11 #4)
            changes = [(kind, {**data, "_batch": batch}) for kind, data in changes]
        self.queue_team_changes(changes)
        self.flush_team_log()
        def plain(change) -> list:
            return [change[0], {k: v for k, v in change[1].items() if not k.startswith("_")}]

        made = [plain(change) for change in changes]
        refused = [item for item in self.set_aside_team_changes()[before:] if plain(item["change"]) in made]
        if refused:
            raise RuntimeError(
                "The team log did not take the change: " + "; ".join(item["reason"] for item in refused)
                + ". It is set aside ('sezam team-log queue')."
            )
        return self.team_state()

    def found_team_log(self, org_id: str) -> teamlog.TeamState:
        """Admin: start this organisation's log with a genesis of this account."""
        if self.team_state() is not None or self._db.get_meta(GENESIS_META):
            raise RuntimeError("This device already holds a team log.")
        return self.append_team_log([("genesis", {
            "org": org_id,
            "user_id": self._user_id,
            "signing_pk": bytes(self._keypair.signing_pk).hex(),
            "encryption_pk": bytes(self._keypair.encryption_pk).hex(),
        })])


def _tip(state: Optional[teamlog.TeamState]) -> Optional[dict]:
    if state is None:
        return None
    return {"seq": state.head_seq, "hash": state.head_hash, "genesis_hash": state.genesis_hash}


def _raise_refused(answer: dict) -> None:
    """A core follow answer that refuses the server's log, as TeamLogMismatch."""
    refused = answer.get("refused")
    if refused is None:
        return
    detail = refused["detail"]
    if refused["cause"] == "left_earlier_log":
        detail += " ('sezam team-log init' on the admin's device)"
    raise TeamLogMismatch(f"The server's team log {detail}.", refused["cause"])
