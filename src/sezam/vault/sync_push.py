"""Push: collect, sign and send local changes (spec 8.2).

Part of SyncClient (sync_client.py); split out without a change of behaviour.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Optional

from .. import key_vouchers
from ..models import new_ulid, ulid_to_bytes
from . import oplock, outbox, pending_states
from .audit import AuditLog
from .move_back import _NO_PARENT, move_back_refused, signed_server_parent
from .personal_root import in_personal_tree, personal_root_ids, personal_roots_refused
from .rekey_abandon import UNPULLED, meet_server
from .rekey_trash import below_deleted_folder, refused_server_copy, trash_below_deleted_folder
from .sync_limits import (
    SyncUnitTooLarge,
    object_json_bytes,
    payload_too_large,
    require_fits_atomic_unit,
    split_for_push,
)
from .team_log_local import TeamLogMismatch, local_team_state, projected_team_state, rekey_changes

from .sync_common import (
    ADMIN_WAITS_FOR_LOG,
    AdminWaitsForTeamLog,
    TEAM_LOG_REQUIRED,
    _AuditLostByRestore,
    _batch_conflicts,
    FULL_RESYNC_HINT,
    INVALID_PERSONAL_DEK,
    KEY_CHANGE_REFUSED,
    REFUSED_DEKS_META,
    _KeyChangeMissesDeks,
    KeyEpochStale,
    logger,
    _payload_len,
    REKEY_TOO_LARGE_MESSAGE,
    _RekeyBatchConflict,
    RESEED_ARCHIVES_META,
    ATOMIC_BATCH_CONFLICT,
    COLLECTED_OBJECT,
    FOLDER_KEY_MOVED,
    HISTORY_CHANGED,
    IDENTITY_ROTATION_NEEDS_NEW_KEYS,
    KEY_CHANGE_MISSES_DEKS,
    KEY_VOUCHERS_INCOMPLETE,
    PARENT_DELETED,
    REVOKED_ENVELOPE,
    TEAM_LOG_ENVELOPE,
    serialize_audit_row,
    server_error,
    STALE_KEY_EPOCH,
    WRONG_CURRENT_PASSWORD,
    _RekeyRebasedOnCollected,
    _RekeyRecipientsMoved,
    _RevokedEnvelopesRefused,
    SERVER_KEY_MATERIAL_META,
    SERVER_ROLLBACK_META,
    NO_SERVER_COPY_HASH,
    RESEND_LOST_META,
)
from . import sync_core

_MAX_REVOKED_ENVELOPE_RETRIES = 100


def lost_by_server(sent: list[dict], served_objects: list[dict]) -> list[dict]:
    """Of the copies this device sent (rows: id, version, is_deleted,
    payload_hash as sent), what the restored server lost; the core decides
    (lost_by_server). Review 12 N3: the hash goes with them, so other content
    at the version sent, or above, is a conflict and not 'no loss'."""
    served = [
        {"id": obj["id"], "version": int(obj.get("version") or 0), "hash": obj.get("payload_hash") or ""}
        for obj in served_objects
        if obj.get("object_type") in ("node", "entry")
    ]
    held = [
        {"id": row["id"], "version": row["version"], "is_deleted": bool(row["is_deleted"]),
         "own": True, "hash": row["payload_hash"] or ""}
        for row in sent
    ]
    return sync_core.call("lost_by_server", held=held, served=served)


class PushMixin:
    """SyncClient methods: push: collect, sign and send local changes (spec 8.2)."""

    @oplock.held
    def push(self) -> dict:
        """Push dirty objects to server.

        Returns: {accepted: [{id, commit_seq}], conflicts: [{id, error}]}

        A member re-key the server refused because another device changed
        one of its objects meanwhile is pulled, carried over those changes
        and sent once more; otherwise it would be refused on every sync.

        Grants waiting in the team log go after it, each in its own atomic
        request; a refused one is a conflict of its envelope.
        """
        self._require_current_kek()
        if self._db.get_meta(SERVER_ROLLBACK_META) is not None:
            # R11-P0-4 (review 11 of de4a8891): a device that saw the server go
            # back pushed on as if nothing happened. The pull first: a reply
            # that matches this device's checkpoint clears the flag.
            try:
                pulled = self.pull()
            except RuntimeError as e:
                if self._db.get_meta(SERVER_ROLLBACK_META) is None:
                    raise
                pulled = {"rollback_warning": str(e)}
            if self._db.get_meta(SERVER_ROLLBACK_META) is not None:
                return {"accepted": [], "conflicts": [], "rollback_warning": pulled.get("rollback_warning") or (
                    f"Sync rollback detected: the server went back (restored from a backup). "
                    f"{FULL_RESYNC_HINT}"
                )}
        if self._db.get_meta(pending_states.JOINED_UNPULLED):
            # Review e443cbc R15 (goal #429): a device joining an account whose
            # connect pull was refused (a pinned log the server had lost) pushed
            # its own pristine root; the pull after it kept that second root and
            # showed the account's root as a folder. Nothing goes out before the
            # first pull took the account's tree. A device whose own tree the
            # account is (it registered it) pushes as before.
            self.pull()
        if pending_states.rekey_batch(self._db).get(UNPULLED):
            rollback = meet_server(self)
            if rollback:
                return {"accepted": [], "conflicts": [], "rollback_warning": rollback}
        resp = self._push_checked()
        refused = self._push_team_grants()
        if refused:
            resp = {**resp, "conflicts": list(resp.get("conflicts") or []) + refused}
        return resp

    def _envelope_object(self, row) -> dict:
        obj = self._push_cache.get(row["id"])
        if obj is None:
            # R15 (goal #441): the level is not signed and the log decides it;
            # a level change leaves the envelope as it was, so a resend (after
            # a restore took it from the server) goes at the log's level.
            # R16-N5: the log the server judges it by, with this request's
            # records (a level change re-seals in the access.set's batch).
            level = row["access_level"]
            team = projected_team_state(self._db, self._user_id) if self.team_state() is not None else None
            if team is not None:
                folder = team.dek_index.get(row["dek_id"], (None, None))[0]
                level = team.access.get(folder, {}).get(row["user_id"]) or level
            obj = self._make_sync_object(
                id=row["id"],
                object_type="envelope",
                payload=row["encrypted_dek"],
                parent_ref=row["dek_id"],
                target_user_id=row["user_id"],
                access_level=level,
                version=1,
            )
            self._push_cache[row["id"]] = obj
        return obj

    def _push_checked(self) -> dict:
        try:
            return self._push()
        except _AuditLostByRestore:
            lost_seq = self._commit_anchor()[0]
            self._resend_audit_lost_by_restore()
            self._push_unchecked = True
            try:
                resp = self._push()
            finally:
                self._push_unchecked = False
        if self.has_pending_key_change() or pending_states.rekey_batch(self._db):
            return resp
        # Stateful test SM66: the unchecked push moved the commit anchor onto
        # the restored server's history, so the pull after it no longer saw
        # the restore, and what the server lost of this device's (a rename
        # pushed before it) never went out again. The full resync that keeps
        # and resends it is allowed now that the change has landed.
        message = (
            f"Sync rollback detected: the server no longer holds commit_seq "
            f"{lost_seq} as this device saw it (restored from a backup). "
            f"{FULL_RESYNC_HINT}"
        )
        logger.error(message)
        self._db.set_meta(SERVER_ROLLBACK_META, str(lost_seq))
        return {**resp, "rollback_warning": message}

    def _requeue_lost_by_restore(self) -> None:
        """R11-P0-4 (review 11 of de4a8891): a restored copy from before a
        full resync sends again what it sent and the server lost.

        Restored, the copy asked for the same full resync again, which set the
        same work aside again. It syncs from scratch now (snapshots
        _forget_server_that_went_back). Before its first pull, every folder
        and item whose sent copy the server does not hold, or holds at an
        older version, is queued on the server's copy (the shared core's
        lost_by_server, as on the web and the phone), with the audit records
        the server lost: a record sent again on a parent the server no longer
        held broke every other device's pull.
        """
        snapshot = self._fetch_pull_pages(0, full_resync=True) or {}
        parents = {obj["id"]: obj.get("parent_ref") or "" for obj in snapshot.get("objects") or []}
        # Review 12 N3: other content the server holds at the version sent (or
        # above) is a conflict, sent on no server copy.
        sent = [
            row
            for table in ("nodes", "entries")
            for row in self._db.fetchall(
                f"SELECT t.id, t.version, t.is_deleted, s.payload_hash FROM {table} t "
                "JOIN object_sent_version s ON s.object_id = t.id AND s.version = t.version"
            )
        ]
        lost = lost_by_server(sent, snapshot.get("objects") or [])
        with self._db.transaction():
            for copy in lost:
                base = copy.get("base")
                if base is None:
                    self._set_base(copy["id"], 0, NO_SERVER_COPY_HASH, parent="")
                else:
                    self._set_base(copy["id"], base["version"], base["hash"], parent=parents.get(copy["id"], ""))
                outbox.queue_write(self._db, copy["id"])
                self._push_cache.pop(copy["id"], None)
        self._resend_audit_lost_by_restore(snapshot)
        self._db.execute("DELETE FROM vault_meta WHERE key = ?", (RESEND_LOST_META,))
        if lost:
            logger.warning("Sending again %d folder(s)/item(s) the restored server lost", len(lost))

    def _resend_audit_lost_by_restore(self, snapshot: Optional[dict] = None) -> None:
        """Mark this account's sent audit records the server no longer holds unsent.

        As the full resync does (SM6, SM14): one signed with an identity key
        the restored server lost is signed again with the current one.
        """
        if snapshot is None:
            snapshot = self._fetch_pull_pages(0, full_resync=True) or {}
        # Stateful test (second admin, bg238): the restore may have lost this
        # device's key change too. The resend goes out unchecked, at the epoch
        # the server no longer has, and was refused on every push; the device
        # takes over the server's key material first, as every pull does (SM12).
        # A pending change rewraps every DEK anyway; its refusal names the way
        # out (SM9).
        if not self.has_pending_key_change():
            self._check_key_epoch(snapshot)
        # Stateful test SM87: the DEKs it lost go out again too. A re-key the
        # restored server lost left items sealed with its new DEK; this push
        # sent them again without it, and no other device could open them.
        held_deks = {
            obj["id"] for obj in snapshot.get("objects") or []
            if obj.get("object_type") == "dek"
        }
        pushed = self._db.get_meta_json("pushed_dek_versions") or {}
        if any(dek_id not in held_deks for dek_id in pushed):
            self._db.set_meta_json(
                "pushed_dek_versions",
                {dek_id: v for dek_id, v in pushed.items() if dek_id in held_deks},
            )
            for dek_id in [k for k in pushed if k not in held_deks]:
                self._push_cache.pop(dek_id, None)
        held = {
            obj["id"] for obj in snapshot.get("objects") or []
            if obj.get("object_type") == "audit"
        }
        lost = [
            row
            for row in self._db.fetchall(
                "SELECT a.id, a.actor_id FROM audit_log a WHERE NOT EXISTS "
                "(SELECT 1 FROM outbox o WHERE o.kind = 'audit' AND o.object_id = a.id)"
            )
            if row["id"] not in held
        ]
        if not lost:
            return
        with self._db.transaction():
            for row in lost:
                # Another admin's record goes again too, as the full resync does.
                outbox.queue(self._db, outbox.AUDIT, row["id"])
            if self._keypair is not None:
                AuditLog(self._db).reattribute_unpushed(
                    self._user_id, self._user_id, self._keypair.to_nacl_signing_key()
                )
        for obj_id in [k for k, obj in self._push_cache.items() if obj["object_type"] == "audit"]:
            del self._push_cache[obj_id]

    def _push(self) -> dict:
        try:
            return self._push_rebased()
        except _KeyChangeMissesDeks:
            pulled = self.pull()
            if pulled.get("rollback_warning"):
                # Stateful test SM65: the server was restored from a backup, so
                # the pull applied nothing and the change still missed the
                # folder keys; the way out then named was abandoning it, which
                # an org recovery cannot do. A full resync brings those keys
                # and keeps the change (its journal re-wraps them, SM40).
                raise RuntimeError(
                    "The password change misses folder keys the server holds. "
                    + pulled["rollback_warning"]
                )
            self._pulled_for_key_change = True
            try:
                return self._push_rebased()
            finally:
                self._pulled_for_key_change = False

    def _push_rebased(self) -> dict:
        self._rebased_on_own_write = False
        try:
            # Without the refused envelopes. Review a159e97 H7: the server stops
            # an atomic batch at its first conflict, so it names one per push.
            for _ in range(_MAX_REVOKED_ENVELOPE_RETRIES):
                try:
                    result = self._push_once()
                    break
                except (_RevokedEnvelopesRefused, _RekeyRecipientsMoved, _RekeyRebasedOnCollected):
                    continue
            else:
                result = self._push_once()
            if self._rebased_on_own_write:
                # An earlier push landed but its reply was lost; what was
                # refused as a conflict with it goes out again on top of it.
                self._rebased_on_own_write = False
                again = self._push_once()
                result = {
                    **again,
                    "accepted": list(result.get("accepted") or []) + list(again.get("accepted") or []),
                }
        except _RekeyBatchConflict:
            # Stateful test SM85: refused by a server restored from a backup,
            # the batch has nothing to rebase on until the full resync; the
            # push reports the rollback instead of a conflict for good.
            if self._db.get_meta(SERVER_ROLLBACK_META) is not None:
                pulled = {"rollback_warning": (
                    f"Sync rollback detected: the server went back (restored from a backup). "
                    f"{FULL_RESYNC_HINT}"
                )}
            else:
                pulled = self.pull()
            if pulled.get("rollback_warning"):
                return {"accepted": [], "conflicts": [], "rollback_warning": pulled["rollback_warning"]}
            self._rebase_pending_rekey()
            try:
                for _ in range(_MAX_REVOKED_ENVELOPE_RETRIES):
                    try:
                        result = self._push_once()
                        break
                    except _RekeyRebasedOnCollected:
                        # R18-H3: the rebased batch put more left below a
                        # deleted folder in the trash; it goes out again.
                        continue
                else:
                    result = self._push_once()
            except _RekeyBatchConflict as exc:
                return self._rekey_batch_conflict(exc)
        if not self.retry_org_recovery_rewrap():
            result = {**result, "org_recovery_rewrap_pending": True}
        if getattr(self, "_org_recovery_superseded", False):
            self._org_recovery_superseded = False
            result = {**result, "org_recovery_superseded": True}
        if getattr(self, "_reseal_waits", None):
            result = {**result, "reseal_waits": dict(self._reseal_waits)}
        return result

    def _push_once(self) -> dict:
        # Review e443cbc #436 (precedence rule 1): whatever fails in the team
        # log check (a refused copy, a founder not confirmed yet, a pinned log
        # the server does not answer for, an error in the check) holds back
        # the team's changes only.
        try:
            local_team_state(self._db)
            self.require_trusted_team_log()
        except Exception as refusal:  # noqa: BLE001 - every failed check is a refusal here
            return self._push_personal_while_refused(refusal)
        if not self._token:
            self.authenticate()

        # Collect dirty objects (uses push cache for idempotent retry)
        # Review 7c10379 H8: the batch landed with its reply lost and a pull
        # brought its copies back clean (956656b), so they were no longer
        # collected and every push stopped as 'missing'. A batch key the server
        # holds proves the atomic batch is there: it is closed as sent first.
        if pending_states.rekey_batch(self._db):
            self.close_rekey_if_landed()
        # Team changes first (docs/DESIGN_TEAM_LOG.md §5): an access the
        # objects below rely on is in the log before they land.
        if self.drop_superseded_org_recovery():
            self._org_recovery_superseded = True
        self.adopt_logged_org_recovery()
        self.anchor_org_recovery()
        if pending_states.key_change_journal(self._db).get("identity"):
            # Review e443cbc R15 (goal #442): a server restored from before
            # this rotation's member.keys lacks it; this copy holds it, so the
            # push sent the rotation alone and was refused for good ('requires
            # matching member.keys'). The log is put back first.
            # S6.3: a device holding no log waited while the server had lost
            # it (nobody is the admin then); once another device put it back,
            # this device fetches it, so its rotation carries the member.keys.
            self._refresh_team_log()
        self.continue_identity_in_log()
        self.fold_unlogged_folder_keys()
        self.flush_team_log()
        # A re-key's new key goes to the log's recipients as the log is now;
        # a member removed meanwhile gets nothing the batch holds (R17-N8).
        self._withdraw_batch_envelopes_of_removed(self.team_state())
        self._reseal_team_rekey(self.team_state())
        self._rotation_envelopes_on_successors()
        self._rotation_seals_pulled_foreign_keys()
        self.rotation_holds_back_stale(self.team_state())
        pending_rekey = pending_states.rekey_batch(self._db)
        key_epoch = int(self._db.get_meta("key_epoch") or "0")
        last_pushed_key_epoch = pending_states.last_pushed_key_epoch(self._db)
        password_rewrap_pending = key_epoch > last_pushed_key_epoch
        waits = self._reseal_under_successors()
        # Stateful test SM34: a change made after the last pull to an item below
        # a folder deleted elsewhere was refused ('parent folder is deleted');
        # in an atomic re-key batch that failed the whole push. The pull revives
        # such folders, so the push now does it too before collecting.
        with self._db.transaction():
            self._revive_folders_of_unsent()
        objects = self._collect_dirty_objects()
        # Review 9 E3: an item waiting for its folder's new key stays here;
        # the rest goes out (it went under the key a removed member reads).
        objects = [obj for obj in objects if obj["id"] not in waits]
        atomic_batch = bool(pending_rekey) or password_rewrap_pending
        required_ids = set(pending_rekey.get("object_ids", []))
        if password_rewrap_pending:
            required_ids.update(self._key_change_dek_ids())
        missing_ids = required_ids - {obj["id"] for obj in objects}
        if missing_ids:
            # Stateful test SM36: the batch landed, its reply was lost, and a
            # pull brought its envelopes back - the server holds them, so they
            # are not collected again and are not missing either.
            marks = ",".join("?" * len(missing_ids))
            held = {
                row["id"] for row in self._db.fetchall(
                    f"SELECT ae.id FROM access_envelopes ae WHERE ae.id IN ({marks}) "
                    f"AND NOT {outbox.pending(outbox.ENVELOPE, 'ae.id')}",
                    tuple(missing_ids),
                )
            }
            missing_ids -= held
            required_ids -= held
            # The batch landed, its reply was lost, and another admin withdrew
            # one of its envelopes since (a member's removal); the pull took the
            # tombstone (sync_apply). The server is past it: it is not missing.
            withdrawn = {
                row["envelope_id"] for row in self._db.fetchall(
                    "SELECT envelope_id FROM withdrawn_envelopes "
                    f"WHERE envelope_id IN ({','.join('?' * len(missing_ids))})",
                    tuple(missing_ids),
                )
            } if missing_ids else set()
            if withdrawn:
                pending_rekey = {
                    **pending_rekey,
                    "object_ids": [i for i in pending_rekey.get("object_ids", []) if i not in withdrawn],
                }
                pending_states.set_rekey_batch(self._db, pending_rekey)
                missing_ids -= withdrawn
                required_ids -= withdrawn
        if missing_ids:
            raise RuntimeError(
                f"Atomic re-key batch is missing {len(missing_ids)} local object(s)"
            )
        if not objects:
            return {"accepted": [], "conflicts": [], "message": "Nothing to push"}
        # An atomic unit is just its own objects: other dirty objects ride in
        # a normal push afterwards. A member's unpushable top-level root
        # (review 2052248) or any unrelated conflicting edit would otherwise
        # sink the atomic batch on every sync.
        rekey_too_large = None
        if (
            pending_rekey
            and not password_rewrap_pending
            and any(
                payload_too_large(_payload_len(obj))
                for obj in objects
                if obj["id"] in required_ids
            )
        ):
            # Review d150605 S1: a re-key batch (made before the per-object
            # check) with an object the server never takes was refused on
            # every sync and held back every other change. It waits for
            # 'sezam abandon-rekey'; the rest goes out.
            rekey_too_large = REKEY_TOO_LARGE_MESSAGE
            logger.error(rekey_too_large)
            objects = [obj for obj in objects if obj["id"] not in required_ids]
            atomic_batch = False
            if not objects:
                return {"accepted": [], "conflicts": [], "rekey_too_large": rekey_too_large}
        # Stateful test SM27: the unit's audit record names this device's
        # earlier records as parents. Left for the normal push after it, they
        # never came when that push failed: the server held a record whose
        # parents it did not have and every full resync refused the audit DAG.
        # Unsent audit records are append-only and go with a member re-key.
        # A password / identity change batch stays as it was: with them a
        # member's rotation no longer retired the old envelope (#270 test).
        # Stateful test SM73: a folder of the re-key deleted elsewhere is taken
        # back for the unsent item in it, and so is its parent deleted there
        # too. Left for the normal push after the unit, that parent was gone on
        # the server when the unit came, which was refused on every sync.
        revived = self._revived_ancestors(required_ids) if atomic_batch else set()
        # Another account's record goes in a normal push: refused there
        # ('admin only'), it does not sink the unit.
        foreign_audit = {
            row["id"] for row in self._db.fetchall(
                "SELECT a.id FROM audit_log a WHERE a.actor_id <> ? AND "
                + outbox.pending(outbox.AUDIT, "a.id"),
                (self._user_id,),
            )
        }

        def in_unit(obj: dict) -> bool:
            return obj["id"] in required_ids or obj["id"] in revived or (
                bool(pending_rekey) and not password_rewrap_pending
                and obj["object_type"] == "audit" and obj["id"] not in foreign_audit
            )

        deferred = atomic_batch and any(not in_unit(obj) for obj in objects)
        if deferred:
            objects = [obj for obj in objects if in_unit(obj)]
        if atomic_batch:
            objects.sort(key=lambda obj: (
                0 if obj["object_type"] == "dek" else
                1 if obj["object_type"] == "envelope" and obj["is_deleted"] else
                3 if obj["object_type"] == "envelope" else
                2
            ))
            # Review 526419e #1: over the server's limits it was a 422 on every
            # sync, so it is refused with the reason. Over one request's
            # limits it goes staged (review d150605 #3).
            if any(payload_too_large(_payload_len(obj)) for obj in objects):
                raise SyncUnitTooLarge(
                    "An object of the pending re-key / password change exceeds "
                    "the server's 1 MiB limit per object."
                )
            require_fits_atomic_unit(
                len(objects), sum(object_json_bytes(obj) for obj in objects),
                "The pending re-key / password change",
            )
            resp = self._send_push(
                objects, True, key_epoch, pending_rekey, password_rewrap_pending,
                required_ids,
            )
        else:
            # Review 526419e #1: the server takes at most 1000 objects / 16 MiB
            # per request and 1 MiB per object. One push of everything was
            # refused as a whole on every sync (an import, a long offline
            # stretch of audit records, one big note blocked all of it).
            too_large = [obj for obj in objects if payload_too_large(_payload_len(obj))]
            if too_large:
                logger.error(
                    "%d object(s) exceed the server's 1 MiB limit and stay local",
                    len(too_large),
                )
                too_large_ids = {obj["id"] for obj in too_large}
                objects = [obj for obj in objects if obj["id"] not in too_large_ids]
            resp = {"accepted": [], "conflicts": [
                {"id": obj["id"], "error": "exceeds the server's 1 MiB limit per object"}
                for obj in too_large
            ]}
            for chunk in split_for_push(objects):
                part = self._send_push(chunk, False, key_epoch, {}, False, set())
                resp = {
                    **part,
                    "accepted": resp["accepted"] + list(part.get("accepted", [])),
                    "conflicts": resp["conflicts"] + list(part.get("conflicts", [])),
                }

        if deferred:
            rest = self.push()
            resp = {
                **resp,
                "accepted": list(resp.get("accepted", [])) + list(rest.get("accepted", [])),
                "conflicts": list(rest.get("conflicts", [])),
            }
        if rekey_too_large:
            resp = {**resp, "rekey_too_large": rekey_too_large}
        return resp

    def _push_personal_while_refused(self, refusal: Exception) -> dict:
        """INV-7: a refused team log holds back only the team's changes. The
        personal tree's go out; the rest stays queued and the refusal names its
        way out. A re-key or key change is one unit with the team's keys and waits whole.
        A failure that is no TeamLogMismatch is raised after the push in any case,
        so its caller still sees it (a founder to confirm, a server to retry)."""
        if pending_states.rekey_batch(self._db) or self.has_pending_key_change():
            raise refusal
        if not self._token:
            self.authenticate()
        roots = set(personal_root_ids(self._db, self._dek_mgr))
        key_nodes = {row["id"]: row["node_id"] for row in self._db.fetchall("SELECT id, node_id FROM deks")}

        def personal(obj: dict) -> bool:
            if obj["object_type"] == "node":
                return in_personal_tree(self._db, obj["id"], roots)
            if obj["object_type"] == "entry":
                return in_personal_tree(self._db, obj["parent_ref"], roots)
            if obj["object_type"] == "dek":
                return bool(key_nodes.get(obj["id"])) and in_personal_tree(self._db, key_nodes[obj["id"]], roots)
            return False

        collected = self._collect_dirty_objects()
        objects = [obj for obj in collected if personal(obj)]
        too_large = {obj["id"] for obj in objects if payload_too_large(_payload_len(obj))}
        resp = {"accepted": [], "conflicts": [
            {"id": obj_id, "error": "exceeds the server's 1 MiB limit per object"} for obj_id in too_large
        ]}
        key_epoch = int(self._db.get_meta("key_epoch") or "0")
        for chunk in split_for_push([obj for obj in objects if obj["id"] not in too_large]):
            part = self._send_push(chunk, False, key_epoch, {}, False, set())
            resp = {**part, "accepted": resp["accepted"] + list(part.get("accepted", [])),
                    "conflicts": resp["conflicts"] + list(part.get("conflicts", []))}
        waiting = len(collected) - len(objects)
        if waiting or not isinstance(refusal, TeamLogMismatch):
            # Callers must learn the team's changes did not go (a grant reads "no error" as sent).
            refusal.args = (f"{len(resp['accepted'])} personal change(s) went out; {waiting} wait "
                            f"for the team log. {refusal}",)
            refusal.pushed = resp
            raise refusal
        return {**resp, "team_log_refused": str(refusal)}

    def _put_back_log_for_push(self) -> bool:
        """Once per push: put back the log the server lost from this device's
        copy; True when the server holds a log afterwards."""
        if getattr(self, "_log_put_back_for_push", False) or self.team_state() is None:
            return False
        head = self._request("GET", f"/api/team-log?since={self._local_head_seq()}", auth=True).get("head")
        self._put_back_lost_team_log(head)
        head = self._request("GET", f"/api/team-log?since={self._local_head_seq()}", auth=True).get("head")
        return head is not None

    def _send_with_team_records(self, body: dict, team_extra: list) -> dict:
        from .. import teamlog

        sends = []

        def send(records):
            if sends and self._reseal_team_rekey(self.team_state()):
                # The head moved (another device changed the log): the batch
                # is collected again with the envelopes of the new head.
                raise _RekeyRecipientsMoved()
            sends.append(1)
            if self.add_identity_team_record(records):
                body["team_log"] = records
            else:
                body.pop("team_log", None)
            return self._request("POST", "/api/sync", body, auth=True)

        try:
            return self._send_team_records(send, team_extra)
        except teamlog.TeamLogError as exc:
            # R17-N8: the record's own code; only a folder key that moved on
            # means another device re-keyed the folder first.
            if exc.code in ("folder_key_moved", "bad_generation", "dek_reused"):
                why = "another device re-keyed the folder first. Pull, then 'sezam abandon-rekey' and re-key again."
            else:
                why = "the log's rules refuse it; 'sezam team-log status' shows what waits."
            raise RuntimeError(
                f"The re-key cannot go in the team log ({exc}, code {exc.code}): {why}"
            ) from exc

    def _send_push(
        self,
        objects: list[dict],
        atomic_batch: bool,
        key_epoch: int,
        pending_rekey: dict,
        password_rewrap_pending: bool,
        required_ids: set,
        team_changes: tuple = (),
    ) -> dict:
        """One POST /api/sync; marks what the server accepted as pushed."""
        pushed_dek_candidates = {
            obj["id"]: obj["version"] for obj in objects if obj["object_type"] == "dek"
        }
        self._stamp_base_versions(objects)
        # Review d150605 #3: an atomic batch over one request's limits (a
        # password change re-wraps every DEK) is staged in parts and the last
        # part applies all of it at once.
        chunks = split_for_push(objects) if atomic_batch else [objects]
        body = {
            "objects": chunks[-1],
            "atomic_batch": atomic_batch,
            "key_epoch": key_epoch,
        }
        anchor_seq, anchor_token = self._commit_anchor()
        # With a password change or re-key the server lacks, a full resync is
        # refused (it would make the entries unreadable): that push has to go
        # out first, so it is not held back by the check; the pull after it
        # reports the rollback.
        blocked = self.has_pending_key_change() or bool(
            pending_states.rekey_batch(self._db)
        )
        if anchor_token and not getattr(self, "_push_unchecked", False):
            body["check_seq"] = anchor_seq
            body["check_token"] = anchor_token
        if len(chunks) > 1:
            batch_id, staged = new_ulid(), 0
            for chunk in chunks[:-1]:
                self._request(
                    "POST", "/api/sync/stage",
                    {"batch_id": batch_id, "start": staged, "objects": chunk}, auth=True,
                )
                staged += len(chunk)
            body["staged_batch_id"] = batch_id
            body["staged_count"] = staged
        landed_journal = None
        if password_rewrap_pending:
            body["key_rotation"] = self._key_rotation_payload(key_epoch)
            landed_journal = pending_states.key_change_journal(self._db)
        # A re-key of a folder in the team log lands with its folder.key
        # records in this same request, or not at all.
        if pending_rekey:
            team_extra = rekey_changes(self.team_state(), pending_rekey) + [
                list(change) for change in pending_rekey.get("team_changes") or []
            ]
        else:
            team_extra = [list(change) for change in team_changes]
        try:
            if team_extra or (landed_journal or {}).get("identity"):
                resp = self._send_with_team_records(body, team_extra)
            else:
                resp = self._request("POST", "/api/sync", body, auth=True)
        except RuntimeError as exc:
            if (
                pending_rekey and not password_rewrap_pending
                and getattr(exc.__cause__, "code", None) == FOLDER_KEY_MOVED
            ):
                # Stateful test (review e443cbc R15, #429): another device of
                # this account re-keyed the folder after this batch was made
                # (it finished the revocation this device's push had not sent).
                # The log refuses the batch's folder.key before the server sees
                # it; as for the server's batch conflict, the pull and rebase
                # drop the superseded batch (superseded_rekey). Raised as is,
                # every sync failed and named 'sezam abandon-rekey'.
                raise _RekeyBatchConflict() from exc
            if server_error(exc, 409, HISTORY_CHANGED) and blocked:
                # Stateful test SM39: sent unchecked, its new audit records
                # landed on parents the restore lost, and every other device's
                # pull refused the audit DAG until this one ran a full resync.
                # Every sent record goes out again with it (an identical resend
                # is accepted as is).
                raise _AuditLostByRestore() from exc
            if server_error(exc, 409, HISTORY_CHANGED):
                # Stateful test SM7: the server lost a commit this device saw
                # (its own push included). Nothing was applied.
                # Review 12 of d70aba5: this one unsigned answer set the flag,
                # which spares the pull's gate its second question. The pull
                # decides now (R11-P0-4): only a server that went back sets it.
                try:
                    pulled = self.pull()
                except RuntimeError as e:
                    if self._db.get_meta(SERVER_ROLLBACK_META) is None:
                        raise
                    pulled = {"rollback_warning": str(e)}
                if self._db.get_meta(SERVER_ROLLBACK_META) is None:
                    raise RuntimeError(
                        "The server refused the push as built on a commit it no longer "
                        "holds, but its pull still shows that commit; nothing was sent. "
                        "Sync again."
                    ) from exc
                message = pulled.get("rollback_warning") or (
                    f"Sync rollback detected: the server no longer holds commit_seq "
                    f"{anchor_seq} as this device saw it (restored from a backup). "
                    f"{FULL_RESYNC_HINT}"
                )
                return {"accepted": [], "conflicts": [], "rollback_warning": message}
            if server_error(exc, 409, STALE_KEY_EPOCH):
                raise KeyEpochStale() from exc
            if password_rewrap_pending and server_error(exc, 409, KEY_CHANGE_MISSES_DEKS):
                journal = pending_states.key_change_journal(self._db)
                if "old_kek" in journal and not getattr(self, "_pulled_for_key_change", False):
                    # Stateful test SM40: DEKs made elsewhere since the last
                    # pull (an org recovery pulls nothing first). The pull
                    # re-wraps them into the change (SM31); the way out named
                    # below needs the old password, forgotten after a recovery.
                    raise _KeyChangeMissesDeks() from exc
                # A rival rotation brought DEKs this device never saw (#2c).
                self._check_key_epoch(self._request(
                    "GET",
                    "/api/sync?since_commit_seq="
                    f"{int(self._db.get_meta('last_known_commit_seq') or '0')}",
                    auth=True,
                ) or {})
                raise RuntimeError(
                    f"{exc}. If this device cannot send its password change, run "
                    "'sezam abandon-pending-change' to take over the server's."
                ) from exc
            if (
                password_rewrap_pending
                and server_error(exc, 409, KEY_VOUCHERS_INCOMPLETE)
                and "identity" in (landed_journal or {})
            ):
                # R18-L8: the rotation vouches only for versions this device
                # holds (R17-N1); another device of the account wrote a newer
                # one under the old key since the last pull. The pull brings
                # it and the rotation goes out again with it.
                if not getattr(self, "_pulled_for_key_change", False):
                    raise _KeyChangeMissesDeks() from exc
                raise RuntimeError(
                    f"{exc}. This device does not hold that object as the server "
                    "does, so its identity rotation cannot vouch for it; "
                    f"{FULL_RESYNC_HINT}"
                ) from exc
            if password_rewrap_pending and server_error(exc, 403, WRONG_CURRENT_PASSWORD):
                # Stateful test SM9: the change proves the password this device
                # last sent, but the server no longer has it (restored from a
                # backup that predates it). Resent as it is, it can never land;
                # the refusal named no way out.
                raise RuntimeError(f"{exc}. {KEY_CHANGE_REFUSED}") from exc
            if (
                password_rewrap_pending
                and server_error(exc, 400, IDENTITY_ROTATION_NEEDS_NEW_KEYS)
                and "identity" in (landed_journal or {})
                and not getattr(self, "_identity_landed", False)
            ):
                # Stateful test SM43: the rotation's push landed and its reply
                # was lost; an org recovery then made a new change on top of it
                # that still carried the rotation. The server already has these
                # keys, so the change goes out again without the rotation part.
                self._identity_landed = True
                try:
                    return self._push_once()
                finally:
                    self._identity_landed = False
            if server_error(exc, 409, ATOMIC_BATCH_CONFLICT):
                refused = _batch_conflicts(exc)
                if any(c.get("code") == TEAM_LOG_REQUIRED for c in refused):
                    if self._put_back_log_for_push():
                        # R11 close-out (stateful-phone 47546441710): a device
                        # holding the log pushed its org recovery (no pull first)
                        # after the server lost the log; it puts the log back
                        # (INV-7) and sends again instead of waiting for itself.
                        self._log_put_back_for_push = True
                        try:
                            return self._push_once()
                        finally:
                            self._log_put_back_for_push = False
                    # Stateful run (TeamLogMachine p509 on 67f20b5): a new device
                    # of the admin changed its password while the server had
                    # lost the log; refused as a member's DEKs it raised raw.
                    raise AdminWaitsForTeamLog(f"{exc}. {ADMIN_WAITS_FOR_LOG}") from exc
                envelope_ids = {obj["id"] for obj in objects if obj["object_type"] == "envelope"}
                if (
                    password_rewrap_pending
                    and "identity" in (landed_journal or {})
                    and refused
                    and all(
                        c.get("code") == TEAM_LOG_ENVELOPE and c.get("id") in envelope_ids
                        for c in refused
                    )
                    and not getattr(self, "_pulled_for_key_change", False)
                ):
                    # R11 #543 (review10 seed 377002 after R11 part 3): another
                    # device of this account re-keyed a folder since this
                    # device's last pull, so the rotation re-sealed to itself a
                    # key the log no longer makes current. The pull brings the
                    # new head and the rotation re-seals what it names.
                    raise _KeyChangeMissesDeks() from exc
                if refused and all(
                    c.get("code") == REVOKED_ENVELOPE and c.get("id") in envelope_ids
                    for c in refused
                ):
                    # Stateful test SM29: an identity rotation (or re-key) re-sealed
                    # a grant for a member another device removed meanwhile. The
                    # server refuses that envelope, and with it the whole unit on
                    # every sync. Like a refused envelope outside a unit (review
                    # d150605 S5) it stays local and is not sent again.
                    dropped = {c["id"] for c in refused}
                    for obj_id in dropped:
                        outbox.refuse(self._db, outbox.ENVELOPE, obj_id)
                        self._push_cache.pop(obj_id, None)
                    if pending_rekey:
                        pending_states.set_rekey_batch(self._db, {
                            **pending_rekey,
                            "object_ids": [
                                i for i in pending_rekey.get("object_ids", []) if i not in dropped
                            ],
                        })
                    raise _RevokedEnvelopesRefused(str(exc)) from exc
                moot = self._moot_envelope_tombstones(refused, pending_rekey)
                if moot:
                    # Stateful test (TeamLogMachine, p515 tl1): the server lost
                    # its database and was reseeded; the re-key's withdrawal
                    # of a removed member's envelope names an account the
                    # server no longer has, and no envelope of it either (the
                    # users foreign key). It withdraws nothing; resent, the
                    # whole batch was refused on every push.
                    pending_states.set_rekey_batch(self._db, {
                        **pending_rekey,
                        "envelope_tombstones": [
                            t for t in pending_rekey.get("envelope_tombstones") or [] if t["id"] not in moot
                        ],
                        "object_ids": [i for i in pending_rekey.get("object_ids", []) if i not in moot],
                    })
                    for obj_id in moot:
                        self._push_cache.pop(obj_id, None)
                    raise _RevokedEnvelopesRefused(str(exc)) from exc
                dek_ids = {obj["id"] for obj in objects if obj["object_type"] == "dek"}
                if (
                    password_rewrap_pending
                    and refused
                    and all(c.get("id") in dek_ids for c in refused)
                    and "old_kek" in (landed_journal or {})
                    and not getattr(self, "_pulled_for_key_change", False)
                ):
                    # Stateful test SM44: an org recovery (it pulls nothing
                    # first) re-wrapped DEKs another device's rotation had moved
                    # on since this device's last pull. The pull re-wraps the
                    # newer copies into the change (SM31), which goes out again.
                    raise _KeyChangeMissesDeks() from exc
                versions = {obj["id"]: int(obj.get("version") or 0) for obj in objects if obj["id"] in dek_ids}
                if (
                    password_rewrap_pending
                    and refused
                    and getattr(self, "_pulled_for_key_change", False)
                    and all(int(c.get("server_version") or 0) >= versions.get(c.get("id"), 1 << 62)
                            for c in refused)
                ):
                    # Stateful test (review 7c10379 R7-G): the server holds newer
                    # copies of these DEKs than this device, and the pull just
                    # made brought none - a full resync answered with older ones
                    # and the checkpoint has passed the current copies. Only a
                    # full resync brings them (the change re-wraps them, SM40);
                    # the raw 409 named no way out.
                    raise RuntimeError(
                        f"The password change re-wraps {len(refused)} key(s) the server "
                        "holds in newer copies that no delta pull brings. "
                        f"{FULL_RESYNC_HINT}"
                    ) from exc
                items = {
                    obj["id"]: obj for obj in objects if obj["object_type"] in ("node", "entry")
                }
                back = {c.get("id"): signed_server_parent(self, c) for c in refused}
                if pending_rekey and not password_rewrap_pending and refused and all(
                    c.get("id") in items
                    and (c.get("code") == COLLECTED_OBJECT or back[c["id"]] is not _NO_PARENT)
                    for c in refused
                ):
                    # Review seed 171717 after S1: another device deleted an item
                    # of the re-keyed folder and GC collected the tombstone before
                    # this device pulled it. As outside a batch, the item builds on
                    # the collected (version, hash) and comes back; resent as it
                    # was, the whole batch was refused on every push. R16-Z
                    # SM22: so was a folder move another device's move crossed;
                    # the folder goes back where the server keeps it.
                    rekeyed = dict(pending_rekey.get("rekeyed_versions") or {})
                    with self._db.transaction():
                        for c in refused:
                            obj = items[c["id"]]
                            if back[c["id"]] is not _NO_PARENT:
                                move_back_refused(self, obj["id"], back[c["id"]])
                            else:
                                self._rebase_local(
                                    obj["id"], obj["object_type"],
                                    c["server_version"], c["server_payload_hash"],
                                )
                            if rekeyed.get(obj["id"]) == obj["version"]:
                                table = "nodes" if obj["object_type"] == "node" else "entries"
                                rekeyed[obj["id"]] = self._db.fetchone(
                                    f"SELECT version FROM {table} WHERE id = ?", (obj["id"],)
                                )["version"]
                            self._push_cache.pop(obj["id"], None)
                        pending_states.set_rekey_batch(
                            self._db, {**pending_rekey, "rekeyed_versions": rekeyed}
                        )
                    raise _RekeyRebasedOnCollected() from exc
                if pending_rekey and not password_rewrap_pending and refused and all(
                    c.get("code") == PARENT_DELETED and c.get("id") in items
                    and below_deleted_folder(self._db, items[c["id"]])
                    for c in refused
                ):
                    # Review f474fc4 R18-H3 (deep case 5): the new admin's re-key
                    # carried a folder or item another device's delete left live
                    # below the folder it deleted. The server takes nothing live
                    # there, so the batch was refused on every sync and the
                    # revocation stayed pending. It goes to the trash with that
                    # folder (rekey_trash), and the batch goes out again.
                    with self._db.transaction():
                        trashed = trash_below_deleted_folder(
                            self, [items[c["id"]] for c in refused], pending_rekey
                        )
                    logger.warning(
                        "The re-key put %d item(s) left live below a deleted folder in the trash with it",
                        trashed,
                    )
                    raise _RekeyRebasedOnCollected() from exc
                if pending_rekey and not password_rewrap_pending:
                    raise _RekeyBatchConflict() from exc
            raise
        finally:
            if "key_rotation" in body:
                body["key_rotation"]["auth_proof"] = ""
                body["key_rotation"].pop("current_auth_proof", None)
        # The rotation bumped token_epoch: every older token, ours included, is dead.
        if resp.get("token"):
            self._token = resp["token"]
        accepted_seqs = [acc.get("commit_seq") or 0 for acc in resp.get("accepted", [])]
        self._advance_commit_anchor(max(accepted_seqs, default=0), resp.get("commit_token"))
        accepted_ids = {acc["id"] for acc in resp.get("accepted", [])}
        if atomic_batch and (
            resp.get("conflicts") or not required_ids.issubset(accepted_ids)
        ):
            raise RuntimeError("Atomic re-key batch was not fully accepted")

        # Mark accepted objects clean and remove their conflict shadows atomically.
        # Review 526419e #2: only the version that was sent. An edit made while
        # the request was out (GUI during 'sezam push' or a background sync)
        # was marked pushed too and never reached the server.
        sent = {obj["id"]: obj for obj in objects}
        accepted_seqs = {acc["id"]: acc.get("commit_seq") for acc in resp.get("accepted", [])}
        self._db.begin()
        try:
            if pending_rekey:  # before the withdrawals below land
                self.carry_held_keys(pending_rekey.get("envelope_tombstones") or [])
            for obj_id in accepted_ids:
                obj = sent.get(obj_id)
                if obj is None:
                    continue
                self._hold_signed(obj, self._user_id, bytes(self._keypair.signing_pk))
                if obj["object_type"] in ("node", "entry"):
                    self._record_server_seq(obj_id, accepted_seqs.get(obj_id))
                    self._set_base(obj_id, obj["version"], obj["payload_hash"], own=True,
                                   parent=obj.get("parent_ref") or "")
                for table in ("nodes", "entries"):
                    self._db.execute(
                        "DELETE FROM outbox WHERE kind = 'write' AND object_id = ? AND EXISTS "
                        f"(SELECT 1 FROM {table} t WHERE t.id = ? AND t.version = ? "
                        "AND t.is_deleted = ?)",
                        (obj_id, obj_id, obj["version"], obj["is_deleted"]),
                    )
                self._db.execute(
                    "DELETE FROM sync_conflicts WHERE object_id = ?", (obj_id,)
                )
                if obj["object_type"] == "audit":
                    outbox.sent(self._db, outbox.AUDIT, obj_id)
                if obj["object_type"] == "envelope":
                    outbox.sent(self._db, outbox.ENVELOPE, obj_id)
                    if obj.get("is_deleted"):
                        # Review d615826 H2: the server took this withdrawal;
                        # a replay of the live envelope is not taken back.
                        self._db.execute(
                            "INSERT OR IGNORE INTO withdrawn_envelopes (envelope_id) VALUES (?)",
                            (obj_id,),
                        )
            # Review d150605 S5: the server takes no live envelope for a removed
            # member. This device's stale copy of that grant is not resent on
            # every push; it stays local (a re-key finds the member's folders
            # through it).
            for conflict in resp.get("conflicts", []):
                obj = sent.get(conflict.get("id"))
                parent = signed_server_parent(self, conflict) if obj else _NO_PARENT
                if parent is not _NO_PARENT:
                    # R16-Z SM22: a crossed folder move goes back (vault/move_back.py).
                    move_back_refused(self, obj["id"], parent)
                    self._rebased_on_own_write = True
                elif (
                    obj and obj["object_type"] in ("node", "entry")
                    and conflict.get("code") == COLLECTED_OBJECT
                    and conflict.get("server_version") == obj["version"]
                    and conflict.get("server_payload_hash") == obj["payload_hash"]
                ):
                    # SM51 after S1: two devices deleted the same object into
                    # one identical tombstone and GC collected it. This write is
                    # the collected one, already done - not rebased and resent.
                    self._set_base(obj["id"], obj["version"], obj["payload_hash"], own=True,
                                   parent=obj.get("parent_ref") or "")
                    for table in ("nodes", "entries"):
                        self._db.execute(
                            "DELETE FROM outbox WHERE kind = 'write' AND object_id = ? AND EXISTS "
                            f"(SELECT 1 FROM {table} t WHERE t.id = ? AND t.version = ? "
                            "AND t.is_deleted = 1)",
                            (obj["id"], obj["id"], obj["version"]),
                        )
                elif obj and obj["object_type"] in ("node", "entry") and self._own_sent_version(
                    obj["id"], conflict.get("server_version"), conflict.get("server_payload_hash")
                ):
                    # The server holds what this device sent earlier (that
                    # reply never arrived): build on it, and send again.
                    self._set_base(
                        obj["id"], conflict["server_version"], conflict["server_payload_hash"],
                        own=True,
                    )
                    self._rebased_on_own_write = True
                elif (
                    obj and obj["object_type"] in ("node", "entry")
                    and conflict.get("code") == COLLECTED_OBJECT
                ):
                    # A delete tombstone GC collected: no server copy is left to
                    # pick, so this change builds on the collected (version,
                    # hash) and brings the object back, as before the delete.
                    self._rebase_local(
                        obj["id"], obj["object_type"],
                        conflict["server_version"], conflict["server_payload_hash"],
                    )
                    self._rebased_on_own_write = True
                elif obj and obj["object_type"] in ("node", "entry") and refused_server_copy(
                    self._db, obj["id"], conflict
                ):
                    # Review f474fc4 R18-H3 (deep case 5): the server holds a copy
                    # this device's pull refused (the log gives its author no
                    # write access). No pull conflict names it, so the change
                    # was refused as a conflict on every push. It builds on that
                    # copy and supersedes it, as a re-key's copy does
                    # (sync_rekey onto_refused_copy).
                    self._rebase_local(
                        obj["id"], obj["object_type"],
                        conflict["server_version"], conflict["server_payload_hash"],
                    )
                    self._rebased_on_own_write = True
                elif obj and obj["object_type"] in ("node", "entry"):
                    # Refused: this version is not a write the server has.
                    self._db.execute(
                        "DELETE FROM object_sent_base WHERE object_id = ? AND version = ?",
                        (obj["id"], obj["version"]),
                    )
                if obj and obj["object_type"] == "audit" and conflict.get("error") == "admin only":
                    # Only an admin's device can send it again; this one stops.
                    self._db.execute(
                        "DELETE FROM outbox WHERE kind = 'audit' AND object_id = ? AND EXISTS "
                        "(SELECT 1 FROM audit_log a WHERE a.id = ? AND a.actor_id <> ?)",
                        (obj["id"], obj["id"], self._user_id),
                    )
                if obj and obj["object_type"] == "envelope" and (
                    # R15 #441 (capability finding 494): an envelope sent without
                    # the access.set that gives its key (whatever lost it) is
                    # withdrawn once and reported, not resent on every push. A
                    # queued grant goes with its records (_push_team_grants).
                    conflict.get("code") in (REVOKED_ENVELOPE, TEAM_LOG_ENVELOPE)
                ):
                    outbox.refuse(self._db, outbox.ENVELOPE, obj["id"])
            resp = self._envelopes_for_unknown_accounts(sent, resp, accepted_ids)
            personal_roots_refused(self._db, self._dek_mgr, resp.get("conflicts", []), list(accepted_ids))
            pending_states.note_refused_writes(self._db, sent, resp.get("conflicts", []), set(accepted_ids))
            pending_states.served_again(self._db, set(accepted_ids))

            # A DEK conflict means the server already holds that version or
            # newer (e.g. archived DEK whose owner pointer changed locally).
            settled_dek_ids = set(accepted_ids) | {
                c["id"] for c in resp.get("conflicts", [])
                if c.get("id") in pushed_dek_candidates
                and int(c.get("server_version") or 0) >= pushed_dek_candidates[c["id"]]
            }
            if settled_dek_ids & pushed_dek_candidates.keys():
                pushed_dek_versions = self._db.get_meta_json("pushed_dek_versions") or {}
                for dek_id in settled_dek_ids & pushed_dek_candidates.keys():
                    pushed_dek_versions[dek_id] = pushed_dek_candidates[dek_id]
                self._db.set_meta_json("pushed_dek_versions", pushed_dek_versions)
            # TL7: a member's own top-level folder now goes up (the server takes
            # it as a personal root), so a folder below it is in step while its
            # key, naming the folder, is refused: E8's "folder in step" no longer
            # proves the server holds the key.
            refused = set(self._db.get_meta_json(REFUSED_DEKS_META) or [])
            now_refused = refused - settled_dek_ids | {
                c["id"] for c in resp.get("conflicts", [])
                if c.get("id") in pushed_dek_candidates and c.get("error") == INVALID_PERSONAL_DEK
            }
            if now_refused != refused:
                self._db.set_meta_json(REFUSED_DEKS_META, sorted(now_refused))

            if pending_rekey:
                self._restore_held_edits(pending_rekey.get("held_edits") or {}, resp)
                pending_states.clear_rekey_batch(self._db)
            reseed_archives = self._db.get_meta_json(RESEED_ARCHIVES_META)
            if reseed_archives:
                self._db.set_meta_json(RESEED_ARCHIVES_META, [
                    archive_id for archive_id in reseed_archives
                    if archive_id not in accepted_ids
                ])
            if password_rewrap_pending:
                pending_states.set_last_pushed_key_epoch(self._db, key_epoch)
                # Which key material that epoch is on the server (SM30).
                self._db.set_meta(SERVER_KEY_MATERIAL_META, hashlib.sha256(
                    bytes.fromhex(self._db.get_meta("encrypted_keypair") or "")
                ).hexdigest())
                pending_states.clear_key_change_journal(self._db)
                # A rotated identity: the server now also lists the old key
                # (certified) for this account.
                self._signing_key_rings.pop(self._user_id, None)
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

        for obj_id in accepted_ids:
            self._push_cache.pop(obj_id, None)
        if landed_journal:
            self._restore_org_recovery_blob(landed_journal, key_epoch)
        return resp

    def _envelopes_for_unknown_accounts(self, sent: dict, resp: dict, accepted_ids) -> dict:
        """``resp`` without the envelopes refused as 'unknown target user'.

        Review f474fc4 R18-M7 (deep case 2): after a reseed the emptied server
        has no account for a member until the member's own 'sezam server
        rejoin'; the envelope was a conflict on every push of every admin
        device and 'status' said the next push sends it. For a member the
        log names (or with no log) it stays queued, goes with the first push
        after the rejoin and 'status' names who it waits for
        (ENVELOPES_WAITING_FOR_REJOIN_META); for an account the log does not
        name as a member it can never land and stays local, as a refused one.
        """
        before = self._db.get_meta_json(pending_states.ENVELOPES_WAITING_FOR_REJOIN_META) or {}
        waiting = {i: u for i, u in before.items() if i not in accepted_ids}
        unknown = set()
        refused = [
            c for c in resp.get("conflicts", [])
            if (obj := sent.get(c.get("id"))) and obj["object_type"] == "envelope"
            and c.get("error") == "unknown target user"
        ]
        team = None
        if refused:
            try:
                team = self.team_state()
            except TeamLogMismatch:  # no log to judge by: it waits, as with none
                team = None
        for conflict in refused:
            obj = sent[conflict["id"]]
            row = self._db.fetchone("SELECT user_id FROM access_envelopes WHERE id = ?", (obj["id"],))
            member = team.members.get(row["user_id"]) if team is not None and row else None
            unknown.add(obj["id"])
            if team is None or (member is not None and member.active):
                waiting[obj["id"]] = row["user_id"] if row else ""
            else:
                logger.warning("Envelope %s is for an account the team log does not name: kept local", obj["id"])
                outbox.refuse(self._db, outbox.ENVELOPE, obj["id"])
                waiting.pop(obj["id"], None)
        waiting = {i: u for i, u in waiting.items() if outbox.is_pending(self._db, outbox.ENVELOPE, i)}
        if waiting != before:
            self._db.set_meta_json(pending_states.ENVELOPES_WAITING_FOR_REJOIN_META, waiting)
        if not unknown:
            return resp
        return {**resp, "conflicts": [c for c in resp.get("conflicts", []) if c.get("id") not in unknown]}

    def _moot_envelope_tombstones(self, refused: list[dict], pending_rekey: Optional[dict]) -> set[str]:
        """The ids of ``refused`` when each is the re-key's withdrawal of an
        envelope for an account the server does not know ('unknown target
        user') and the team log no longer names an active member; else empty."""
        tombstones = {t["id"]: t for t in (pending_rekey or {}).get("envelope_tombstones") or []}
        if not refused or not all(
            c.get("error") == "unknown target user" and c.get("id") in tombstones for c in refused
        ):
            return set()
        team = self.team_state()
        if team is None:
            return set()
        for c in refused:
            member = team.members.get(tombstones[c["id"]]["user_id"])
            if member is not None and member.active:
                return set()
        return {c["id"] for c in refused}

    def dirty_object_count(self) -> int:
        """Return how many unsynchronized objects a full resync would overwrite."""
        return len(self._collect_dirty_objects())

    _serialize_audit_row = staticmethod(serialize_audit_row)

    def _make_sync_object(
        self,
        id: str,
        object_type: str,
        payload: bytes,
        parent_ref: Optional[str] = None,
        target_user_id: Optional[str] = None,
        access_level: Optional[str] = None,
        version: int = 1,
        is_deleted: int = 0,
    ) -> dict:
        """Create a sync object dict with signature."""
        payload_hash = hashlib.sha256(payload).hexdigest()

        # Build canonical signed data (spec 8.2)
        canonical = self._build_signature_payload(
            id, object_type, parent_ref, target_user_id, is_deleted, version, payload_hash
        )
        signing_key = self._keypair.to_nacl_signing_key()
        signature = signing_key.sign(canonical).signature.hex()

        return {
            "id": id,
            "object_type": object_type,
            "payload": base64.b64encode(payload).decode("ascii"),
            "parent_ref": parent_ref,
            "target_user_id": target_user_id,
            "access_level": access_level,
            "version": version,
            "is_deleted": is_deleted,
            "payload_hash": payload_hash,
            "signature": signature,
        }

    @staticmethod
    def _id_to_bytes(id_str: str) -> bytes:
        """Encode ID as 26-byte NUL-padded string; ValueError on a longer one."""
        return ulid_to_bytes(id_str)

    @staticmethod
    def _build_signature_payload(
        id: str,
        object_type: str,
        parent_ref: Optional[str],
        target_user_id: Optional[str],
        is_deleted: int,
        version: int,
        payload_hash: str,
    ) -> bytes:
        """Build canonical signed data for Ed25519 signature (spec 8.2).

        Uses UTF-8 string encoding for IDs (matching server's _verify_sync_signature).

        R15 #428 (INV-3): a value the u8/u32 fields cannot hold exactly is a
        ValueError, so a pulled object carrying one is unverified, not a crash.
        One builder with the key vouchers' entry digest (R17-N1).
        """
        return key_vouchers.signed_message(
            id, object_type, parent_ref, target_user_id, is_deleted, version, payload_hash
        )
