"""Sync client — delta push/pull with the server.

Spec 8.2: Server-assigned commit_seq, idempotent retry,
rollback protection (sync checkpoint + state_hash).

Spec 8.3: Sync checkpoint with state_hash for rollback detection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import TYPE_CHECKING, Optional

import urllib.request
import urllib.error

from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

from ..crypto.aead import merge_pre_anchor
from ..crypto.envelope_crypto import create_envelope
from ..crypto.kdf import Argon2Params, derive_kek_and_proof, password_forms
from ..crypto.keys import KeyPair
from ..models import new_ulid
from ..usernames import normalize_username
from . import key_change, oplock, pending_states
from .db import VaultDB
from .rekey_abandon import OWN_LOCAL_ENVELOPES_META

if TYPE_CHECKING:
    from .crud import Vault
    from .dek import DEKManager

from .sync_common import (
    _CHECKPOINT_META_KEY,
    AccountLostOnServer,
    COMMIT_ANCHOR_META,
    compute_state_hash,
    CONFIRMED_MEMBER_KEYS_META,
    confirm_member_keys,
    IDENTITY_KEY_ROTATED,
    KDF_REPORTED_META_KEY,
    KEY_CHANGE_MISSES_DEKS,
    KEY_VOUCHERS_INCOMPLETE,
    key_ring,
    key_rotation_message,
    KeyEpochStale,
    logger,
    pull_warnings,
    RESEED_ARCHIVES_META,
    _rotated_account_name,
    server_error,
    TEAM_LOG_REQUIRED,
    ROTATED_USERNAME_META,
    SERVER_KEY_MATERIAL_META,
    SERVER_ROLLBACK_META,
    ServerError,
    auth_verify_body,
    sign_auth_challenge,
    SyncRollbackWarning,
    TOKEN_INVALID,
    TOKEN_REVOKED,
    TofuKeyChangeError,
    unsent_envelope_count,
)
from .sync_apply import ApplyMixin
from .sync_collect import CollectMixin
from .sync_held_edits import HeldEditsMixin
from .sync_org_recovery import OrgRecoveryMixin
from .sync_orphans import OrphansMixin
from .sync_own_keys import OwnKeysMixin
from .sync_pull import PullMixin
from .sync_push import PushMixin
from .sync_rekey import RekeyMixin
from .sync_resync import ResyncMixin
from .sync_send import SendMixin
from .sync_state import SyncStateMixin
from .. import key_vouchers, teamlog
from .sync_vouchers import VoucherMixin
from .sync_writers import WritersMixin
from .team_log_local import TeamLogMixin
from .team_log_state import TeamLogMismatch, anchor_pin, keep_identity_continuation, record_account_anchor

# Re-exported: callers import these from sync_client.
__all__ = [
    "_CHECKPOINT_META_KEY",
    "COMMIT_ANCHOR_META",
    "CONFIRMED_MEMBER_KEYS_META",
    "KeyEpochStale",
    "RESEED_ARCHIVES_META",
    "SERVER_ROLLBACK_META",
    "ServerError",
    "SyncClient",
    "SyncRollbackWarning",
    "TofuKeyChangeError",
    "compute_state_hash",
    "key_rotation_message",
    "pull_warnings",
    "unsent_envelope_count",
]


class SyncClient(
    SendMixin, PushMixin, CollectMixin, RekeyMixin, OwnKeysMixin, PullMixin, OrphansMixin, ApplyMixin, ResyncMixin, SyncStateMixin, WritersMixin,
    TeamLogMixin, VoucherMixin, OrgRecoveryMixin, HeldEditsMixin,
):
    """Handles sync operations with the Sezam server."""

    def __init__(self, db: VaultDB, server_url: str, keypair: KeyPair, user_id: str):
        self._db = db
        self._server_url = server_url.rstrip("/")
        self._keypair = keypair
        self._user_id = user_id
        self._token: Optional[str] = None
        self._push_cache: dict[str, dict] = {}  # id -> serialized sync object
        self._dek_mgr: Optional[DEKManager] = None
        # sync_send: the unsent items the last push left here, and why; what it tried to send.
        self._waits: dict[str, str] = {}
        self._tried: set[tuple] = set()
        self._equivocations: list[dict] = []
        self._served_older: list[dict] = []  # copies older than held, no write queued
        # The server's tombstone GC floor as of the pull being applied.
        self._gc_floor = 0
        self._tofu_checked_user_ids: set[str] = set()
        self._tofu_warnings: list[dict] = []
        self._signing_key_rings: dict[str, tuple[bytes, ...]] = {}
        # Goal #443: each signer's retired keys and the key whose voucher lists count.
        self._retired_keys: dict[str, frozenset[bytes]] = {}
        self._voucher_keys: dict[str, bytes] = {}
        self._held_index: dict[tuple[str, int], frozenset] = {}
        self._reset_vouchers()  # the per-pull voucher state (sync_vouchers)
        self._pulled_dek_ids: list[str] = []
        self._pulled_moves: list[str] = []  # folders a pull moved (sync_apply)
        self._judged_team = None  # the log the pull judged by (sync_writers)
        self._pulled_archive_successors: set[str] = set()
        self._new_unbound_dek_ids: set[str] = set()
        self._own_wraps_asked = False  # the pull asked for the own keys that do not open
        # The full resync a takeover did already (_send_lost_rotation_again): the next one is this one.
        self._resynced: Optional[dict] = None

    @property
    def token(self) -> Optional[str]:
        return self._token

    @token.setter
    def token(self, value: str) -> None:
        self._token = value

    def set_dek_manager(self, dek_mgr: DEKManager) -> None:
        """Set the DEK manager for checkpoint encryption.

        Must be called before pull() to enable encrypted checkpoint storage.
        """
        self._dek_mgr = dek_mgr

    def _require_current_kek(self) -> None:
        """Review 7c10379: a process whose KEK the password moved past judged
        ownership by it, so DEKs of the new KEK went on the foreign list for
        good. Raises KeyChangedElsewhere before any sync touches the vault."""
        if self._dek_mgr is not None:
            self._dek_mgr._wrapping_kek_id()
        self._db.require_generation()
        pending_states.refuse_old_change(self._db)

    # ── Authentication ──

    def authenticate(self) -> str:
        """Perform challenge-response auth, get JWT."""
        self._resynced = None
        username = self._get_username()
        challenge_hex = self._request("POST", "/api/auth/challenge", {"username": username})["challenge"]
        body = auth_verify_body(
            username, challenge_hex, self._keypair.to_nacl_signing_key(),
            None if self._linked_to is None else self._linked_to.to_nacl_signing_key())
        try:
            resp = self._request("POST", "/api/auth/verify", body)
        except RuntimeError as exc:
            if server_error(exc, 409, IDENTITY_KEY_ROTATED):
                # The account's keys were changed (elsewhere, or here with the
                # answer lost): taken over like a password changed elsewhere,
                # under the current name of a renamed account, not the old one
                # another account holds now (review 526419e N8). The name is
                # unsigned (R17-L): only a candidate the takeover tries.
                current_name = _rotated_account_name(exc)
                if current_name:
                    self._db.set_meta(ROTATED_USERNAME_META, current_name)
                raise KeyEpochStale() from exc
            if server_error(exc, 401):
                if pending_states.last_pushed_key_epoch(self._db) > 0:
                    # Stateful test SM14: the server lost a change of the keys
                    # it had taken (restored from a backup) and knows only the
                    # key from before. The way out is the key material it holds
                    # now, opened with the password (/auth/recover needs no login).
                    raise KeyEpochStale() from exc
                if self._named_by_team_log(self._keypair):
                    raise AccountLostOnServer() from exc
            raise
        self._token = resp["token"]
        # Review e4cd15a (low): the server's name migration may have moved
        # this account off the stored name; the answer carries the current one.
        # The name is unsigned (INV-3, review e443cbc #428): it is kept only
        # once our own key logs in under it, so a lie cannot lock us out.
        current_name = resp.get("username")
        if isinstance(current_name, str) and current_name and current_name != self._get_username():
            if self._logs_in_as(current_name):
                self._db.set_meta("username", current_name)
        self._report_legacy_kdf_params()
        return self._token

    def _logs_in_as(self, name: str) -> bool:
        """Whether the server lets this device's key log in under ``name``."""
        try:
            challenge = self._request("POST", "/api/auth/challenge", {"username": name})["challenge"]
            resp = self._request("POST", "/api/auth/verify", auth_verify_body(
                name, challenge, self._keypair.to_nacl_signing_key(), None))
        except (RuntimeError, KeyError, TypeError):
            return False
        if not isinstance(resp, dict) or not resp.get("token"):
            return False
        self._token = resp["token"]
        return True

    def _log_named_former_private(self, held: KeyPair) -> Optional[bytearray]:
        """The private keys held, when the local log names them for this account,
        to link to the ones taken over (IDENTITY_CONTINUATION_META): a log the server
        lost goes back with that link, or it named keys the account no longer
        signs in with and every sync stopped."""
        return bytearray(held.serialize_private()) if self._named_by_team_log(held) else None

    def _report_legacy_kdf_params(self) -> None:
        """Hand the server the KDF params of an account kept without them.

        Lockout review N2: such an account is reported with the 128 MiB
        default, so a new web/mobile/desktop device derives a KEK that opens
        nothing when this vault created it with other params. This vault
        holds the real ones while its salt is the server's; once the server
        agrees (or refuses for good) the salt is remembered and not asked again.
        """
        from urllib.parse import quote

        local_salt = self._db.get_meta("argon2_salt")
        local_params = self._db.get_meta_json("argon2_params")
        if not local_salt or not local_params:
            return
        if self._db.get_meta(KDF_REPORTED_META_KEY) == local_salt:
            return
        try:
            meta = self._request(
                "GET", f"/api/meta?username={quote(self._get_username())}"
            ) or {}
            if str(meta.get("argon2_salt") or "").lower() != local_salt.lower():
                return
            params = Argon2Params.from_dict(local_params).account_dict()
            if meta.get("argon2_params") != params:
                challenge_hex, signature_hex = self._signed_challenge()
                try:
                    self._request("PUT", "/api/me/kdf-params", {
                        "argon2_salt": local_salt,
                        "argon2_params": params,
                        "challenge": challenge_hex,
                        "signature": signature_hex,
                    }, auth=True)
                except RuntimeError as exc:
                    if not (server_error(exc, 409) or server_error(exc, 422)):
                        raise
                    logger.warning("Server keeps other KDF params for this account: %s", exc)
            self._db.set_meta(KDF_REPORTED_META_KEY, local_salt)
        except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
            logger.warning("Could not report the account KDF params: %s", exc)

    def _signed_challenge(self) -> tuple[str, str]:
        """Fresh server challenge signed by the current signing key."""
        resp = self._request("POST", "/api/auth/challenge", {
            "username": self._get_username(),
        })
        challenge_hex = resp["challenge"]
        return challenge_hex, sign_auth_challenge(self._keypair.to_nacl_signing_key(), challenge_hex)

    def list_users(self) -> list[dict]:
        """List server users through the admin endpoint."""
        if not self._token:
            self.authenticate()
        return self._request("GET", "/api/users", auth=True)

    def create_invitation(self) -> dict:
        """Create an invitation anchored only by this device's trusted log.

        ROOT_CAUSE_PLAN S6 (INV-1): no member joins an organisation without a
        team log, so an admin alone on the server founds it first."""
        self.require_trusted_team_log()
        if not self._token:
            self.authenticate()
        if self.team_state() is None:
            self._found_team_log_alone()
        state = self.team_state()
        try:
            response = self._request("POST", "/api/users/invite", auth=True)
        except ServerError as exc:
            # R18-L9 / R11-P1-9: a log the server lost: this device puts back what it holds (INV-7).
            if not server_error(exc, 409, TEAM_LOG_REQUIRED):
                raise
            self._refresh_team_log()
            response = self._request("POST", "/api/users/invite", auth=True)
        return {**response, "genesis_hash": state.genesis_hash}

    def _found_team_log_alone(self) -> None:
        from ..models import new_ulid

        self.pull()
        if self.team_state() is not None:
            return
        others = [u.get("id") for u in self.list_users()
                  if u.get("id") != self._user_id and u.get("status") == "active"]
        if others:
            raise RuntimeError(
                "This organisation has other accounts but no team log: start it with "
                "'sezam team-log init', which confirms their fingerprints, then invite."
            )
        self.found_team_log(new_ulid())

    def create_provisioning_token(self) -> dict:
        """One-time device token anchored only by this device's trusted log."""
        self.require_trusted_team_log()
        state = self.team_state()
        if not self._token:
            self.authenticate()
        response = self._request("POST", "/api/auth/provisioning-token", auth=True)
        return {**response, "genesis_hash": state.genesis_hash if state is not None else None}

    def approve_user(self, user_id: str) -> dict:
        """Approve a pending user through the admin endpoint."""
        if not self._token:
            self.authenticate()
        return self._request("PATCH", f"/api/users/{user_id}/approve", auth=True)

    def allow_key_reset(self, user_id: str) -> dict:
        """Admin: let the user replace the key material once without the
        current password (e.g. after an org recovery)."""
        if not self._token:
            self.authenticate()
        return self._request("POST", f"/api/users/{user_id}/allow-key-reset", auth=True)

    def unlock_recovery(self, user_id: str) -> dict:
        """Admin: clear a password lockout; returns the one-time unlock code."""
        if not self._token:
            self.authenticate()
        return self._request("POST", f"/api/users/{user_id}/unlock-recovery", auth=True)

    def verified_encryption_pk(self, user_id: str) -> bytes:
        """A member's X25519 key, pinned (TOFU) together with its signing key.

        A key that changed since it was pinned raises TofuKeyChangeError: a
        folder DEK is never sealed for a key the server swapped in.
        """
        if user_id == self._user_id:
            raise ValueError("Use the local keypair for the current user")
        if not self._token:
            self.authenticate()
        if self._get_signing_pk(user_id) is None:
            raise RuntimeError(f"No public keys are known for user {user_id}")
        row = self._db.fetchone(
            "SELECT encryption_pk FROM known_keys WHERE user_id = ?", (user_id,)
        )
        if row is None or len(bytes(row["encryption_pk"])) != 32:
            raise RuntimeError(f"No verified encryption key for user {user_id}")
        return bytes(row["encryption_pk"])

    def unpin_member_key(self, user_id: str) -> None:
        """Forget a member's pinned keys; the next contact pins them anew."""
        self._db.execute("DELETE FROM known_keys WHERE user_id = ?", (user_id,))
        self._tofu_checked_user_ids.discard(user_id)
        self._signing_key_rings.pop(user_id, None)

    def pin_envelope_holder_keys(
        self, exclude: tuple[str, ...] = (), former_sks: tuple[bytes, ...] = ()
    ) -> None:
        """Pin the keys of the members this account sealed folders for.

        Stateful test SM46: a device of the admin account that never synced a
        record of a member (the grant was made on another device) had no
        pinned key for them, so a re-key or an identity rotation there failed
        for good ('Missing verified encryption key'). The server's key is
        taken only when it opens one of the account's own envelopes for the
        member: then it is the key the granting device confirmed. ``former_sks``
        are identities this device held before (stateful test SM83: an
        envelope sealed under one opens with it, not with an identity rotated
        on another device and taken over here).
        """
        holders = self._db.fetchall(
            "SELECT DISTINCT user_id FROM access_envelopes "
            "WHERE created_by = ? AND user_id != ? "
            "AND user_id NOT IN (SELECT user_id FROM known_keys)",
            (self._user_id, self._user_id),
        )
        if not holders:
            return
        from ..crypto.envelope_crypto import open_envelope

        own_sks = (self._keypair.to_nacl_private_key().encode(), *former_sks)
        for holder in holders:
            user_id = holder["user_id"]
            if user_id in exclude:
                continue
            try:
                encryption_pk = self.verified_encryption_pk(user_id)
            except (RuntimeError, OSError) as exc:
                logger.warning("No key for member %s from the server: %s", user_id, exc)
                continue
            proven = False
            for env in self._db.fetchall(
                "SELECT encrypted_dek FROM access_envelopes WHERE created_by = ? AND user_id = ?",
                (self._user_id, user_id),
            ):
                for own_sk in own_sks:
                    try:
                        dek = open_envelope(bytes(env["encrypted_dek"]), bytes(own_sk), encryption_pk)
                    except Exception:
                        continue
                    dek[:] = b"\x00" * len(dek)
                    proven = True
                    break
                if proven:
                    break
            if not proven:
                # Left unpinned: whatever needs this member's key (and only
                # that) stops at 'Missing verified encryption key'.
                self.unpin_member_key(user_id)
                logger.warning(
                    "The server's key for member %s does not open the folders this account "
                    "shared with them; not pinned", user_id,
                )

    def _revoked_unpinned_holders(self, dek_ids: list[str], revoked_user_id: str) -> set[str]:
        """The members a re-key gives no envelope on the new DEK.

        Stateful test SM52: the rebase pulled an envelope another device
        granted on the revoked DEK; its member's key was never pinned here, so
        the rebase stopped on every push ('Missing verified encryption key').
        Their key is pinned as SM46 does; a member revoked on the server
        meanwhile gets nothing (the server refuses that envelope, and their
        own re-key would drop it).
        """
        marks = ",".join("?" * len(dek_ids))
        unpinned = {
            row["user_id"] for row in self._db.fetchall(
                f"SELECT DISTINCT user_id FROM access_envelopes WHERE dek_id IN ({marks}) "
                "AND user_id NOT IN (SELECT user_id FROM known_keys) AND user_id NOT IN (?, ?)",
                (*dek_ids, revoked_user_id, self._user_id),
            )
        }
        if not unpinned:
            return {revoked_user_id}
        self.pin_envelope_holder_keys(exclude=(revoked_user_id,))
        revoked = {u.get("id") for u in self.list_users() if u.get("status") == "revoked"}
        return {revoked_user_id} | (unpinned & revoked)

    def revoke_user(self, user_id: str) -> dict:
        """Revoke a user through the spec-defined admin endpoint."""
        if not self._token:
            self.authenticate()
        return self._request("DELETE", f"/api/users/{user_id}", auth=True)

    def list_shares(self) -> list[dict]:
        """List active Secure Share links through the admin endpoint."""
        if not self._token:
            self.authenticate()
        return self._request("GET", "/api/shares", auth=True)

    def revoke_share(self, share_id: str) -> dict:
        """Revoke a Secure Share link through the owner/admin endpoint."""
        if not self._token:
            self.authenticate()
        return self._request("DELETE", f"/api/share/{share_id}", auth=True)

    def poll_share_notifications(self) -> list[dict]:
        """Claim pending Secure Share view notifications for this user."""
        if not self._token:
            self.authenticate()
        return self._request("GET", "/api/share-notifications", auth=True)

    def get_ai_policy(self) -> Optional[dict]:
        """The account's signed remote AI kill switch, or None if never set.

        Untrusted: the caller verifies it (sezam.mcp.remote_policy).
        """
        if not self._token:
            self.authenticate()
        try:
            resp = self._request("GET", "/api/ai-policy", auth=True)
        except RuntimeError as exc:
            if not server_error(exc, 401):
                raise
            self.authenticate()  # the token expired
            resp = self._request("GET", "/api/ai-policy", auth=True)
        return (resp or {}).get("policy")

    def put_ai_policy(self, enabled: bool, epoch: int, signature_hex: str) -> dict:
        """Publish a signed remote AI kill switch for this account."""
        if not self._token:
            self.authenticate()
        return self._request(
            "PUT", "/api/ai-policy",
            {"enabled": enabled, "epoch": epoch, "signature": signature_hex},
            auth=True,
        )

    # ── Push ──

    @staticmethod
    def _carry_own_anchor(vault: "Vault", server_keypair: KeyPair, kek: bytes | bytearray) -> None:
        """R15 (goal #429): account keys without the anchor this device holds
        are a downgrade only when they open under a password state this
        device left before it had the anchor (its pre-anchor history). Under
        any other state another device changed the password without ever
        holding the anchor (an org recovery while this device's first
        anchored change had not landed): the server held no anchor to strip,
        and the anchor trusted here goes on with the keys."""
        from hmac import compare_digest

        from ..crypto.aead import parse_pre_anchor, pre_anchor_check

        anchor = vault.keypair.confirmed_genesis
        if server_keypair.confirmed_genesis is not None or anchor is None:
            return
        check = pre_anchor_check(kek)
        if any(compare_digest(entry[4], check) for entry in parse_pre_anchor(vault._known_pre_anchor())):
            return  # a state left without the anchor: rebind_server_identity refuses it
        server_keypair.confirmed_genesis = anchor

    @oplock.held
    def adopt_rotated_key_material(
        self, vault: "Vault", account_password: str, *, resync: Optional[dict] = None,
    ) -> int:
        """Take over a password change made on another device (review 2052248 #1).

        The server's DEKs are wrapped under the KEK of the current account
        password, so this device derives it from the server-held salt and
        params, proves it via /auth/recover, opens the account keypair with it
        and re-wraps everything local under that KEK. The vault then unlocks
        with the account password and holds the server's key_epoch. A wrong
        password changes nothing. Returns the adopted key_epoch.
        """
        from urllib.parse import quote

        from .crud import open_server_keypair, recover_with_password, server_account_kdf

        # Review c02cc47 R17-L: the name a 409 'Identity key rotated' carried
        # is unsigned. It is tried first and kept only once /auth/recover
        # under it opens this account; a lie falls back to the stored name.
        stored = self._get_username()
        candidate = normalize_username(self._db.get_meta(ROTATED_USERNAME_META) or "")
        names = [name for name in dict.fromkeys((candidate, stored)) if name]
        for index, username in enumerate(names):
            try:
                meta = self._request("GET", f"/api/meta?username={quote(username)}") or {}
                if not meta.get("argon2_salt"):
                    raise RuntimeError("Server did not return the account KDF parameters")
                salt = bytes.fromhex(meta["argon2_salt"])
                params = server_account_kdf(meta, self._db)
                try:
                    kek, resp = recover_with_password(
                        lambda body: self._request("POST", "/api/auth/recover", body),
                        username, account_password, salt, params,
                    )
                except RuntimeError as exc:
                    if server_error(exc, 401) or server_error(exc, 403):
                        raise RuntimeError("Wrong current account password") from exc
                    raise
                if resp.get("user_id") != self._db.get_meta("user_id"):
                    kek[:] = b"\x00" * len(kek)
                    raise RuntimeError("Server returned a different account")
            except RuntimeError:
                if index + 1 < len(names):
                    continue
                raise
            break
        if candidate:
            if username == candidate and candidate != stored:
                self._db.set_meta("username", candidate)
            self._db.set_meta(ROTATED_USERNAME_META, "")
        server_keypair = None
        try:
            if bytes.fromhex(resp.get("argon2_salt") or "") != salt:
                raise RuntimeError("Server changed the account salt during recovery")
            server_keypair = open_server_keypair(resp, kek)
            if server_keypair is None:
                raise RuntimeError("Server holds no account keypair")
            self._carry_own_anchor(vault, server_keypair, kek)
            key_epoch = int(resp.get("key_epoch") or 0)
            if self._server_lost_own_rotation(server_keypair, vault.keypair):
                self._send_lost_rotation_again(
                    vault, account_password, server_keypair, kek, salt, params, key_epoch, resync)
                return int(self._db.get_meta("key_epoch") or "0")
            self.take_over(vault, kek, salt, params, key_epoch, server_keypair,
                           bytes.fromhex(resp["encrypted_keypair"]))
            return key_epoch
        finally:
            kek[:] = b"\x00" * len(kek)
            if server_keypair is not None and server_keypair is not vault.keypair:
                server_keypair.zeroize()

    def _send_lost_rotation_again(
        self, vault: "Vault", password: str, server_keypair: KeyPair,
        kek: bytearray, salt: bytes, params: Argon2Params, key_epoch: int, resync: Optional[dict],
    ) -> None:
        """Capability run 277: the server went back to a backup from before a
        change of this account's keys that this device's team log holds
        (member.keys). Taking its retired keys over would put the device out of
        the team; the change to the keys held here goes out once more, from the
        server's. Not taken, nothing changed here: the next sync asks again.

        Another device of the account may have written there since, with the
        keys of the backup: this device then needs its writes first, by the
        full resync the user confirmed ('sezam pull --full-resync', ``resync``
        its options). The copy it saves is the one with the unsent changes: the
        full resync that asked for the password returns it, not a second one."""
        kdf = None
        try:
            vault.current_auth_proof(password)[:] = bytes(32)
            # Stateful test SM23b: other devices took the lost change over, so
            # it comes back as the same KEK, not as another one at their epoch.
            kdf = (bytes.fromhex(self._db.get_meta("argon2_salt")),
                   Argon2Params.from_dict(self._db.get_meta_json("argon2_params")))
        except ValueError:
            pass  # the server's password is another one than this device's
        sender = type(self)(self._db, self._server_url, server_keypair, self._user_id)
        sender.set_dek_manager(self._dek_mgr)
        sender._linked_to = vault.keypair

        def remember() -> None:
            # The server's log is followed below and may name the server's keys
            # again: cut from there on, this says they are the older ones.
            keep_identity_continuation(
                self._db, vault.dek_mgr._kek, self._user_id, bytes(server_keypair.serialize_private()))

        remember()
        with key_change.online():
            # The backup's log is older too; it names these keys once this device's is back.
            sender._refresh_team_log()
        proof = next(proof for form in password_forms(password)
                     for made, proof in [derive_kek_and_proof(form, salt, params, exact=True)] if made == kek)

        def send() -> None:
            key_change.send(
                sender, vault, password, {"current_auth_proof": proof.hex()},
                keypair=vault.keypair, kdf=kdf, epoch=key_epoch + 1, keeps_password=True, tries=1,
                absent=key_change.folder_keys_not_sealed(vault, sender.team_state()),
            )

        resynced = None
        try:
            send()
        except key_change.NotChanged as exc:
            if getattr(exc.__cause__, "code", None) not in (KEY_VOUCHERS_INCOMPLETE, KEY_CHANGE_MISSES_DEKS):
                raise
            if resync is None:
                raise key_change.ServerWentBack() from exc

            def still_ahead() -> None:
                # Cut from here on, the next sign-in with the keys held here is
                # refused; it comes back to this function (KeyEpochStale).
                pending_states.set_last_pushed_key_epoch(self._db, key_epoch + 1)
                self._db.set_meta(SERVER_KEY_MATERIAL_META, "")
                remember()  # under the KEK the vault has now

            # What it wrote opens with the server's password, which this vault takes now.
            vault.adopt_account_kek(kek, salt, params, key_epoch=key_epoch, before_commit=still_ahead)
            resynced = sender.full_resync(**resync)
            send()
        self._keypair = vault.keypair
        self._forget_session()
        self._resynced = resynced
        logger.warning("The server had lost this account's change of keys; it has it again")

    @oplock.held
    def take_over(
        self, vault: "Vault", kek, salt: bytes, params: Argon2Params, key_epoch: int,
        account_keypair: KeyPair, bundle: bytes, *, way_back=None,
    ) -> None:
        """This device takes the login record the server has: the KEK, the
        epoch, the account's keys (``bundle`` as the server holds it), in one
        local transaction. Every own key here is sealed again under the KEK.

        ``way_back``: the snapshot from before a change this device made
        itself (key_change.py); it stays until the new password opened the
        vault.
        """
        held = vault.keypair
        same_keys = (account_keypair.signing_pk, account_keypair.encryption_pk) == (held.signing_pk, held.encryption_pk)
        log_named = None if same_keys else self._log_named_former_private(held)
        former_sk = None if same_keys else bytearray(held.to_nacl_private_key().encode())
        carried = {} if same_keys else self.rotation_carried_keys()
        waiting = [] if same_keys else key_change.waiting_sealed_again(self, vault, account_keypair)
        anchors = held.confirmed_genesis, held.pre_anchor
        # The bundle opened with the password, so its anchor is the account's own.
        published = (same_keys and account_keypair.confirmed_genesis is not None
                     and not anchor_pin(self._db, account_keypair.confirmed_genesis)["conflict"])
        if published:
            held.confirmed_genesis = account_keypair.confirmed_genesis
            held.pre_anchor = merge_pre_anchor(account_keypair.pre_anchor, vault._known_pre_anchor())

        def bind() -> None:  # Review c02cc47 R17-N5: one transaction with the takeover
            self._db.set_meta(SERVER_KEY_MATERIAL_META, hashlib.sha256(bundle).hexdigest())
            if same_keys:
                if published:
                    record_account_anchor(self._db, held)
                return
            vault.bind_taken_over_identity(self._db.get_meta("user_id"), account_keypair, log_named)
            for payload, envelope_id in waiting:
                self._db.execute("UPDATE access_envelopes SET encrypted_dek = ? WHERE id = ?", (payload, envelope_id))
            self._db.set_meta_json(OWN_LOCAL_ENVELOPES_META, [
                item for item in self._db.get_meta_json(OWN_LOCAL_ENVELOPES_META) or []
                if item["dek_id"] not in carried
            ] + [
                {"id": new_ulid(), "dek_id": dek_id, "user_id": self._user_id,
                 "created_by": self._user_id, "access_level": level,
                 "encrypted_dek": create_envelope(
                     raw, account_keypair.to_nacl_private_key().encode(),
                     bytes(account_keypair.encryption_pk)).hex()}
                for dek_id, (raw, level) in sorted(carried.items())
            ])

        adopted = False
        try:
            vault.adopt_account_kek(kek, salt, params, key_epoch=key_epoch, before_commit=bind, way_back=way_back)
            adopted = True
        finally:
            for raw, _level in carried.values():
                raw[:] = b"\x00" * len(raw)
            if log_named is not None:
                log_named[:] = b"\x00" * len(log_named)
            if not adopted:
                held.confirmed_genesis, held.pre_anchor = anchors
                if former_sk is not None:
                    former_sk[:] = b"\x00" * len(former_sk)
        self._keypair = vault.keypair
        if not same_keys:
            # Stateful test SM11: the ring loaded before held only the old
            # key, so the records just re-signed with the new one were
            # refused as forged on every push of this session.
            self._signing_key_rings.pop(self._user_id, None)
        # The change bumped token_epoch; a token issued before it is dead.
        self._token = None
        # Cached push objects hold DEK wraps under the superseded KEK at the
        # same version (the re-wrap keeps versions); resending one would put
        # a DEK on the server that no device can open.
        self._push_cache.clear()
        if former_sk is not None:
            # Stateful test SM83: this device's envelopes are still sealed
            # under the identity it held; only that one proves the members'
            # keys, which a re-key or the next rotation here seals for.
            try:
                self.pin_envelope_holder_keys(former_sks=(former_sk,))
            except (RuntimeError, OSError) as exc:
                logger.warning("Member keys not pinned: %s", exc)
            finally:
                former_sk[:] = b"\x00" * len(former_sk)

    @oplock.held
    def change_password(
        self, vault: "Vault", password: str, new_password: str,
        *, new_params: Optional[Argon2Params] = None, rotate_identity: bool = False,
    ) -> "key_change.Done":
        """Change the account's password, KDF or own keys on the server, then
        here (key_change.py): done, or nothing was changed."""
        return key_change.change(
            self, vault, password, new_password, new_params=new_params, rotate_identity=rotate_identity)

    def prepare_key_change(self) -> None:
        """Log in and pull before a password, KDF or identity change.

        The change re-wraps every folder key this device holds, at its next
        version, and the server takes it only together with every active one
        (stateful test SM15). Built on folder keys another device changed or
        added since the last pull (a rotation taken over without a pull, a new
        folder), it was refused with 409 on every push. Raises before any
        local change when the device cannot log in or pull.
        """
        self.authenticate()
        try:
            went_back = self.pull().get("rollback_warning")
        except RuntimeError:
            if self._db.get_meta(SERVER_ROLLBACK_META) is None:
                raise
            went_back = True
        if went_back or self._db.get_meta(SERVER_ROLLBACK_META) is not None:
            # Stateful test SM19: the server was restored from a backup. Its
            # folder keys are older than this device's.
            raise key_change.ServerWentBack()
        try:
            self.pin_envelope_holder_keys()  # an identity rotation re-seals them (SM46)
        except Exception as exc:  # a password change does not need them
            logger.warning("Member keys not pinned: %s", exc)

    def _check_key_epoch(self, resp: dict) -> None:
        """Raise KeyEpochStale when the server holds key material we lack.

        A newer epoch: the keys were changed elsewhere, or here with the
        answer lost. An older one: the server lost a change (restored from a
        backup, SM12), its DEKs are under the password it has now and this
        device would wrap new ones under a KEK no other device could open. The
        same epoch with other material: it lost ours and took another one to
        that epoch (SM30).
        """
        server_key_epoch = int(resp.get("key_epoch", 0))
        local_key_epoch = int(self._db.get_meta("key_epoch") or "0")
        if server_key_epoch > local_key_epoch or ("key_epoch" in resp and server_key_epoch < local_key_epoch):
            raise KeyEpochStale(server_key_epoch)
        server_hash = resp.get("key_material_hash")
        known_hash = self._db.get_meta(SERVER_KEY_MATERIAL_META)
        if server_hash and known_hash and server_hash != known_hash:
            raise KeyEpochStale(server_key_epoch)

    def _signer_id(self, obj: dict) -> str:
        """The account whose key ``_verify_object_signature`` checks.

        Ownership remains stable across admin re-key; the latest version's
        signer is verified."""
        return (
            obj.get("signature_user_id")
            or obj.get("owner_id")
            or obj.get("user_id")
            or self._user_id
        )

    def _verify_object_signature(self, obj: dict) -> bool:
        """Verify the client_signature on a pulled object using known_keys cache."""
        signature_hex = obj.get("signature") or obj.get("client_signature")
        if not signature_hex:
            return False

        signer_id = self._signer_id(obj)
        signing_pks = self._get_signing_pks(signer_id)
        if not signing_pks:
            return False

        try:
            payload = base64.b64decode(obj["payload"], validate=True)
            actual_payload_hash = hashlib.sha256(payload).hexdigest()
            payload_hash = obj.get("payload_hash")
            if not payload_hash or payload_hash.lower() != actual_payload_hash:
                return False

            canonical = self._build_signature_payload(
                id=obj["id"],
                object_type=obj["object_type"],
                parent_ref=obj.get("parent_ref"),
                target_user_id=obj.get("target_user_id"),
                is_deleted=obj.get("is_deleted", 0),
                version=obj.get("version", 1),
                payload_hash=payload_hash,
            )
            signature_bytes = bytes.fromhex(signature_hex)
            for signing_pk in signing_pks:
                if not self._is_retired(signer_id, signing_pk):
                    if self._log_retired_key(signer_id, signing_pk):
                        continue
                else:
                    # Goal #443: a retired key vouches only for what a voucher list
                    # or this device's copy names (R17-N1: the whole signed message,
                    # signer and key), not what the server dates before the rotation.
                    entry = key_vouchers.object_entry(obj, signer_id, signing_pk)
                    if entry is None or entry not in self._vouched(signer_id):
                        if self._signed_by(obj, signing_pk):
                            self._unvouched[obj["id"]] = signer_id
                            if self._held_digests(obj["id"], obj.get("version", 1)):
                                self._equivocated.add(obj["id"])
                        continue
                try:
                    VerifyKey(signing_pk).verify(canonical, signature_bytes)
                except (BadSignatureError, ValueError):
                    continue
                self._verified_entries[obj["id"]] = (obj, signer_id, bytes(signing_pk))
                return True
            return False
        except (ValueError, KeyError) as exc:
            logger.warning("Signature verification failed for %s: %s", obj.get("id"), exc)
            return False

    def confirm_tofu_key_change(
        self, change: TofuKeyChangeError, verified_fingerprint: str
    ) -> None:
        """Persist a changed peer key only after its fingerprint was verified."""
        detected_fingerprint = hashlib.sha256(
            change.signing_pk + change.encryption_pk
        ).hexdigest()
        if (
            verified_fingerprint != change.new_fingerprint
            or change.new_fingerprint != detected_fingerprint
        ):
            raise ValueError("Verified fingerprint does not match the detected key change")

        existing = self._db.fetchone(
            "SELECT fingerprint FROM known_keys WHERE user_id = ?",
            (change.user_id,),
        )
        if existing is None or existing["fingerprint"] != change.old_fingerprint:
            raise RuntimeError("Pinned key changed while confirmation was pending")

        self._db.execute(
            "UPDATE known_keys SET signing_pk = ?, encryption_pk = ?, fingerprint = ?, "
            "last_verified = ? WHERE user_id = ?",
            (
                change.signing_pk,
                change.encryption_pk,
                change.new_fingerprint,
                int(time.time() * 1000),
                change.user_id,
            ),
        )
        # The caller verified this fingerprint, so sharing needs no second ask.
        confirm_member_keys(self._db, {change.user_id: change.new_fingerprint})
        self._tofu_checked_user_ids.add(change.user_id)
        ring = change.signing_key_ring
        if not ring or ring[0] != change.signing_pk:
            ring = (change.signing_pk,)
        self._signing_key_rings[change.user_id] = ring

    _key_ring_from_response = staticmethod(key_ring)

    def _get_signing_pks(self, user_id: str) -> tuple[bytes, ...]:
        cached = self._signing_key_rings.get(user_id)
        if cached is not None:
            return cached

        if user_id == self._user_id:
            try:
                response = self._request("GET", f"/api/users/{user_id}/keys", auth=True)
                signing_pk = bytes.fromhex(response["signing_pk"])
                encryption_pk = bytes.fromhex(response["encryption_pk"])
                ring = self._key_ring_from_response(
                    user_id, signing_pk, encryption_pk, response
                )
                self._remember_retired_keys(user_id, response)
                if (
                    signing_pk != self._keypair.signing_pk
                    or encryption_pk != self._keypair.encryption_pk
                ):
                    # Stateful test SM14: the account's key is not this
                    # device's (changed elsewhere, or a restored server lost
                    # the change). Verifying its records against the local key
                    # alone failed every sync; the way out is the key material
                    # the server holds.
                    raise KeyEpochStale()
                if self._linked_to is not None:  # what this device wrote since with the keys put back
                    ring = (*ring, self._linked_to.signing_pk)
                self._signing_key_rings[user_id] = ring
                return ring
            except KeyEpochStale:
                raise
            except Exception as exc:
                logger.warning("Could not load historical keys for current user: %s", exc)
                return (self._keypair.signing_pk,)

        signing_pk = self._get_signing_pk(user_id)
        if signing_pk is None:
            return ()
        return self._signing_key_rings.get(user_id, (signing_pk,))

    def _pin_log_member_keys(self, user_id: str, served: tuple[bytes, bytes]):
        """Pin the keys the trusted team log names for ``user_id`` when the
        server serves others on first contact; returns the new known_keys row,
        or None (no trusted log, not a member, or the same keys)."""
        try:
            state = self.team_state()
            trusted = state is not None and self.team_log_trusted(state)
        except (TeamLogMismatch, teamlog.TeamLogError):  # no log held: the server's word alone
            return None
        member = teamlog.member_with_keys(state, user_id) if trusted else None
        if member is None:
            return None
        logged = (bytes.fromhex(member.signing_pk), bytes.fromhex(member.encryption_pk))
        if logged == served:
            return None
        logger.warning(
            "The server's keys for %s are not the ones the team log names; the log's are pinned",
            user_id,
        )
        now_ms = int(time.time() * 1000)
        self._db.execute(
            "INSERT OR REPLACE INTO known_keys "
            "(user_id, signing_pk, encryption_pk, fingerprint, first_seen, last_verified) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, logged[0], logged[1], hashlib.sha256(logged[0] + logged[1]).hexdigest(),
             now_ms, now_ms),
        )
        return self._db.fetchone(
            "SELECT signing_pk, encryption_pk, fingerprint, first_seen, last_verified "
            "FROM known_keys WHERE user_id = ?",
            (user_id,),
        )

    def _get_signing_pk(self, user_id: str) -> Optional[bytes]:
        """Resolve and TOFU-check a user's current Ed25519 signing public key.

        First use pins the server's keys, unless the trusted team log names
        others for this member: then the log's are pinned and the server's
        answer is a key change to confirm (review f474fc4 R18-M8), never a pin
        made from a lie."""
        if user_id == self._user_id:
            return self._keypair.signing_pk

        existing = self._db.fetchone(
            "SELECT signing_pk, encryption_pk, fingerprint, first_seen, last_verified "
            "FROM known_keys WHERE user_id = ?",
            (user_id,),
        )
        if existing and user_id in self._tofu_checked_user_ids:
            return bytes(existing["signing_pk"])

        try:
            resp = self._request("GET", f"/api/users/{user_id}/keys", auth=True)
            if resp and resp.get("signing_pk") and resp.get("encryption_pk"):
                signing_pk = bytes.fromhex(resp["signing_pk"])
                encryption_pk = bytes.fromhex(resp["encryption_pk"])
                retired = False
                if existing is None:
                    existing = self._pin_log_member_keys(user_id, (signing_pk, encryption_pk))
                # A key the log retired is no change to confirm, on first contact
                # or after it (#513 capability run 792: a device behind its
                # account's rotation reseeded the server on it): the pinned keys
                # answer, and what the retired key signed is held back.
                try:
                    retired = existing is not None and self._log_retired_key(user_id, signing_pk)
                except (TeamLogMismatch, teamlog.TeamLogError):
                    retired = False  # no trusted log: the pin and its TOFU check answer
                if retired:
                    signing_pk = bytes(existing["signing_pk"])
                    encryption_pk = bytes(existing["encryption_pk"])
                fingerprint = hashlib.sha256(signing_pk + encryption_pk).hexdigest()
                now_ms = int(time.time() * 1000)

                if existing:
                    keys_changed = (
                        bytes(existing["signing_pk"]) != signing_pk
                        or bytes(existing["encryption_pk"]) != encryption_pk
                    )
                    if keys_changed:
                        warning = {
                            "user_id": user_id,
                            "old_fingerprint": existing["fingerprint"],
                            "new_fingerprint": fingerprint,
                        }
                        self._tofu_warnings.append(warning)
                        logger.warning(
                            "TOFU WARNING: public keys changed for user %s! "
                            "Possible MITM attack or legitimate key rotation. "
                            "Old fingerprint: %s, new: %s",
                            user_id,
                            warning["old_fingerprint"],
                            warning["new_fingerprint"],
                        )
                        try:
                            ring = self._key_ring_from_response(
                                user_id, signing_pk, encryption_pk, resp
                            )
                            self._remember_retired_keys(user_id, resp)
                        except Exception:
                            ring = (signing_pk,)
                        raise TofuKeyChangeError(
                            user_id,
                            warning["old_fingerprint"],
                            warning["new_fingerprint"],
                            signing_pk,
                            encryption_pk,
                            ring,
                        )
                    first_seen = existing["first_seen"]
                    last_verified = existing["last_verified"]
                else:
                    first_seen = now_ms
                    last_verified = now_ms

                self._db.execute(
                    "INSERT OR REPLACE INTO known_keys "
                    "(user_id, signing_pk, encryption_pk, fingerprint, first_seen, last_verified) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        user_id,
                        signing_pk,
                        encryption_pk,
                        fingerprint,
                        first_seen,
                        last_verified,
                    ),
                )
                if retired:
                    self._signing_key_rings[user_id] = (signing_pk,)
                else:
                    self._signing_key_rings[user_id] = self._key_ring_from_response(
                        user_id, signing_pk, encryption_pk, resp
                    )
                    self._remember_retired_keys(user_id, resp)
                self._tofu_checked_user_ids.add(user_id)
                return signing_pk
        except TofuKeyChangeError:
            raise
        except Exception:
            logger.warning("Could not refresh signing key for user %s", user_id)

        self._tofu_checked_user_ids.add(user_id)
        if existing:
            return bytes(existing["signing_pk"])
        ring = self._log_member_key_ring(user_id)
        if ring:
            self._signing_key_rings[user_id] = ring
            return ring[0]
        return None

    # ── HTTP helpers ──

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
        auth: bool = False,
        extra_headers: Optional[dict[str, str]] = None,
        relogin: bool = True,
    ) -> Optional[dict]:
        """Make HTTP request to server."""
        url = self._server_url + path

        headers = {"Content-Type": "application/json"}
        if auth and not self._token and relogin:
            # A failed re-login (below) leaves no session; a caller that
            # tolerated that error must not go on without one.
            self.authenticate()
        if auth and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if extra_headers:
            headers.update(extra_headers)

        data = json.dumps(body).encode("utf-8") if body else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            # R16-M3: other processes' writes do not wait for this request.
            with oplock.network(self._db), urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            error = ServerError(e.code, e.read().decode("utf-8", errors="replace"))
            if (
                e.code == 401 and auth and self._token and relogin
                and error.code in (TOKEN_REVOKED, TOKEN_INVALID)
            ):
                # Stateful test SM10: a password change or identity rotation on
                # another device (or the token's age) ended this session. The
                # server refused before doing anything, so logging in again
                # and repeating is safe; the new login says what changed.
                self._token = None
                self.authenticate()
                return self._request(method, path, body, auth, extra_headers, relogin=False)
            raise error

    def _get_username(self) -> str:
        """Get username from vault metadata."""
        # N3: a vault created before the CLI trimmed may hold " alice".
        return normalize_username(self._db.get_meta("username") or "") or "admin"
