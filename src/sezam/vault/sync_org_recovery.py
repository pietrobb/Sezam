"""The sync client's org recovery: what a push and a connect do about it.

Shares are set up and used in org_recovery_server.py; split from
sync_client.py and team_log_local.py (review d615826 R6-H, MAX_LINES)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from nacl.signing import VerifyKey

from .. import teamlog
from .sync_common import logger
from .team_log_state import SERVER_WRAP_META, _refusal_from_server

if TYPE_CHECKING:
    from .crud import Vault


class OrgRecoveryMixin:
    """The sync client's org recovery: its local wrap and the log's records."""

    @classmethod
    def org_recovery_after_connect(cls, vault: "Vault", password: str) -> Optional[str]:
        """Capability review run 91: an org recovery set up before 'connect'
        is registered now. Returns what to tell the user, or None when org
        recovery is not set up on this vault."""
        if not vault.org_recovery_configured() or not vault.db.get_meta("server_url"):
            return None
        from .org_recovery_server import STALE_NOTE, register_while_password_known, registration_issue

        try:
            issue = registration_issue(vault)
        except (RuntimeError, OSError) as exc:
            return f"Warning: the server did not say whether it knows this vault's org recovery ({exc})."
        if issue == "stale":
            return f"Warning: {STALE_NOTE}"
        return register_while_password_known(vault, password)

    def server_org_recovery_stale(self) -> bool:
        """True when this account's org recovery on the server wraps an old KEK.

        The blob is sealed under a recovery key only the share holders can
        rebuild, so no client can re-wrap it after a password change: an
        admin prints the shares again.
        """
        try:
            status = self._request("GET", "/api/org-recovery/status", auth=True) or {}
        except (RuntimeError, OSError):
            return False
        return bool(status.get("stale")) and status.get("created_by") == self._user_id

    def _drop_refused_org_recovery(self, exc: BaseException) -> bool:
        """The server refused this device's org.recovery record: its blob is of a
        newer setup (made elsewhere) than the one named here. The records leave
        the queue; True when they were in it. The shares of this device's setup
        still open this vault here until the log names the newer key, which is
        then adopted in its place (adopt_logged_org_recovery)."""
        from .team_log_local import _set_queued_changes

        detail = _refusal_from_server(exc)
        if detail is None or detail.get("team_log_code") != "org_recovery_superseded":
            return False
        pending = self.pending_team_changes()
        rest = [change for change in pending if change[0] not in ("org.recovery", "org.recovery.wrap")]
        _set_queued_changes(self._db, rest)
        return len(rest) < len(pending)

    def adopt_logged_org_recovery(self) -> None:
        """Admin: keep a local KEK wrap of a recovery set up on another client.

        Review 8595ec1 #4 (capability run 314): a recovery set up on the web
        lived only in the server's blob, so a server restored from before it
        lost the KEK wrap and the shares opened nothing. When the log names a
        recovery key of this admin that this vault does not hold and the
        server's blob is of that key, the KEK is wrapped here too (to the
        X25519 form of the Ed25519 recovery key): 'sezam org-recovery' then
        works with those shares and puts the blob back. Only a key the log
        names (signed by this admin) is taken, never one the server reports.
        """
        from nacl.public import SealedBox

        state = self.team_state()
        if state is None or self._dek_mgr is None or not teamlog.is_admin(state, self._user_id):
            return
        logged = teamlog.recovery_key(state, self._user_id)
        if logged is None or logged == self._db.get_meta("org_recovery_signing_pk"):
            return
        if any(kind == "org.recovery" for kind, _ in self.pending_team_changes()):
            return  # a setup here waits to replace it
        try:
            status = self._request("GET", "/api/org-recovery/status", auth=True) or {}
        except RuntimeError as exc:
            logger.warning("Org recovery status not known: %s", exc)
            return
        if (
            not status.get("configured") or status.get("stale")
            or status.get("created_by") != self._user_id
            or status.get("recovery_signing_pk") != logged
        ):
            return
        recovery_pk = VerifyKey(bytes.fromhex(logged)).to_curve25519_public_key()
        wrapped = SealedBox(recovery_pk).encrypt(bytes(self._dek_mgr._kek))
        with self._db.transaction(immediate=True):
            self._db.set_meta("org_recovery_pk", bytes(recovery_pk).hex())
            self._db.set_meta("org_recovery_signing_pk", logged)
            self._db.set_meta("org_recovery_wrapped_kek", wrapped.hex())
            self._db.set_meta("org_recovery_stale", "0")
            self._db.set_meta("org_recovery_threshold", str(int(status.get("threshold") or 0)))
            self._db.set_meta("org_recovery_shares", str(int(status.get("total_shares") or 0)))
            logged_wrap = teamlog.recovery_wrap(state, self._user_id)
            if logged_wrap is not None:
                self._db.set_meta_json(SERVER_WRAP_META, {**logged_wrap, "recovery_signing_pk": logged})

    def anchor_org_recovery(self) -> None:
        """Admin: queue an org.recovery record naming this vault's recovery key
        in a team log that names none.

        A setup names its key in its own request (org_recovery_server). This is
        for a log founded, or lost and founded again, after it: a server restored
        from before the registration then still takes a lone admin's reset (review
        8595ec1 #4), and serves the shares' blob (org.recovery.wrap, run 316).
        Only a key set up here is named, never one a server reports; a newer
        one in the log stays.
        """
        pk = self._db.get_meta("org_recovery_signing_pk")
        state = self.team_state()
        if not pk or state is None or not teamlog.is_admin(state, self._user_id):
            return
        logged = teamlog.recovery_key(state, self._user_id)
        if logged is not None and logged != pk:
            return
        changes = [] if logged == pk else [["org.recovery", {"recovery_pk": pk}]]
        wrap = dict(self._db.get_meta_json(SERVER_WRAP_META) or {})
        if wrap.pop("recovery_signing_pk", None) == pk:
            current = None if changes else teamlog.recovery_wrap(state, self._user_id)
            if current is None or (current != wrap and wrap["key_epoch"] > current["key_epoch"]):
                changes.append(["org.recovery.wrap", wrap])
        waiting = self.pending_team_changes() + [item.get("change") for item in self.set_aside_team_changes()]
        changes = [change for change in changes if change not in waiting]
        if not changes:
            return
        try:
            self.queue_team_changes(changes)
        except teamlog.TeamLogError as exc:
            logger.warning("The team log does not take this vault's org recovery key: %s", exc)
