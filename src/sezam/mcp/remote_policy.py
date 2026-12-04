"""Remote AI kill switch (AI broker TODO, section 1 phase 2).

Another device of the account owner (the phone) publishes a signed
``ai_policy`` ``{enabled, epoch}`` through the sync server. Every running
``mcp-serve`` fetches it about every 30 s and pulls the brake (the same
``ai_off`` as ``sezam ai off``) when it sees an epoch newer than the last one
it applied. Rules:

- The signature is checked against the owner's signing key held in the
  local vault, never against keys the server hands out, so the server cannot
  forge a policy. A policy that does not verify is ignored and logged.
- A policy can only turn AI access off: ``enabled`` is never used to turn it
  on (that needs the master password on this machine). A new epoch with
  ``enabled=true`` is a brake too.
- An epoch already applied is not applied again, so ``sezam ai on`` after a
  remote brake sticks; a replayed old policy changes nothing.

Signed message (Ed25519): the core's ai_policy_message, the same bytes for
the server and the phone (docs/CORE_UNIFICATION.md U6c, pinned in
tests/vectors/signed_messages.json and cross_client.json).
"""

from __future__ import annotations

import hmac
import logging
import re
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Optional

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from ..vault import ai_access, sync_core

if TYPE_CHECKING:
    from ..vault.crud import Vault
    from .broker import MCPBroker

logger = logging.getLogger(__name__)

APPLIED_KEY = ai_access.REMOTE_APPLIED_KEY
POLL_SECONDS = 30.0
# Upper bound on a poll still in flight at shutdown (one server round trip).
STOP_JOIN_SECONDS = 60.0
MAX_EPOCH = 2**63 - 1
_SIGNATURE = re.compile(r"[0-9a-fA-F]{128}")


class PolicyError(ValueError):
    """A remote policy that is malformed or not signed by the owner."""


@dataclass(frozen=True)
class RemotePolicy:
    enabled: bool
    epoch: int


def policy_message(user_id: str, enabled: bool, epoch: int) -> bytes:
    """The core's; one it cannot build raises ValueError."""
    return bytes.fromhex(sync_core.call(
        "ai_policy_message", user_id=user_id, enabled=enabled, epoch=epoch,
    ))


def anchor_message(user_id: str, anchor: str, epoch: int, mac: str) -> bytes:
    """What an anchor write is signed over (the core's, as the server's)."""
    return bytes.fromhex(sync_core.call(
        "ai_anchor_message", user_id=user_id, anchor=anchor, epoch=epoch, mac=mac,
    ))


def sign_policy(signing_key: SigningKey, user_id: str, enabled: bool, epoch: int) -> str:
    return signing_key.sign(policy_message(user_id, enabled, epoch)).signature.hex()


def verify_policy(raw: object, user_id: str, signing_pk: bytes) -> RemotePolicy:
    """Parse a policy from the server and check it against the local key."""
    if not isinstance(raw, dict):
        raise PolicyError("policy is not an object")
    enabled, epoch, signature = raw.get("enabled"), raw.get("epoch"), raw.get("signature")
    if raw.get("user_id", user_id) != user_id:
        raise PolicyError("policy belongs to another account")
    if not isinstance(enabled, bool):
        raise PolicyError("enabled must be a boolean")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= MAX_EPOCH:
        raise PolicyError("epoch must be a positive integer")
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise PolicyError("signature must be 64 bytes of hex")
    try:
        VerifyKey(bytes(signing_pk)).verify(
            policy_message(user_id, enabled, epoch), bytes.fromhex(signature)
        )
    except (BadSignatureError, ValueError) as exc:
        raise PolicyError("signature does not verify against the owner's key") from exc
    return RemotePolicy(enabled, epoch)


def applied_epoch(vault: "Vault") -> int:
    """Epoch of the last remote policy applied here (unreadable or not
    sealed under the KEK = 0, so any valid policy brakes again)."""
    return ai_access.remote_applied_epoch(vault)


def apply_policy(vault: "Vault", broker: "MCPBroker", policy: RemotePolicy) -> bool:
    """Pull the brake for a policy newer than the last applied one.

    The epoch is recorded only once the off state is persisted; if that
    fails the broker stays off in memory and the next poll tries again.
    """
    if policy.epoch <= applied_epoch(vault):
        return False
    state = broker.disable_ai(
        "remote_policy",
        {"remote_epoch": policy.epoch, "remote_enabled": policy.enabled},
    )
    if state is not None:
        ai_access.record_remote_applied(vault, policy.epoch)
    return True


def _client(vault: "Vault", token_box: dict):
    """A sync client sharing the poller's token; None when not on a server."""
    from ..vault.sync_client import SyncClient

    server_url = vault.db.get_meta("server_url")
    user_id = vault.db.get_meta("user_id")
    if not server_url or not user_id:
        return None
    client = SyncClient(vault.db, server_url, vault.keypair, user_id)
    # Without it a rotation still waiting for the server logs in with the new
    # key only, which the server does not know yet: 401 (#513).
    client.set_dek_manager(vault.dek_mgr)
    # One token per server: the anchor's sealed home may be another (R14-M3).
    client.token = token_box.get("token") if token_box.get("url") == client._server_url else None
    return client


def fetch_policy(vault: "Vault", token_box: dict) -> Optional[dict]:
    """GET the account's policy; None when the vault is not on a server."""
    client = _client(vault, token_box)
    if client is None:
        return None
    try:
        return client.get_ai_policy()
    finally:
        token_box["token"], token_box["url"] = client.token, client._server_url


def _authed(client, method: str, path: str, body: Optional[dict] = None):
    from ..vault.sync_common import server_error

    if not client.token:
        client.authenticate()
    try:
        return client._request(method, path, body, auth=True)
    except RuntimeError as exc:
        if not server_error(exc, 401):
            raise
        client.authenticate()  # the token expired
        return client._request(method, path, body, auth=True)


def _anchor_client(vault: "Vault", home: "ai_access.AnchorHome", token_box: dict):
    """A client for the sealed home's server and account, not for what
    vault_meta says now (R14-M3)."""
    from ..vault.sync_client import SyncClient

    client = SyncClient(vault.db, home.server_url, vault.keypair, home.user_id)
    client.set_dek_manager(vault.dek_mgr)  # a pending rotation logs in with its old key (#513)
    client.token = token_box.get("token") if token_box.get("url") == client._server_url else None
    return client


def _put_anchor(vault: "Vault", client, home: "ai_access.AnchorHome", epoch: int) -> None:
    """Raise the server-held anchor to ``epoch``: MAC under the KEK, signed
    with the account's key (the server refuses a lower epoch with 409)."""
    mac = ai_access.anchor_mac(vault, home.anchor, epoch)
    if mac is None:
        raise ai_access.AnchorUnverifiable("the vault is locked")
    from ..vault.sync_common import server_error

    message = anchor_message(home.user_id, home.anchor, epoch, mac)
    body = {"anchor": home.anchor, "epoch": epoch, "mac": mac}
    try:
        _authed(client, "PUT", "/api/ai-anchor", {
            **body, "signature": vault.keypair.to_nacl_signing_key().sign(message).signature.hex(),
        })
    except RuntimeError as exc:
        # #513: while this device's identity rotation waits for the server,
        # the server checks the signature against the old key it still holds.
        old = client._pending_old_keypair() if server_error(exc, 400) else None
        if old is None:
            raise
        _authed(client, "PUT", "/api/ai-anchor", {
            **body, "signature": old.to_nacl_signing_key().sign(message).signature.hex(),
        })


class ServerAnchor:
    """Review c78fd19 R13-11: the highest 'off' epoch this vault's broker
    saw, kept on the sync server where an agent under the owner's OS user
    cannot lower it. Writing a saved 'on' back into the vault file then
    leaves it below the anchor, which the broker counts as off, also after
    a restart. The id and the MAC are keyed by the KEK: the server learns
    neither host nor path and cannot raise the anchor (only lose it)."""

    def __init__(self, vault: "Vault", token_box: dict):
        self._vault = vault
        self._token = token_box

    def _held(self, client, anchor: str) -> int:
        raw = (_authed(client, "GET", f"/api/ai-anchor/{anchor}") or {}).get("anchor")
        if not isinstance(raw, dict):
            return 0
        epoch, mac = raw.get("epoch"), raw.get("mac")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or not 1 <= epoch <= MAX_EPOCH:
            return 0
        expected = ai_access.anchor_mac(self._vault, anchor, epoch)
        if not isinstance(mac, str) or expected is None or not hmac.compare_digest(mac, expected):
            logger.warning("Ignoring the server's AI anchor: its MAC does not verify")
            return 0
        return epoch

    def anchor_off(self, epoch: int) -> bool:
        """Review 8bc70f7 R14-M3: 'sezam ai off' and the GUI switch anchored
        nothing; only a running broker did. With no broker, an agent under
        the owner's OS user wrote a saved 'on' back after the brake and the
        next broker took it. The brake now anchors its own 'off' epoch.

        False for a vault on no server (nothing to anchor). Raises
        AnchorUnverifiable on a locked vault and RuntimeError when the
        server does not confirm an anchor at ``epoch`` or higher."""
        from ..vault.sync_common import server_error

        vault = self._vault
        home = ai_access.anchor_home(vault)
        if home is None:
            return False
        client = _anchor_client(vault, home, self._token)
        try:
            _put_anchor(vault, client, home, epoch)
        except RuntimeError as exc:
            if not server_error(exc, 409):
                raise
            # Stale: something already anchored higher; it has to verify.
            if self._held(client, home.anchor) < epoch:
                raise
        finally:
            self._token["token"], self._token["url"] = client.token, client._server_url
        return True

    def sync(self, broker: "MCPBroker") -> None:
        """Raise the broker's floor to the anchor, then the anchor to the floor.
        Returns only once the anchor is checked; raises otherwise (R14-M3)."""
        from ..vault.sync_common import server_error

        vault = self._vault
        home = ai_access.anchor_home(vault)  # AnchorUnverifiable: not checked
        if home is None:
            return
        anchor = home.anchor
        client = _anchor_client(vault, home, self._token)
        try:
            held = self._held(client, anchor)
            legacy = ai_access.legacy_anchor_id(vault)
            if legacy is not None:
                held = max(held, self._held(client, legacy))
            broker.raise_floor(held)
            floor = broker.off_floor()
            if floor <= held:
                return
            try:
                _put_anchor(vault, client, home, floor)
            except RuntimeError as exc:
                if not server_error(exc, 409):
                    raise
                broker.raise_floor(self._held(client, anchor))  # another broker went higher
        finally:
            self._token["token"], self._token["url"] = client.token, client._server_url


class RemotePolicyPoller:
    """Background poll of the remote policy while the vault is unlocked."""

    def __init__(
        self,
        vault: "Vault",
        broker: "MCPBroker",
        interval: float = POLL_SECONDS,
        fetch: Optional[Callable[[], Optional[dict]]] = None,
        anchor: Optional[ServerAnchor] = None,
    ):
        self._vault = vault
        self._broker = broker
        self._interval = interval
        self._token: dict = {}
        self._fetch = fetch or (lambda: fetch_policy(self._vault, self._token))
        # The real anchor goes with the real fetch; an injected fetch (tests)
        # brings its own or none.
        self._anchor = anchor or (ServerAnchor(vault, self._token) if fetch is None else None)
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.last_result = "not polled"

    def wake(self) -> None:
        """Poll now (a new 'off' to anchor, or a call waiting after an unlock)."""
        self._wake.set()

    def poll_once(self) -> str:
        """One poll; returns what happened (also kept in ``last_result``)."""
        self._wake.clear()
        self.last_result = self._poll()
        self._sync_anchor()
        return self.last_result

    def _sync_anchor(self) -> None:
        if not self._vault.is_unlocked:
            return
        round_ = self._broker.anchor_round()
        verified = False
        try:
            if self._anchor is not None:
                self._anchor.sync(self._broker)
            verified = True
        except Exception:
            logger.warning("AI anchor check on the sync server failed", exc_info=True)
        finally:
            # Review 8bc70f7 R14-M3: unreachable no longer counts as checked;
            # the broker keeps AI access off until a check succeeds.
            self._broker.anchor_checked(round_, verified)

    def _poll(self) -> str:
        vault = self._vault
        if not vault.is_unlocked:
            return "locked"
        try:
            # The pinned key: the owner's key from this vault, read before
            # anything comes from the server.
            signing_pk = bytes(vault.keypair.signing_pk)
            user_id = vault.db.get_meta("user_id")
            raw = self._fetch()
        except Exception:
            logger.warning("Remote AI policy poll failed", exc_info=True)
            return "error"
        if raw is None or not user_id:
            return "none"
        try:
            policy = verify_policy(raw, user_id, signing_pk)
        except PolicyError as exc:
            logger.warning("Ignoring remote AI policy: %s", exc)
            return "invalid"
        try:
            applied = apply_policy(vault, self._broker, policy)
        except Exception:
            logger.exception("Applying the remote AI policy failed")
            return "error"
        if applied:
            logger.warning("Remote AI policy (epoch %d): AI access turned off", policy.epoch)
            return "applied"
        return "unchanged"

    def start(self) -> None:
        def run() -> None:
            while not self._stop.is_set():
                try:
                    self.poll_once()
                except Exception:
                    logger.exception("Remote AI policy poller failed")
                # poll_once clears _wake, which can swallow a stop() that came
                # before it; _stop itself is never cleared.
                if self._stop.is_set():
                    return
                self._wake.wait(self._interval)

        self._thread = threading.Thread(target=run, name="sezam-ai-policy", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop and wait: callers lock the vault next, so no poll may still run."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=STOP_JOIN_SECONDS)
            if self._thread.is_alive():
                logger.warning("Remote AI policy poller did not stop within %.0f s", STOP_JOIN_SECONDS)
