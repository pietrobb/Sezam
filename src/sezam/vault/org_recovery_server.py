"""The printed recovery shares on the server (SPEC section 3, step 3.1).

A set of shares is made in memory and reaches the server in ONE request: the
blob the shares open there and, in the team log, the recovery key and that
wrap. Only then this device keeps its own wrap; refused or offline, the shares
printed before go on working.

A reset with the shares is an ordinary change of the password (key_change.py)
that the recovery key proves instead of the forgotten one. A vault without a
server does both for itself (Vault.setup_org_recovery, Vault.org_recovery).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

from .. import teamlog
from . import key_change, oplock, pending_states
from .key_change import NotChanged, NotConfirmed
from .key_rotation import org_recovery_server_wrap, org_recovery_signing_key, org_recovery_version
from .sync_client import SyncClient
from .sync_common import (
    KEY_CHANGE_NEEDS_PROOF,
    TEAM_LOG_HEAD_MOVED,
    KeyEpochStale,
    ServerError,
    auth_challenge_message,
    logger,
)
from .team_log_state import SERVER_WRAP_META

if TYPE_CHECKING:
    from .crud import Vault

UNREGISTERED_HINT = (
    "The server does not know this vault's org recovery (it was set up before the "
    "server learned recovery keys, or the server was restored from an older backup). "
    "While you still know the password, run 'sezam org-recovery-setup --replace' and "
    "hand out the new shares; the ones printed before cannot set a new password there."
)
REGISTERED_NOTICE = (
    "The server knows this vault's org recovery: after 'sezam org-recovery' it "
    "accepts the new password without the old one."
)
# Review 526419e S3: the server keeps ONE org recovery; another admin's is not a
# dead end (another admin can allow the reset), and '--replace' only got a 409.
OTHER_ADMIN_NOTE = (
    "The server's org recovery was set up by another admin, so it does not take this "
    "vault's recovery key. After 'sezam org-recovery' another admin has to run "
    "'sezam allow-key-reset' for you. Replacing their recovery "
    "('sezam org-recovery-setup --replace-other-admin') voids every share they "
    "handed out; agree on it with them first."
)
OTHER_ADMIN_NOTED_META = "org_recovery_other_admin_noted"
# Review 8595ec1 #3/#4: a team log has one admin, so nobody can allow a key
# reset; the server takes this vault's recovery key once the log names it.
LOG_ADMIN_NOTE = (
    "The server's org recovery blob was set up by another (former) admin. A team log "
    "has one admin, so nobody can run 'sezam allow-key-reset' for you; after 'sezam "
    "org-recovery' the server takes the reset signed by the recovery key the team log "
    "names for you ('sezam push' names this vault's there)."
)
STALE_NOTE = (
    "The server's org recovery of this account wraps the key of an older password "
    "(the password changed here or on another device since), so its shares open "
    "nothing there. While you still know the password, run 'sezam org-recovery-setup "
    "--replace' and hand out the new shares."
)


def _log_admin(vault: "Vault") -> bool:
    from .team_log_local import local_team_state

    state = local_team_state(vault.db)
    return state is not None and teamlog.is_admin(state, vault.db.get_meta("user_id"))


class OrgRecoveryOnServer(RuntimeError):
    """The server already holds an org recovery this setup would replace
    (review 526419e S2/S3). ``other_admin`` says whose it is; nothing changed."""

    def __init__(self, other_admin: Optional[str], log_admin: bool = False):
        self.other_admin = other_admin
        if other_admin and log_admin:
            # Review 8595ec1 #3: no other admin of a team log can allow a reset.
            text = (
                f"Org recovery on the server was set up by another (former) admin ({other_admin}). "
                "A new setup voids every share they handed out; run 'sezam "
                "org-recovery-setup --replace-other-admin' to replace it."
            )
        elif other_admin:
            text = (
                f"Org recovery on the server was set up by another admin ({other_admin}). "
                "A new setup voids every share they handed out. Agree on it with them, "
                "then run 'sezam org-recovery-setup --replace-other-admin'; or keep "
                "theirs: after 'sezam org-recovery' another admin runs "
                "'sezam allow-key-reset' for you."
            )
        else:
            text = (
                "Org recovery of this account is already on the server (set up on the "
                "web or another device). A new setup voids every share of it; run "
                "'sezam org-recovery-setup --replace' to replace it anyway."
            )
        super().__init__(text)


@dataclass
class OrgRecoverySetup:
    shares: list[tuple[int, bytes]]
    registered: Optional[bool]  # None: the vault is not connected


def _client(vault: "Vault") -> SyncClient:
    client = SyncClient(
        vault.db, vault.db.get_meta("server_url") or "", vault.keypair,
        vault.db.get_meta("user_id"),
    )
    client.set_dek_manager(vault.dek_mgr)
    return client


def _status(client: SyncClient) -> dict:
    return key_change.answered(client, "GET", "/api/org-recovery/status", auth=True) or {}


def setup_and_register(
    vault: "Vault", password: str, threshold: int, shares: int, *, replace: bool = False,
    replace_other_admin: bool = False,
) -> OrgRecoverySetup:
    """New printed shares, on the server or not at all.

    A recovery already on the server (from the web, another device or another
    admin) is replaced only when asked for: OrgRecoveryOnServer otherwise,
    before anything changes (review 526419e S2/S3).
    """
    with oplock.exclusive(vault.db.path):
        if not pending_states.has_server(vault.db):
            return OrgRecoverySetup(vault.setup_org_recovery(threshold, shares, replace=replace), None)
        client = _client(vault)
        proof = vault.current_auth_proof(password)
        try:
            with key_change.online():
                client.authenticate()
                client.pull()
                status = _status(client)
            owner = status.get("created_by") if status.get("configured") else None
            if owner and owner != client._user_id:
                if not replace_other_admin:
                    raise OrgRecoveryOnServer(owner, _log_admin(vault))
            elif owner and not (replace or replace_other_admin):
                raise OrgRecoveryOnServer(None)
            new = vault.new_org_recovery(threshold, shares)
            _register(client, {
                **new.server_blob, "current_auth_proof": proof.hex(),
                "expected_signing_pk": status.get("recovery_signing_pk") if owner else None,
                "replace_other_admin": bool(replace_other_admin),
            })
        finally:
            proof[:] = bytes(len(proof))
        vault.keep_org_recovery(new)
        try:
            client.pull()  # the log with the new recovery key
        except (RuntimeError, *key_change.NO_ANSWER) as exc:
            logger.warning("The shares are set up; the pull after it failed: %s", exc)
        return OrgRecoverySetup(new.shares, True)


def _register(client: SyncClient, blob: dict) -> None:
    """The blob and its log records in one request. NotChanged: the server
    refused it; NotConfirmed: no answer says whether it took it. After a lost
    answer a refusal says nothing by itself (key_change._deliver): the log
    moved on because the server has these records already."""
    lost = False
    for attempt in range(key_change.TRIES):
        body = {
            "objects": [], "atomic_batch": True, "org_recovery": blob,
            "key_epoch": int(client._db.get_meta("key_epoch") or "0"),
            "team_log": _records(client, blob),
        }
        refused = None
        try:
            key_change.answered(client, "POST", "/api/sync", body, auth=True)
            return
        except ConnectionError:
            lost = True
        except ServerError as exc:
            refused = exc
        holds = _server_holds(client, blob["wrapped_kek"]) if lost else False
        if holds:
            return
        if refused is None or holds is None:
            continue
        if refused.code != TEAM_LOG_HEAD_MOVED or attempt == key_change.TRIES - 1:
            raise NotChanged(key_change.reason(refused)) from refused
        with key_change.online():
            client.pull()
    raise NotConfirmed(
        "Not confirmed, checking: the server's answer did not arrive. These shares are not shown, "
        "because it is not known whether they work. Set the shares up again when the server answers; "
        "until then do not rely on the ones printed before."
    )


def _records(client: SyncClient, blob: dict) -> list[dict]:
    """The log's word for this recovery (admin): its key, then the wrap."""
    state = client.team_state()
    if state is None or not teamlog.is_admin(state, client._user_id):
        return []
    return client.team_log_records([
        ("org.recovery", {"recovery_pk": blob["recovery_signing_pk"]}), ("org.recovery.wrap", _wrap(blob))])


def _wrap(blob: dict) -> dict:
    return {key: blob[key] for key in ("wrapped_kek", "threshold", "total_shares", "key_epoch")}


def _server_holds(client: SyncClient, wrapped_kek: str) -> Optional[bool]:
    """Whether the server has this blob; None: it did not say."""
    try:
        blob = key_change.answered(client, "GET", "/api/org-recovery/blob") or {}
    except ConnectionError:
        return None
    except ServerError as exc:
        return False if exc.status == 404 else None  # 404: no shares there
    return str(blob.get("wrapped_kek") or "").lower() == wrapped_kek.lower()


def reset_with_shares(
    vault: "Vault", shares: list[tuple[int, bytes]], new_password: str, *, take_server_state: bool = False,
) -> None:
    """The person forgot the password and holds enough printed shares.

    They open the vault here in memory; the new password goes to the server,
    proved by the recovery key, with the shares' own wrap of the new key, so
    the same shares work after it. Offline or refused nothing changed, here
    and there: the vault is locked again and the shares keep working.

    ``take_server_state``: the user agreed to a full resync first, as a server
    restored from a backup needs (key_change.ServerWentBack without it).
    """
    from .crud import require_usable_password

    require_usable_password(new_password)
    with oplock.exclusive(vault.db.path):
        secret = vault.open_with_shares(shares)
        try:
            if pending_states.has_server(vault.db):
                _reset_on_server(vault, secret, new_password, take_server_state)
            else:
                vault.set_password_after_shares(new_password)
            vault.note_org_recovery()
        except BaseException:
            vault.lock()
            raise
        finally:
            secret[:] = bytes(len(secret))


def _reset_on_server(vault: "Vault", secret: bytearray, new_password: str, take_server_state: bool) -> None:
    from .rekey_abandon import abandon_pending_rekey

    db, client = vault.db, _client(vault)
    version = org_recovery_version(secret, db.get_meta("org_recovery_signing_pk")) or 1
    signing_key = org_recovery_signing_key(secret, version)
    blob: dict = {}

    def more(new) -> dict:
        blob.clear()
        blob.update(
            wrapped_kek=org_recovery_server_wrap(new.kek, secret, version).hex(),
            recovery_signing_pk=bytes(signing_key.verify_key).hex(),
            threshold=int(db.get_meta("org_recovery_threshold") or "2"),
            total_shares=int(db.get_meta("org_recovery_shares") or "2"), key_epoch=new.epoch,
        )
        return {"org_recovery": dict(blob), "team_log": _records(client, blob)} if named else {}

    try:
        with key_change.online():
            client.authenticate()
            if pending_states.rekey_batch(db):
                # Review 526419e V4: a member re-key waiting here goes out first;
                # what the server does not take is queued for a fresh one.
                client.push()
                if pending_states.rekey_batch(db) and not client.close_rekey_if_landed():
                    abandon_pending_rekey(client)
            try:
                key_change.ready(client)
            except key_change.ServerWentBack:
                if not take_server_state:
                    raise
                client.full_resync(confirmed=True)
                key_change.ready(client)
            proof, named = _reset_proof(client, signing_key)
        key_change.send(client, vault, new_password, proof, snapshot="org-recovery", also=more)
    except KeyEpochStale as exc:
        try:
            # The server has this very password: an earlier try was taken, its
            # answer lost. Only the shares open this device then.
            client.adopt_rotated_key_material(vault, new_password)
            return
        except (RuntimeError, *key_change.NO_ANSWER) as refused:
            logger.info("The new password is not the one the server has: %s", refused)
        if exc.server_key_epoch is not None and exc.server_key_epoch < int(db.get_meta("key_epoch") or "0"):
            raise NotChanged(
                "the server was restored from before the last password change. Set the new password with the "
                "shares on the server's web page, then sync this device ('sezam pull' asks for it)") from exc
        raise NotChanged(
            "the password was changed on another device since this one last synced, and the shares are "
            "from before that. Use the password that was set there") from exc
    except NotChanged as exc:
        refused = exc.__cause__
        if getattr(refused, "code", None) != KEY_CHANGE_NEEDS_PROOF and getattr(refused, "status", None) != 401:
            raise
        raise NotChanged(
            "the server does not know the recovery key of these shares; it needs "
            + pending_states.key_reset_way_out(db, client._user_id)) from exc
    if named:
        db.set_meta_json(SERVER_WRAP_META, blob)


def _reset_proof(client: SyncClient, signing_key) -> tuple[dict, bool]:
    """The recovery key's proof over a fresh challenge (review e4cd15a #1), and
    whether the server's recovery is this one: its blob then gets the new wrap.
    Without it the server asks for another admin's 'sezam allow-key-reset'."""
    status = _status(client)
    if not status.get("configured") and client.team_state() is None:
        # Lost by the server, and no log names it. The admin of an organisation
        # without a log is alone, so nobody could allow the reset: he starts the
        # log as before a first invitation, and the push names the key there.
        try:
            client._found_team_log_alone()
            client.push()
        except ServerError:
            raise
        except RuntimeError as exc:  # an older organisation, with other accounts
            logger.warning("The team log was not started for the reset: %s", exc)
    try:
        challenge = key_change.answered(client, "POST", "/api/org-recovery/challenge", {})["challenge"]
    except ServerError as exc:
        logger.warning("No org recovery proof for the password change: %s", exc)
        return {}, False
    # Review 12: the bare challenge only passed until 2027-05-01.
    signature = signing_key.sign(auth_challenge_message(challenge)).signature.hex()
    state = client.team_state()
    # A restored server may have lost it, or hold the one before; the log still names it.
    known = {status.get("recovery_signing_pk"),
             teamlog.recovery_key(state, client._user_id) if state is not None else None}
    named = status.get("created_by") in (None, client._user_id) and (
        bytes(signing_key.verify_key).hex() in known)
    return {"recovery_challenge": challenge, "recovery_signature": signature}, named


def _issue(vault: "Vault", client: SyncClient) -> Optional[str]:
    """``'unregistered'`` (the server holds no recovery key of this account),
    ``'other_admin'`` (it holds another admin's), ``'stale'`` (its blob wraps
    the KEK from before a later password change: the shares open nothing
    there), or None. Raises when the server cannot be asked."""
    status = _status(client)
    owner = status.get("created_by") if status.get("configured") else None
    if owner and owner != client._user_id:
        return "other_admin"
    if owner:
        return "stale" if status.get("stale") else None
    return "unregistered"


def registration_issue(vault: "Vault") -> Optional[str]:
    """See _issue; None for a vault without org recovery or server."""
    if not vault.org_recovery_configured() or not vault.db.get_meta("server_url"):
        return None
    return _issue(vault, _client(vault))


def register_while_password_known(vault: "Vault", password: str) -> Optional[str]:
    """What to tell the user about the shares and the server, or None.

    Shares set up before the vault had a server, or lost there by a restore,
    are registered now, while the wrap made with them still opens the current
    key. An unreachable server is no news.
    """
    try:
        issue = registration_issue(vault)
        if issue == "unregistered":
            return _register_held(vault, password)
    except NotChanged as exc:
        return f"Warning: the server did not take this vault's org recovery ({exc})."
    except (RuntimeError, OSError):
        return None
    if issue == "stale":
        return STALE_NOTE
    if issue == "other_admin":
        recovery_pk = vault.db.get_meta("org_recovery_pk")
        if vault.db.get_meta(OTHER_ADMIN_NOTED_META) == recovery_pk:
            return None  # said once for this setup; not on every unlock
        vault.db.set_meta(OTHER_ADMIN_NOTED_META, recovery_pk or "")
        return LOG_ADMIN_NOTE if _log_admin(vault) else OTHER_ADMIN_NOTE
    return None


def held_wrap(vault: "Vault") -> Optional[dict]:
    """The blob for the server made with this vault's shares, while it still
    opens the current key; None once a new password voided it."""
    wrap = vault.db.get_meta_json(SERVER_WRAP_META)
    return wrap if wrap and wrap.get("recovery_signing_pk") else None


def _register_held(vault: "Vault", password: str) -> str:
    wrap = held_wrap(vault)
    if wrap is None:
        return UNREGISTERED_HINT
    with oplock.exclusive(vault.db.path):
        proof = vault.current_auth_proof(password)
        try:
            _register(_client(vault), {
                **wrap, "key_epoch": int(vault.db.get_meta("key_epoch") or "0"),
                "expected_signing_pk": None, "current_auth_proof": proof.hex(),
            })
        finally:
            proof[:] = bytes(len(proof))
    return REGISTERED_NOTICE
