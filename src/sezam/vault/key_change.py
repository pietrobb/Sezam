"""A change of the password, of the KDF or of the own keys: on the server, or nothing.

SPEC sections 2 and 3 (docs/ROOT_CAUSE_PLAN.md step 3.1). The change is built
in memory and sent as ONE request; the device writes nothing before the server
has it. So at every moment the vault opens with the password the user would
expect:
- refused, or offline: nothing was changed, the old one opens it everywhere;
- taken: this device takes the new keys over in one local transaction;
- cut in between (the answer lost, the program closed): the old one opens this
  device and the next sync asks for the password the server has now
  (KeyEpochStale), as after a change made on another device.
Nothing is queued, so there is no journal a later push could send.

A vault without a server changes itself: Vault.change_password.
"""

from __future__ import annotations

import http.client
import json
import logging
import sqlite3
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable, Iterable, Optional
from urllib.parse import quote

from nacl.exceptions import CryptoError

from ..crypto.aead import (
    add_pre_anchor,
    decrypt_dek_wrap,
    encrypt_dek_wrap,
    encrypt_keypair_wrap,
    password_reopens_pre_anchor,
)
from ..crypto.envelope_crypto import create_envelope
from ..crypto.kdf import Argon2Params, derive_kek_and_proof, generate_salt
from ..crypto.keys import KeyPair, generate_keypair
from ..models import new_ulid, ulid_to_bytes
from .. import teamlog
from . import outbox, pending_states
from .dek import KeyUnavailable
from .lost_rekey_record import removed_and_back
from .personal_root import dek_parent_ref, personal_root_ids
from .snapshots import SnapshotError, take_snapshot
from .sync_common import (
    ADMIN_WAITS_FOR_LOG,
    ATOMIC_BATCH_CONFLICT,
    DETACHED_DEKS_META,
    FULL_RESYNC_HINT,
    IDENTITY_KEY_RETIRED,
    KEY_CHANGE_MISSES_DEKS,
    KEY_VOUCHERS_INCOMPLETE,
    REVOKED_ENVELOPE,
    STALE_KEY_EPOCH,
    TEAM_LOG_HEAD_MOVED,
    TEAM_LOG_REQUIRED,
    WRONG_CURRENT_PASSWORD,
    KeyEpochStale,
    ServerError,
    key_rotation_message,
    queued_for_removal,
    sign_auth_challenge,
    vouched_access_level,
)
from .sync_limits import SyncUnitTooLarge, object_json_bytes, require_fits_atomic_unit
from .team_log_state import TeamLogMismatch, publishable_anchor

if TYPE_CHECKING:
    from .crud import Vault
    from .sync_client import SyncClient

logger = logging.getLogger(__name__)

# Something moved on since the pull the change was built on: pull, build again.
_MOVED_ON = frozenset({
    ATOMIC_BATCH_CONFLICT, KEY_CHANGE_MISSES_DEKS, KEY_VOUCHERS_INCOMPLETE, TEAM_LOG_HEAD_MOVED,
})
TRIES = 3
# No answer of the server: whether it took the request is not known.
NO_ANSWER = (OSError, http.client.HTTPException, json.JSONDecodeError)


class NotChanged(RuntimeError):
    """The change did not happen, here and on the server."""

    def __init__(self, reason: str):
        super().__init__(f"Not done: {str(reason).rstrip('.')}. Nothing was changed.")


class Offline(NotChanged):
    def __init__(self):
        RuntimeError.__init__(self, "You are offline. Nothing was changed; the current password stays.")


class ServerWentBack(NotChanged):
    def __init__(self):
        super().__init__(
            f"the server went back to an older state (restored from a backup?). {FULL_RESYNC_HINT}")


class NotConfirmed(RuntimeError):
    """The server's answer never came, or it has the change and this device
    does not. This device changed nothing."""

    def __init__(self, text: str = (
        "Not confirmed, checking: the server's answer did not arrive. The current password still "
        "opens this device; the next sync shows which password the server has, and asks for the "
        "new one if it took the change."
    )):
        super().__init__(text)


@dataclass
class Done:
    """What the server has now. ``unopened``: names of what stays sealed as it
    was, because this device holds no key that opens it (SPEC G4)."""

    key_epoch: int
    fingerprint: str
    unopened: list[str] = field(default_factory=list)


@dataclass
class _New:
    """The new login record, held in memory until the server has it."""

    kek: bytearray
    salt: bytes
    params: Argon2Params
    auth_proof: bytearray
    keypair: KeyPair  # with the anchor its bundle carries
    bundle: bytes
    kek_id: str
    epoch: int

    def wipe(self) -> None:
        for secret in (self.kek, self.auth_proof):
            secret[:] = bytes(len(secret))


def answered(client: "SyncClient", method: str, path: str, body=None, **kw) -> Optional[dict]:
    """``client._request``; ConnectionError when the server gave no answer it
    stands by (the network, a proxy's 5xx), any other refusal as it is."""
    try:
        return client._request(method, path, body, **kw)
    except ServerError as exc:
        if exc.status >= 500:
            raise ConnectionError(str(exc)) from exc
        raise
    except NO_ANSWER as exc:
        raise ConnectionError(str(exc)) from exc


@contextmanager
def online():
    """What the server is asked before a change: no answer is Offline, a
    refusal NotChanged. KeyEpochStale (another password there) passes."""
    try:
        yield
    except KeyEpochStale:
        raise
    except ServerError as exc:
        raise (Offline() if exc.status >= 500 else NotChanged(str(exc))) from exc
    except NO_ANSWER as exc:
        raise Offline() from exc


def ready(client: "SyncClient", rotate_identity: bool = False) -> None:
    """Sign in and learn what the server has; raises before anything changed."""
    pending_states.refuse_old_change(client._db)
    pending_states.refuse_if_blocked(client._db, pending_states.KEY_CHANGE)
    with online():
        client.prepare_key_change()
        if rotate_identity:
            try:
                client.push()  # the envelopes below are read from what the server holds
            except ServerError as exc:
                if exc.code != IDENTITY_KEY_RETIRED:
                    raise
                # New keys are the way back (an admin's 'allow-key-reset'), and
                # the one thing the server takes from a key the log retired.
    pending_states.refuse_if_blocked(client._db, pending_states.KEY_CHANGE)
    if rotate_identity and (client.pending_team_changes() or client.pending_team_grants()):
        raise NotChanged("this device's team changes have not reached the server; run 'sezam push' first")


def change(
    client: "SyncClient", vault: "Vault", password: str, new_password: str,
    *, new_params: Optional[Argon2Params] = None, rotate_identity: bool = False,
) -> Done:
    """Change the password (or, with the same one, the KDF or the own keys)."""
    from .crud import require_usable_password

    if new_password != password:
        require_usable_password(new_password)
    proof = vault.current_auth_proof(password)  # ValueError: the wrong password, before anything goes out
    try:
        ready(client, rotate_identity)
        return send(
            client, vault, new_password, {"current_auth_proof": proof.hex()},
            params=new_params, keypair=generate_keypair() if rotate_identity else None,
            keeps_password=new_password == password,
            snapshot="kdf-upgrade" if new_params is not None else "change-password",
        )
    finally:
        proof[:] = bytes(len(proof))


def send(
    client: "SyncClient", vault: "Vault", new_password: str, authorized: dict,
    *, params: Optional[Argon2Params] = None, keypair: Optional[KeyPair] = None,
    keeps_password: bool = False, snapshot: str = "change-password",
    kdf: Optional[tuple[bytes, Argon2Params]] = None, epoch: Optional[int] = None,
    also: Optional[Callable[[_New], dict]] = None, tries: int = TRIES, absent: Iterable[str] = (),
) -> Done:
    """Build the change, send it, and take it over once the server has it.

    ``client`` signs in with the keys the server has. ``authorized``: what
    proves the person (the current password, or the printed shares; the
    server asks for one of them). ``keypair``: new own keys. ``kdf``: a salt
    and params to keep instead of new ones. ``also(new)``: more of the same
    request (the printed shares' blob and its log record). ``absent``:
    accounts and folder keys that get no envelope (_not_there).
    """
    # The way back from a mistyped new password: kept until that one opened the vault once.
    try:
        way_back = take_snapshot(vault.db, snapshot)
    except SnapshotError as exc:
        raise NotChanged(str(exc)) from exc
    new = _new_record(client, vault, new_password, params, keypair, kdf, epoch, keeps_password)
    absent = set(absent)
    attempt = 1
    try:
        while True:
            body, unopened = _request_body(client, vault, new, authorized, absent)
            if also is not None:
                more = also(new)
                body["team_log"] = [*body.get("team_log", []), *more.pop("team_log", [])]
                body.update(more)
            try:
                _deliver(client, new, body)
                break
            except ServerError as exc:
                if exc.code == STALE_KEY_EPOCH:
                    raise KeyEpochStale() from exc
                named = _not_there(exc, body) - absent
                if named:
                    absent |= named
                    continue
                if exc.code not in _MOVED_ON or attempt == tries:
                    raise NotChanged(reason(exc)) from exc
            attempt += 1
            with online():
                client.pull()
        try:
            client.take_over(vault, new.kek, new.salt, new.params, new.epoch, new.keypair, new.bundle,
                             way_back=way_back)
        except (RuntimeError, ValueError, OSError, CryptoError, sqlite3.Error) as exc:
            raise NotConfirmed(
                f"The server has the change; this device could not take it over ({exc}). The current password "
                "still opens this device; the next sync asks for the one the server has now.") from exc
    except (NotChanged, KeyEpochStale):
        way_back.unlink(missing_ok=True)  # nothing to go back from
        raise
    finally:
        new.wipe()
    try:
        client.pull()
    except (RuntimeError, *NO_ANSWER) as exc:
        logger.warning("The change is done; the pull after it was not: %s", exc)
    return Done(new.epoch, new.keypair.fingerprint, unopened)


def _not_there(exc: ServerError, body: dict) -> set[str]:
    """Whom and what the envelopes of the request name and the server lets none
    be for: a member from after the backup it was restored from (his go after
    his 'sezam server rejoin') or one it has as removed, and a folder key that
    backup does not have (it comes back with the next push, and its envelopes
    with the pull after it). The change waits for none of them."""
    refused = exc.detail.get("conflicts") if isinstance(exc.detail, dict) else None
    why = {c.get("id"): (c.get("error"), c.get("code")) for c in refused or ()}
    left_out = set()
    for obj in body["objects"]:
        error, code = why.get(obj["id"], (None, None))
        if obj["object_type"] != "envelope":
            continue
        if error == "unknown target user" or code == REVOKED_ENVELOPE:
            left_out.add(obj["target_user_id"])
        elif error == "envelope references unknown DEK":
            left_out.add(obj["parent_ref"])
    return left_out


def folder_keys_not_sealed(vault: "Vault", team) -> set[str]:
    """The folder keys that stop an admin's change of the keys (_envelopes): the
    folder waits for its next key, or the key does not open here. A change the
    server had and lost goes again without them: until it is back, this device
    can send nothing, the folder's next key included, which is sealed to
    everybody the log lets read it."""
    keys = set()
    for folder in team.folders if team is not None else ():
        dek_id = teamlog.current_key(team, folder)
        try:
            vault.dek_mgr.unlock_dek(dek_id)
            opens = teamlog.may_seal(team, folder)
        except (CryptoError, ValueError, KeyUnavailable):
            opens = False
        if not opens:
            keys.add(dek_id)
    return keys


def waiting_sealed_again(client: "SyncClient", vault: "Vault", new: KeyPair) -> list[tuple[bytes, str]]:
    """(payload, id) of every envelope of this account that never went out (its
    member has to rejoin first), sealed with the account's new keys."""
    db, sealed = vault.db, []
    rows = db.fetchall(
        "SELECT ae.id, ae.dek_id, ae.user_id FROM access_envelopes ae WHERE ae.created_by = ? AND "
        + outbox.pending(outbox.ENVELOPE, "ae.id"), (client._user_id,))
    try:
        team = client.team_state() if rows else None
    except TeamLogMismatch:  # the keys are taken over all the same (INV-7)
        team = None
    for row in rows:
        member = team.members.get(row["user_id"]) if team is not None else None
        known = db.fetchone("SELECT encryption_pk FROM known_keys WHERE user_id = ?", (row["user_id"],))
        if member is None and known is None:
            continue
        encryption_pk = bytes.fromhex(member.encryption_pk) if member is not None else bytes(known["encryption_pk"])
        if not teamlog.takes_a_key(encryption_pk.hex()):
            continue
        try:
            raw = vault.dek_mgr.unlock_dek(row["dek_id"])
        except (CryptoError, ValueError):
            continue
        sealed.append((create_envelope(raw, new.to_nacl_private_key().encode(), encryption_pk), row["id"]))
    return sealed


def reason(exc: ServerError) -> str:
    if exc.code == WRONG_CURRENT_PASSWORD:
        return "the server has another password for this account; sync first ('sezam pull' asks for it)"
    detail = exc.detail
    if isinstance(detail, dict) and detail.get("conflicts"):
        if any(c.get("code") == TEAM_LOG_REQUIRED for c in detail["conflicts"]):
            return ADMIN_WAITS_FOR_LOG
        detail = "; ".join(sorted({str(c.get("error")) for c in detail["conflicts"]}))
        if detail == "conflict":  # a key at a version this device did not see
            detail = f"the server holds another copy of this account's keys than this device. {FULL_RESYNC_HINT}"
    elif isinstance(detail, dict):
        detail = detail.get("message")
    if exc.code == KEY_VOUCHERS_INCOMPLETE:
        detail = f"{detail}. This device does not hold that object as the server does. {FULL_RESYNC_HINT}"
    return detail if isinstance(detail, str) else f"the server refused the request (HTTP {exc.status})"


def _deliver(client: "SyncClient", new: _New, body: dict) -> None:
    """Returns once the server has the change; ServerError: it refused it.

    After a lost answer the salt of the account says it: nobody else can have
    made this one. If the server does not have it yet, the same change goes
    out again. A refusal then says nothing by itself: it may be the answer to
    a change the server has already (one epoch late, a log that moved on, a
    sign-in that meets the new keys). NotConfirmed when no answer comes."""
    lost = False
    for _ in range(TRIES):
        refused = None
        try:
            _with_challenge(client, new, body)
            reply = answered(
                client, "POST", "/api/sync", {**body, **_staged(client, body["objects"])}, auth=True) or {}
        except ConnectionError:
            lost = True
        except (ServerError, KeyEpochStale) as exc:
            if not lost:
                raise
            refused = exc
        else:
            client._token = reply.get("token")
            return
        has = _has(client, new)
        if has:
            return
        if refused is not None and has is False:
            raise refused
    raise NotConfirmed()


def _has(client: "SyncClient", new: _New) -> Optional[bool]:
    """Whether the server has the change; None: it did not say."""
    try:
        meta = answered(client, "GET", f"/api/meta?username={quote(client._get_username())}") or {}
    except (ConnectionError, ServerError):
        return None
    return str(meta.get("argon2_salt") or "").lower() == new.salt.hex()


def _staged(client: "SyncClient", objects: list[dict]) -> dict:
    try:
        require_fits_atomic_unit(len(objects), sum(map(object_json_bytes, objects)), "The change of the account")
        return client.staged(objects)
    except SyncUnitTooLarge as exc:
        raise NotChanged(str(exc)) from exc
    except ServerError as exc:
        if exc.status >= 500:
            raise ConnectionError(str(exc)) from exc
        raise
    except NO_ANSWER as exc:
        raise ConnectionError(str(exc)) from exc


def _with_challenge(client: "SyncClient", new: _New, body: dict) -> None:
    """A fresh challenge, signed by the keys the account has afterwards."""
    challenge = answered(client, "POST", "/api/auth/challenge", {"username": client._get_username()})["challenge"]
    body["key_rotation"].update(
        challenge=challenge, signature=sign_auth_challenge(new.keypair.to_nacl_signing_key(), challenge))


def _new_record(
    client: "SyncClient", vault: "Vault", password: str, params: Optional[Argon2Params],
    keypair: Optional[KeyPair], kdf: Optional[tuple[bytes, Argon2Params]], epoch: Optional[int],
    keeps_password: bool,
) -> _New:
    from .crud import PRE_ANCHOR_PASSWORD_REFUSED

    db, held = vault.db, vault.keypair
    user_id = db.get_meta("user_id")
    held_params = Argon2Params.from_dict(db.get_meta_json("argon2_params"))
    # Review 1141a20 H2: every change publishes the genesis this device trusts
    # independently, so a new browser or phone inherits it. Under the same
    # password that does not hold against the server (runs 269, 273).
    anchor = publishable_anchor(db, user_id, held)
    left = known = vault._known_pre_anchor()
    if anchor is not None and not keeps_password and password_reopens_pre_anchor(password, known):
        raise ValueError(PRE_ANCHOR_PASSWORD_REFUSED)
    if held.confirmed_genesis is None:
        # The state left now opened bundles without the anchor; a publication names it.
        left = add_pre_anchor(
            known, bytes.fromhex(db.get_meta("argon2_salt")), held_params.time_cost,
            held_params.memory_cost, held_params.parallelism, vault.dek_mgr._kek,
        )
    salt, params = kdf or (generate_salt(), params or held_params)
    kek, auth_proof = derive_kek_and_proof(password, salt, params)
    keypair = copy(keypair or held)
    keypair.confirmed_genesis, keypair.pre_anchor = anchor, (left if anchor is not None else held.pre_anchor)
    kek_id = new_ulid()
    private = keypair.serialize_private()
    try:
        bundle = encrypt_keypair_wrap(
            keypair_data=private, kek=kek, kek_dek_id=ulid_to_bytes(kek_id),
            user_object_id=ulid_to_bytes(user_id),
        )
    finally:
        private[:] = bytes(len(private))
    if epoch is None:
        epoch = int(db.get_meta("key_epoch") or "0") + 1
    return _New(kek, salt, params, auth_proof, keypair, bytes(bundle), kek_id, epoch)


def _request_body(
    client: "SyncClient", vault: "Vault", new: _New, authorized: dict, absent: set[str],
) -> tuple[dict, list[str]]:
    """The one request, from the rows as the last pull left them, and the names
    of what does not open."""
    (objects, unopened), closed = _own_keys(client, vault, new), []
    rotation = {
        "encrypted_keypair": new.bundle.hex(),
        "argon2_salt": new.salt.hex(),
        "auth_salt": new.salt.hex(),
        "auth_proof": new.auth_proof.hex(),
        "argon2_params": new.params.account_dict(),
        "unopened_deks": sorted(unopened),
        **authorized,
    }
    body = {"objects": objects, "atomic_batch": True, "key_epoch": new.epoch, "key_rotation": rotation}
    old = client._keypair  # the keys the server has
    if (new.keypair.signing_pk, new.keypair.encryption_pk) != (old.signing_pk, old.encryption_pk):
        message = key_rotation_message(
            client._user_id, old.signing_pk, old.encryption_pk, new.keypair.signing_pk, new.keypair.encryption_pk)
        rotation["identity"] = {
            "new_signing_pk": new.keypair.signing_pk.hex(),
            "new_encryption_pk": new.keypair.encryption_pk.hex(),
            "rotation_signature": new.keypair.to_nacl_signing_key().sign(message).signature.hex(),
            "authorization_signature": old.to_nacl_signing_key().sign(message).signature.hex(),
            "key_vouchers": client.rotation_vouchers(new.keypair),
        }
        sealed, closed = _envelopes(client, vault, new.keypair, absent)
        objects.extend(sealed)
        body["team_log"] = client.identity_record(new.keypair)
    return body, sorted({*filter(None, unopened.values()), *closed})


def _own_keys(client: "SyncClient", vault: "Vault", new: _New) -> tuple[list[dict], dict[str, Optional[str]]]:
    """Every own key the server holds, sealed again under the new KEK; the ones
    that do not open, with the name of what they lock. A key it does not hold
    yet goes with the next push, under the KEK the device has by then."""
    db, kek = vault.db, vault.dek_mgr._kek
    pushed = db.get_meta_json("pushed_dek_versions") or {}
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    detached = db.get_meta_json(DETACHED_DEKS_META) or {}
    roots = set(personal_root_ids(db, vault.dek_mgr))
    signer = new.keypair.to_nacl_signing_key()
    objects, unopened = [], {}
    for row in db.fetchall("SELECT id, node_id, scope, encrypted_dek, version FROM deks ORDER BY id"):
        dek_id = row["id"]
        if dek_id not in pushed:
            continue
        try:
            raw = decrypt_dek_wrap(row["encrypted_dek"], kek, ulid_to_bytes(dek_id), row["version"] or 1)
        except (CryptoError, ValueError):
            if dek_id in foreign:
                continue
            try:
                raw = bytearray(vault.dek_mgr.unlock_dek(dek_id))  # kept here (key_store.py)
            except (CryptoError, ValueError, KeyUnavailable):
                unopened[dek_id] = vault.locked_by(dek_id)
                continue
        version = max(int(row["version"] or 1), int(pushed[dek_id] or 0)) + 1
        try:
            wrapped = encrypt_dek_wrap(
                dek_to_wrap=raw, wrapping_key=new.kek, wrapping_key_id=ulid_to_bytes(new.kek_id),
                dek_archive_id=ulid_to_bytes(dek_id), version=version,
            )
        finally:
            raw[:] = bytes(len(raw))
        # The scope is an unsigned label, so a new device can tell the keys apart.
        objects.append({"scope": row["scope"], **client._make_sync_object(
            id=dek_id, object_type="dek", payload=wrapped, version=version,
            parent_ref=dek_parent_ref(db, row, detached, roots), signing_key=signer,
        )})
    return objects, unopened


def _folder_name(vault: "Vault", folder: str) -> str:
    """As the person knows it; its id when the name does not open here."""
    return next((node["name"] for node in _all_nodes(vault) if node["id"] == folder), folder)


def _all_nodes(vault: "Vault", parent: Optional[str] = None):
    for node in vault.list_nodes(parent):
        yield node
        yield from _all_nodes(vault, node["id"])


def _envelopes(
    client: "SyncClient", vault: "Vault", new: KeyPair, absent: set[str],
) -> tuple[list[dict], list[str]]:
    """What the account seals to others and to itself, for its new keys.

    An envelope opens with the sender's and the recipient's keys, so new keys
    leave every one of this account behind:
    - the admin seals each team folder's current key again to everybody the
      log lets hold it, and takes the old envelopes back;
    - everybody seals to himself, from his own device, what the log lets him
      open by an envelope (SPEC Q8), so he waits for no admin.
    The log says who and at which level, not this device's rows. Nothing for
    the ``absent`` accounts and keys (_not_there). Second: the folders of this
    account whose key does not open here, or is not here.
    """
    db, dek_mgr, me = vault.db, vault.dek_mgr, client._user_id
    team = client.team_state()
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    withheld = queued_for_removal(db) | absent
    signer, sender = new.to_nacl_signing_key(), new.to_nacl_private_key().encode()
    objects: list[dict] = []
    unopened: list[str] = []

    def seal(dek_id: str, uid: str, encryption_pk: bytes, level: str) -> None:
        if not teamlog.takes_a_key(encryption_pk.hex()):
            return  # he stops nobody's change; every pull names him (teamlog.without_a_usable_key)
        objects.append(client._make_sync_object(
            id=new_ulid(), object_type="envelope",
            payload=create_envelope(dek_mgr.unlock_dek(dek_id), sender, encryption_pk),
            parent_ref=dek_id, target_user_id=uid, access_level=level, signing_key=signer,
        ))

    admin = team is not None and teamlog.is_admin(team, me)
    for folder in sorted(team.folders) if team is not None else ():
        dek_id = teamlog.current_key(team, folder)
        level = team.access.get(folder, {}).get(me) or ("write" if admin else None)
        if level is None or dek_id in absent:
            continue
        if not db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
            # Not here after the pull just made: it waits here to be taken in (its
            # envelope opens with the keys left behind now, and only the admin could
            # seal another), or the server has none of it.
            name = _folder_name(vault, folder)
            if admin and any(dek_id in (obj.get("id"), obj.get("parent_ref"))
                             for obj in pending_states.held_for_their_signer(db).values()):
                raise NotChanged(
                    f"the key of the team folder {name} waits on this device to be taken in; run 'sezam pull' and "
                    "confirm the new keys it asks about ('sezam status' says what it waits for), then change yours")
            unopened.append(name)
            continue
        try:
            dek_mgr.unlock_dek(dek_id)
        except (CryptoError, ValueError, KeyUnavailable) as exc:
            if admin:  # nobody else could open the folder after this
                raise NotChanged(f"this device cannot open the team folder {_folder_name(vault, folder)}") from exc
            unopened.append(_folder_name(vault, folder))
            continue
        if dek_id in foreign and teamlog.may_hold_key(team, me, dek_id):
            seal(dek_id, me, bytes(new.encryption_pk), level)
        if not admin:
            continue
        if not teamlog.may_seal(team, folder):
            raise NotChanged("a team folder waits for its next key; run 'sezam push' first, then change the keys")
        dek_mgr._team_key_state(dek_id)
        # I7 (rule P): not to one let in only by a log that lost their removal.
        kept_out = {me, *withheld, *(uid for _key, uid in removed_and_back(client, team, [dek_id]))}
        for uid, encryption_pk, granted in teamlog.key_recipients(team, folder):
            if uid not in kept_out:
                seal(dek_id, uid, bytes.fromhex(encryption_pk), granted)
    for row in db.fetchall(
        "SELECT e.id, e.dek_id, e.user_id, e.access_level, e.encrypted_dek "
        "FROM access_envelopes e WHERE e.created_by = ?", (me,),
    ):
        if absent & {row["user_id"], row["dek_id"]} or outbox.is_pending(db, outbox.ENVELOPE, row["id"]):
            continue  # never sent; it is sealed again when the keys are taken over
        if team is not None and row["dek_id"] not in team.dek_index:
            # A key the log does not know (yet): the server takes no envelope on
            # it. Once the log names it, the folder is shared again.
            continue
        if team is None:
            # An organisation without a team log: whom the row names, at the pinned key.
            known = db.fetchone("SELECT encryption_pk FROM known_keys WHERE user_id = ?", (row["user_id"],))
            if known is None:
                raise NotChanged(f"no verified key of {row['user_id']}, who shares a folder with you")
            seal(row["dek_id"], row["user_id"], bytes(known["encryption_pk"]),
                 vouched_access_level(db, row["id"], row["access_level"]))
        objects.append(client._make_sync_object(
            id=row["id"], object_type="envelope", payload=bytes(row["encrypted_dek"]),
            parent_ref=row["dek_id"], target_user_id=row["user_id"], access_level=row["access_level"],
            version=2, is_deleted=1, signing_key=signer,
        ))
    return objects, unopened
