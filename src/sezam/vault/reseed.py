"""`sezam server reseed`: rebuild an empty (wiped or new) server from this vault.

The server accepts the bootstrap with the vault's EXISTING account id when the
identity key signs a fresh, username-bound challenge over the whole request
(``reseed_message``). The vault then marks everything it owns for push and
sends it, so the account, its key epoch and its object ids are the same as
before the loss and other devices of the account keep working.

The steps are journalled in vault_meta (``RESEED_STATE``) so an interrupted
reseed resumes on the next run instead of leaving a half-seeded server.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from .. import teamlog
from ..usernames import normalize_username
from . import ai_access, key_resend, key_store, oplock, outbox, pending_states, sync_core, sync_reask
from .team_log_state import local_team_state, settle_lost_rotation_keys, team_folder_at_or_above
from .onboarding import complete_bootstrap_upload
from .schema import row_payload_hash
from .snapshots import take_snapshot
from .sync_client import (
    _CHECKPOINT_META_KEY,
    COMMIT_ANCHOR_META,
    RESEED_ARCHIVES_META,
    SERVER_ROLLBACK_META,
    ServerError,
    SyncClient,
)
from .sync_common import (
    INVALID_PERSONAL_DEK, PARENT_DELETED, REFUSED_DEKS_META, SEALED_WITH_REFUSED_KEY, USERNAME_TAKEN,
    key_rotation_message, own_identity_archives, server_error,
)

if TYPE_CHECKING:
    from .crud import Vault

logger = logging.getLogger(__name__)

UNKNOWN_DEK = "envelope references unknown DEK"  # server/app/routers/sync.py
WAITS_FOR_REKEY = "folder waits for a re-key"  # server/app/team_log.py


class ReseedError(RuntimeError):
    """The reseed was refused before anything changed on the server."""


def reseed_message(
    challenge: bytes,
    user_id: str,
    username: str,
    signing_pk: bytes,
    encryption_pk: bytes,
    key_epoch: int,
    rejoin: bool = False,
) -> bytes:
    """What the identity key signs for a reseed or, with ``rejoin``, a rejoin
    (the core's, docs/CORE_UNIFICATION.md U6c; the server verifies the same)."""
    return bytes.fromhex(sync_core.call(
        "reseed_message", rejoin=rejoin, challenge=bytes(challenge).hex(), user_id=user_id,
        username=username, signing_pk=bytes(signing_pk).hex(),
        encryption_pk=bytes(encryption_pk).hex(), key_epoch=int(key_epoch),
    ))


def _archives_to_send(db, user_id: str, keypair) -> list[dict]:
    """The kept rotation certificates whose chain verifies and ends at this
    vault's keys (R18 #513). One a lying server once listed is left out:
    the emptied server would refuse the whole reseed over it."""
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    stored = {a["signing_pk"]: a for a in own_identity_archives(db)}
    encryption_of = {a: s["encryption_pk"] for a, s in stored.items()}
    encryption_of[keypair.signing_pk.hex()] = keypair.encryption_pk.hex()
    valid = {}
    for signing, archive in stored.items():
        successor = archive["successor_signing_pk"]
        if successor not in encryption_of or successor == signing:
            continue
        try:
            message = key_rotation_message(
                user_id, bytes.fromhex(signing), bytes.fromhex(archive["encryption_pk"]),
                bytes.fromhex(successor), bytes.fromhex(encryption_of[successor]),
            )
            VerifyKey(bytes.fromhex(signing)).verify(
                message, bytes.fromhex(archive["authorization_signature"]))
            VerifyKey(bytes.fromhex(successor)).verify(
                message, bytes.fromhex(archive["rotation_signature"]))
        except (BadSignatureError, ValueError):
            continue
        valid[signing] = archive
    reaching = {keypair.signing_pk.hex()}
    while True:
        more = {s for s, a in valid.items() if s not in reaching and a["successor_signing_pk"] in reaching}
        if not more:
            break
        reaching |= more
    return [a for s, a in valid.items() if s in reaching]


@oplock.held
def reseed_server(vault: Vault, server_url: str, password: str) -> dict:
    """Seed ``server_url`` with this vault's account and data.

    Returns ``{"pushed": n, "conflicts": [...], "resumed": bool}``.
    """
    server_url = server_url.rstrip("/")
    db = vault.db
    user_id = db.get_meta("user_id")
    # N3: the server signs/verifies the trimmed name.
    username = normalize_username(db.get_meta("username") or "")
    if not user_id or not username:
        raise ReseedError("The vault has no account identity to reseed.")
    client = SyncClient(db, server_url, vault.keypair, user_id)
    client.set_dek_manager(vault.dek_mgr)

    status = client._request("GET", "/api/bootstrap-status") or {}
    state = (pending_states.reseed_state(db) or "")
    resumed = not status.get("needs_setup")
    if resumed:
        if state not in (f"bootstrap {server_url}", f"push {server_url}"):
            raise ReseedError(
                "The server is not empty; reseed only works on an empty server."
            )
    else:
        take_snapshot(db, "server-reseed")
        _bootstrap(vault, client, server_url, user_id, username)
        state = f"bootstrap {server_url}"

    return _upload_and_push(vault, server_url, password, state, resumed)


@oplock.held
def rejoin_server(vault: Vault, server_url: str, password: str, username: str | None = None) -> dict:
    """Bring this vault's member account back on a server whose backup was
    older than the account (review 8595ec1 #1), then send what it owns.

    The team log (put back by any device holding it) names the account's id
    and keys; the server takes them only with a fresh proof by those keys.
    ``username`` rejoins under another name: the log names the member by id,
    and an account registered after the backup may hold the old name
    (review 4acfdde R11, low). Returns like reseed_server.
    """
    server_url = server_url.rstrip("/")
    db = vault.db
    user_id = db.get_meta("user_id")
    previous_name = db.get_meta("username")
    if username is not None:
        username = normalize_username(username)
        if not username:
            raise ReseedError("The new username is empty.")
    else:
        username = normalize_username(previous_name or "")
    if not user_id or not username:
        raise ReseedError("The vault has no account identity to rejoin with.")
    client = SyncClient(db, server_url, vault.keypair, user_id)
    client.set_dek_manager(vault.dek_mgr)
    state = pending_states.reseed_state(db) or ""
    resumed = state in (f"rejoin {server_url}", f"push {server_url}")
    if state != f"push {server_url}":
        if not client._named_by_team_log(vault.keypair):
            raise ReseedError(
                "This device's team log does not name its account as a current "
                "member with its keys; there is nothing to rejoin."
            )
        if not resumed:
            take_snapshot(db, "server-rejoin")
        keypair = vault.keypair
        key_epoch = int(db.get_meta("key_epoch") or "0")
        challenge_hex = client._request(
            "POST", "/api/auth/challenge", {"username": username}
        )["challenge"]
        message = reseed_message(
            bytes.fromhex(challenge_hex), user_id, username,
            keypair.signing_pk, keypair.encryption_pk, key_epoch, rejoin=True,
        )
        pending_states.set_reseed_state(db, f"rejoin {server_url}")
        # The sign-in and a resumed run use the vault's name: the new one
        # goes in with the rejoin it is sent with.
        db.set_meta("username", username)
        try:
            client._request("POST", "/api/auth/rejoin", {
                "username": username,
                "user_id": user_id,
                "signing_pk": keypair.signing_pk.hex(),
                "encryption_pk": keypair.encryption_pk.hex(),
                "key_epoch": key_epoch,
                "challenge": challenge_hex,
                "signature": keypair.to_nacl_signing_key().sign(message).signature.hex(),
                "archived_keys": _archives_to_send(db, user_id, keypair),
            })
        except RuntimeError as exc:
            if resumed and server_error(exc, 409) and not server_error(exc, 409, USERNAME_TAKEN):
                pass  # the earlier run's rejoin landed, only its answer was lost
            elif isinstance(exc, ServerError) and 400 <= exc.status < 500:
                pending_states.clear_reseed_state(db)
                if previous_name is not None:
                    db.set_meta("username", previous_name)
                if server_error(exc, 409, USERNAME_TAKEN):
                    raise ReseedError(
                        f"Another account on the server took the name '{username}' after "
                        "the backup. Rejoin under another name: "
                        "'sezam server rejoin --username NEW_NAME'."
                    ) from exc
                raise ReseedError(f"The server refused the rejoin: {exc}") from exc
            else:
                raise
        pending_states.mark_bootstrap_upload_pending(db, True)
        state = f"rejoin {server_url}"
    return _upload_and_push(vault, server_url, password, state, resumed)


def _upload_and_push(vault: Vault, server_url: str, password: str, state: str, resumed: bool) -> dict:
    db = vault.db
    # Signs in with the identity key: fails closed if someone else's account
    # took the server meanwhile.
    client = complete_bootstrap_upload(vault, server_url, password)
    ai_access.name_server(vault, server_url)
    if state.startswith(("bootstrap ", "rejoin ")):
        if state.startswith("rejoin "):
            # The log the reseed put back judges what the member may send:
            # it names the folders' current keys (R19).
            client._refresh_team_log()
        # A rejoining member sends only its own items: envelopes, key
        # archives and audit records are the admin's to send.
        _mark_everything_for_push(vault, client, server_url, admin=state.startswith("bootstrap "))
    result = client.push()
    # 'admin only': no run of this device can send it (a member's audit record).
    # A member's folder key the server never held (its metadata names a
    # folder): every sync of the device is refused it the same way and
    # records it (REFUSED_DEKS_META); no run of the rejoin changes that, nor
    # for what is sealed with it (SEALED_WITH_REFUSED_KEY, p521).
    refused = set(db.get_meta_json(REFUSED_DEKS_META) or [])
    conflicts = [c for c in result.get("conflicts") or [] if c.get("error") != "admin only"
                 and not (c.get("error") == INVALID_PERSONAL_DEK and c.get("id") in refused)
                 and not (c.get("error") == SEALED_WITH_REFUSED_KEY and refused)]
    # Review 10 section 6: the admin's envelopes for a member the emptied
    # server has no account for yet wait for that member's own 'sezam server
    # rejoin'; the push keeps them queued and out of its conflicts (R18-M7).
    waiting = pending_states.envelopes_waiting_for_rejoin(db)
    below_held = _below_a_folder_another_account_sends(db, conflicts)
    below_held.update(_envelopes_under_a_key_another_account_made(db, conflicts))
    if state.startswith("bootstrap "):
        below_held.update(_in_a_folder_the_reseed_rekeys(db, conflicts))
    behind = _unchanged_copies_the_server_holds_newer(db, conflicts)
    if behind:
        with db.transaction():
            for obj_id in behind:
                outbox.drop_write(db, obj_id)  # the closing pull brings the newer copy
    conflicts = [c for c in conflicts if c.get("id") not in below_held and c.get("id") not in behind]
    if conflicts:
        # Stays journalled: the next run pushes what is still dirty.
        return {
            "pushed": len(result.get("accepted", [])),
            "conflicts": conflicts,
            "resumed": resumed,
            "waiting_for_rejoin": sorted(set(waiting.values()) | {u for u in below_held.values() if u}),
        }
    client._served_from_zero = None
    pulled = client.pull()
    if state.startswith("rejoin ") and client._served_from_zero is not None:
        _drop_audit_the_server_lost(db, client._served_from_zero)
    if state.startswith("rejoin "):
        _note_copies_held_back_at_rejoin(db)
    replaced = _server_copies_win(client, pulled) if state.startswith("rejoin ") else {}
    pending_states.clear_reseed_state(db)
    _finish_handover_rekeys(vault, client, reseeded=state.startswith("bootstrap "))
    return {"pushed": len(result.get("accepted", [])), "conflicts": [], "resumed": resumed,
            "waiting_for_rejoin": sorted(set(waiting.values()) | {u for u in below_held.values() if u}),
            **replaced}


def _server_copies_win(client: SyncClient, pulled: dict) -> dict:
    """R12-TL2, capability run 1039: the rejoin's closing pull met another
    copy of a version this device holds (the core's 'equivocation'): the
    server was reseeded from a device that held its own copy. Kept, the next
    re-key here builds on a copy the server never held and is refused on
    every push. As the phone's rejoin (fullResync) and rule (b): the server's
    state wins only through the full resync, which first saves this device's
    copy to a file; the copies replaced are reported. A resync that would
    lose key material (its blocker) keeps the held copies, reported.

    R12 reviewer seed 120504 (SecondAdminMachine@78): so does a copy held
    at a version above the server's that the rejoin did not send (the
    member's re-key of a folder, lost with the server; the reseeder held
    the version before it). Kept, the member's next re-key as admin built
    on that version and was refused on every push."""
    equivocations = list(pulled.get("equivocations") or [])
    older = list(pulled.get("served_older") or [])
    if not equivocations and not older:
        return {}
    report = {"equivocations": equivocations, "served_older": older}
    blocker = client.full_resync_blocker()
    if blocker:
        logger.warning("Rejoin: %d copies differ from the server's; kept: %s",
                       len(equivocations) + len(older), blocker)
        return {**report, "kept_held": blocker}
    resynced = client.full_resync(confirmed=True)
    logger.warning("Rejoin: %d copies the server holds otherwise replaced; this device's copy saved to %s",
                   len(equivocations) + len(older), resynced["saved_to"])
    return {**report, "saved_to": resynced["saved_to"], "lost_grants": resynced["lost_grants"]}


def _note_copies_held_back_at_rejoin(db) -> None:
    """Name the folders and items the rejoin's closing pull held back (their
    folder, key, write access or signer's key change not judged yet) at the
    version this device holds unchanged (pending_states.REJOIN_HELD_META).

    R13 x1 (seed 120504): the admin's device deleted an item while a member,
    admin for a while, re-keyed its folder; both copies were version 2, the
    delete never landed before the server's database was lost. The reseed
    put the delete back; the member's rejoin pulled it but held it back for
    the admin's identity rotation (not verified yet, so no equivocation the
    rejoin could act on). The pull that later took it kept the member's copy
    as an equivocation, and the member sealed that stale copy again on the
    folder's new key: refused on every push ('team log gives no write access
    here'). Named here, that pull lets the server's copy win as the rejoin
    would have (rule (b)); its signature and author are judged as any."""
    from .sync_writers import (
        BELOW_REFUSED_WRITES_META, DEFERRED_WRITES_META, LOG_REFUSED_WRITES_META, UNKNOWN_KEY_WRITES_META,
    )

    held_back = set()
    for key in (DEFERRED_WRITES_META, UNKNOWN_KEY_WRITES_META, BELOW_REFUSED_WRITES_META, LOG_REFUSED_WRITES_META,
                pending_states.KEY_CHANGE_HELD_META, pending_states.RETIRED_KEY_HELD_META):
        for obj_id, obj in (db.get_meta_json(key) or {}).items():
            kind = obj.get("object_type")
            if kind not in ("node", "entry"):
                continue
            table = "nodes" if kind == "node" else "entries"
            row = db.fetchone(f"SELECT version, {outbox.queued(table)} AS queued FROM {table} WHERE id = ?", (obj_id,))
            if row is not None and not row["queued"] and obj.get("version") == row["version"]:
                held_back.add(obj_id)
    db.set_meta_json(pending_states.REJOIN_HELD_META, sorted(held_back))
    if held_back:
        # Capability run 1096: these copies may be the only ones left of what
        # the lost server took; saved as rule (b)'s full resync saves them.
        from .snapshots import unsent_copy_path

        saved = unsent_copy_path(db)
        db.backup(saved)
        db.set_meta(pending_states.REJOIN_HELD_SAVED_META, str(saved))


def _drop_audit_the_server_lost(db, served: set) -> None:
    """R12-SA2 (stateful-deep SecondAdminMachine @75): the audit records this
    device sent that the rejoined server no longer holds, and what waits to be
    sent on top of them.

    The admin's stale device reseeded without the admin's last re-key record;
    the member that had pulled it rejoined, kept it as a leaf and hung its next
    record on it. The server took that record, and every other device's pull
    and full resync refused it (audit_dag: missing parent). A member cannot
    send another account's record back (the admin's to send), so it goes as
    the full resync drops it (rule (b): the server's state wins)."""
    import json

    queued = {r["object_id"] for r in db.fetchall(
        "SELECT object_id FROM outbox WHERE kind = ?", (outbox.AUDIT,))}
    parents = {r["id"]: json.loads(r["parent_ids"]) for r in db.fetchall(
        "SELECT id, parent_ids FROM audit_log")}
    lost = {i for i in parents if i not in served and i not in queued}
    grown = True
    while grown:
        on_lost = {i for i in queued - lost if i in parents and set(parents[i]) & lost}
        grown = bool(on_lost)
        lost |= on_lost
    if not lost:
        return
    marks = ",".join("?" for _ in lost)
    ids = tuple(sorted(lost))
    with db.transaction():
        db.execute(f"DELETE FROM outbox WHERE kind = ? AND object_id IN ({marks})", (outbox.AUDIT,) + ids)
        db.execute(f"DELETE FROM audit_dag_edges WHERE child_id IN ({marks}) OR parent_id IN ({marks})",
                   ids + ids)
        db.execute(f"DELETE FROM audit_log WHERE id IN ({marks})", ids)
    logger.warning("Rejoin: dropped %d audit record(s) the server lost", len(lost))


def _finish_handover_rekeys(vault: Vault, client: SyncClient, reseeded: bool) -> None:
    """The admin's re-keys a handover still owes, right after the reseed.

    Manual stateful-deep 46855934415 on 7ec9040 (R19): the former admin
    re-keyed a folder it held only as admin and handed the role back; the
    server lost its database before the admin's push made the owed re-key.
    The reseed does not send a folder under another account's key, and the
    former admin, with no access to it, does not either: the folder and
    everything in it were missing on the server, a full resync dropped them
    on the admin's other devices and the admin's identity rotation could no
    longer reissue the key. The reseeding device still opens it: it makes
    the re-key now, and the folder goes back under the admin's own key.
    (A member's rejoin: finish_handover_rekeys does nothing for a member.)"""
    from .revocation import finish_handover_rekeys

    try:
        finish_handover_rekeys(vault, client)
        return
    except (RuntimeError, OSError) as exc:
        failure = exc
    # R12-TL1 (stateful-deep 47685226648, TeamLogMachine@76): the re-key
    # sealed the new key to a member not rejoined yet, the server refused the
    # whole batch ('unknown target user') and the folder stayed under the
    # former admin's key, missing on the server for good. Only on the
    # emptied server of a reseed (a rejoin's server may hold envelopes to
    # withdraw), and only for that refusal: any other (another device
    # re-keyed first) keeps the batch whole. The server names the first
    # envelope it refused, so every other account's envelope leaves the unit.
    refused = getattr(failure.__cause__, "refused", None) or []
    changed = False
    if reseeded and refused and all(c.get("error") == "unknown target user" for c in refused):
        with vault.db.transaction():
            changed = _rekey_envelopes_wait_for_rejoins(vault.db, client._user_id)
    if changed:
        try:
            client.push()
            return
        except (RuntimeError, OSError) as exc:
            failure = exc
    logger.warning("The re-key a handover owes did not land with the reseed: %s", failure)


def _rekey_envelopes_wait_for_rejoins(db, user_id: str) -> bool:
    """Take other accounts' envelopes out of the pending re-key's atomic unit.

    The reseed sends the re-key before any member's rejoin, and the server
    refuses each envelope for an account it does not know yet ('unknown
    target user'), with it the whole batch. An empty server holds no other
    account's envelope to withdraw (a rejoin sends none; this account's own
    withdrawals stay, they open its old keys): those withdrawals are done.
    The new key's envelopes for
    other accounts stay queued, as every envelope of the reseed: each goes
    with the first push after its member's rejoin (R18-M7). Returns whether
    the batch changed."""
    batch = pending_states.rekey_batch(db)
    ids = batch.get("object_ids") or []
    if batch.get("identity_rotation") or not ids:
        return False
    withdrawn = {t["id"] for t in batch.get("envelope_tombstones") or [] if t.get("user_id") != user_id}
    marks = ",".join("?" * len(ids))
    moot = withdrawn | {row["id"] for row in db.fetchall(
        f"SELECT id FROM access_envelopes WHERE id IN ({marks}) AND user_id != ?", (*ids, user_id))}
    if not moot:
        return False
    for envelope_id in withdrawn:
        # SA2@75 on the TL1 fix: kept queued, the withdrawal waited for a
        # rejoin and was refused ('unknown target user') ever after.
        outbox.sent(db, outbox.ENVELOPE, envelope_id)
    pending_states.set_rekey_batch(db, {
        **batch,
        "envelope_tombstones": [t for t in batch.get("envelope_tombstones") or [] if t["id"] not in moot],
        "object_ids": [i for i in ids if i not in moot],
    })
    return True


def _unchanged_copies_the_server_holds_newer(db, conflicts: list[dict]) -> set[str]:
    """The version conflicts on folders and items this device has not changed
    since the server copy they build on, while the server holds a newer one.

    Manual stateful-deep 46855934415 on 7ec9040 (R19): a member that had not
    pulled the admin's re-key yet rejoined after the reseed. The rejoin sends
    what the member may write, the admin's items in a folder it may write
    included; the reseed had put them back re-keyed, at a higher version,
    and each one was a conflict that stopped the rejoin for good. They were
    no change of the member's: the server's copy is the one to take."""
    behind = set()
    for c in conflicts:
        server_version = c.get("server_version")
        if c.get("error") != "conflict" or not isinstance(server_version, int):
            continue
        row = db.fetchone(
            "SELECT version, base_version, base_hash, encrypted_meta, NULL AS encrypted_data "
            "FROM nodes WHERE id = ?", (c.get("id"),),
        ) or db.fetchone(
            "SELECT version, base_version, base_hash, encrypted_meta, encrypted_data "
            "FROM entries WHERE id = ?", (c.get("id"),),
        )
        if (row is not None and server_version > row["version"] and row["base_version"] == row["version"]
                and row["base_hash"] == row_payload_hash(row["encrypted_meta"], row["encrypted_data"])):
            behind.add(c["id"])
    return behind


def _envelopes_under_a_key_another_account_made(db, conflicts: list[dict]) -> dict[str, str]:
    """This account's envelopes the emptied server refused for a folder key
    another account made, each with '' (as _below_a_folder_another_account_sends).

    R13 x1 (seed 120504): a member re-keyed the admin's folder while it was
    the admin and handed the role back; the admin's device then rotated its
    identity and re-sealed its own envelope of that key, unsent. The reseed
    does not send a folder under a foreign key, so the server knows no such
    key and refused the envelope ('envelope references unknown DEK'). As a
    conflict it stopped the reseed before its closing pull and before the
    handover re-key that puts the folder back under this account's key. The
    envelope stays queued: it goes once the folder's key is on the server,
    or the re-key withdraws it."""
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    waiting = {}
    for c in conflicts:
        if c.get("error") != UNKNOWN_DEK:
            continue
        row = db.fetchone("SELECT dek_id FROM access_envelopes WHERE id = ?", (c.get("id"),))
        if row is not None and row["dek_id"] in foreign:
            waiting[c["id"]] = ""
    return waiting


def _in_a_folder_the_reseed_rekeys(db, conflicts: list[dict]) -> dict[str, str]:
    """The copies the emptied server refused because their team folder waits
    for a re-key that this admin's device makes, each with ''.

    R13 (default TeamLogMachine on the tl5 fix): the admin lowered a member
    from write to read, which leaves the folder waiting for a re-key, and the
    server's database was lost before the push that makes it. The reseed sent
    the folder's items under the old key and the server, whose log came back
    with the lowering, refused each ('folder waits for a re-key'). As conflicts
    they stopped the reseed before its closing pull and before
    _finish_handover_rekeys, the re-key that sends them under the new key.
    They stay queued and go with that re-key; so does an item refused only
    because such a folder above it is missing ('parent folder is deleted or
    missing'). A folder with a key of its own is sealed under its parent's
    key, so it waits for the re-key of the folder above it too."""
    team = local_team_state(db)
    if team is None or not teamlog.is_admin(team, db.get_meta("user_id")):
        return {}

    def parent(obj_id: str) -> str | None:
        row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (obj_id,)) or db.fetchone(
            "SELECT node_id AS parent_id FROM entries WHERE id = ?", (obj_id,))
        return row["parent_id"] if row else None

    def stale(node: str | None) -> bool:
        folder = team_folder_at_or_above(db, team, node) if node else None
        return folder is not None and teamlog.is_stale(team, folder)

    waiting = {}
    for c in conflicts:
        if c.get("error") != WAITS_FOR_REKEY:
            continue
        envelope = db.fetchone("SELECT dek_id FROM access_envelopes WHERE id = ?", (c.get("id"),))
        if envelope is not None:
            found = team.dek_index.get(envelope["dek_id"])
            held = found is not None and teamlog.is_stale(team, found[0])
        else:
            node = c["id"] if db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (c.get("id"),)) else parent(c["id"])
            held = stale(node) or stale(parent(node) if node else None)
        if held:
            waiting[c["id"]] = ""
    below = {c["id"]: parent(c["id"]) for c in conflicts if c.get("code") == PARENT_DELETED}
    grown = True
    while grown:
        grown = False
        for obj_id, folder in below.items():
            if obj_id not in waiting and folder in waiting:
                waiting[obj_id] = ""
                grown = True
    return waiting


def _below_a_folder_another_account_sends(db, conflicts: list[dict]) -> dict[str, str]:
    """The PARENT_DELETED conflicts below a folder this device holds live but
    does not send, each with the account that sends it ('' if unknown).

    Manual stateful-deep 46855934415 on 7ec9040 (R19): a member that was the
    admin for a while re-keyed a folder it may write, so the folder's key is
    the member's (foreign here) and the member's 'sezam server rejoin' sends
    it. The admin's own items below it were refused on the emptied server
    ('parent folder is deleted or missing'). As conflicts they stopped the
    reseed before its closing pull, which puts the team log back, and the
    server takes a rejoin only for the keys its log names: nothing came back.
    They stay queued and go with the first push after that rejoin; an item
    below such an item (refused for the same missing folder) waits with it."""
    parent_of = {}
    for c in conflicts:
        if c.get("code") != PARENT_DELETED:
            continue
        row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (c.get("id"),)) or db.fetchone(
            "SELECT node_id AS parent_id FROM entries WHERE id = ?", (c.get("id"),))
        if row and row["parent_id"]:
            parent_of[c["id"]] = row["parent_id"]
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])

    def sender(folder: str) -> str | None:
        row = db.fetchone("SELECT dek_id, is_deleted FROM nodes WHERE id = ?", (folder,))
        if row is None or row["is_deleted"] or outbox.has_write(db, folder):
            return None  # gone here too, or this device sends it
        if row["dek_id"] not in foreign:
            return ""
        envelope = db.fetchone(
            "SELECT created_by FROM access_envelopes WHERE dek_id = ? AND user_id = ?",
            (row["dek_id"], db.get_meta("user_id")),
        )
        return (envelope["created_by"] if envelope else None) or ""

    waiting: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for obj_id, parent in parent_of.items():
            if obj_id in waiting:
                continue
            owner = waiting.get(parent) if parent in waiting else sender(parent)
            if owner is not None:
                waiting[obj_id] = owner
                changed = True
    return waiting


def _bootstrap(vault: Vault, client: SyncClient, server_url: str,
               user_id: str, username: str) -> None:
    db = vault.db
    keypair = vault.keypair
    key_epoch = int(db.get_meta("key_epoch") or "0")
    challenge_hex = client._request(
        "POST", "/api/auth/challenge", {"username": username}
    )["challenge"]
    message = reseed_message(
        bytes.fromhex(challenge_hex), user_id, username,
        keypair.signing_pk, keypair.encryption_pk, key_epoch,
    )
    signature = keypair.to_nacl_signing_key().sign(message).signature
    # Journal first: if the reply is lost, the next run sees a non-empty
    # server and resumes instead of refusing.
    pending_states.set_reseed_state(db, f"bootstrap {server_url}")
    try:
        resp = client._request("POST", "/api/bootstrap", {
            "username": username,
            "signing_pk": keypair.signing_pk.hex(),
            "encryption_pk": keypair.encryption_pk.hex(),
            "user_id": user_id,
            "key_epoch": key_epoch,
            "challenge": challenge_hex,
            "signature": signature.hex(),
            "archived_keys": _archives_to_send(db, user_id, keypair),
        }) or {}
    except RuntimeError as exc:
        if isinstance(exc, ServerError) and 400 <= exc.status < 500:
            # The server answered and refused: nothing to resume.
            pending_states.clear_reseed_state(db)
            raise ReseedError(f"The server refused the reseed: {exc}") from exc
        raise
    if resp.get("user_id") != user_id:
        raise RuntimeError("The server bootstrapped a different account id")
    ai_access.name_server(vault, server_url)
    pending_states.mark_bootstrap_upload_pending(db, True)


def _mark_everything_for_push(vault: Vault, client: SyncClient, server_url: str, admin: bool = True) -> None:
    """Make the next push send every object this account can send.

    Objects of folders shared by other users (foreign DEKs) stay as they are:
    their owner has to reseed them. Audit records whose signature does not
    verify against the keys the new server knows would block every push, so
    they stay local.
    """
    db = vault.db
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    # Stateful run p518 (m6-rejoin): a member that was the admin for a while
    # re-keyed the admin's folders, so their keys are its own. Its rejoin sent
    # them, and the server refused each (write_acl denied) on every run. A
    # member sends what the log lets it write, as for a new write
    # (Vault._require_log_write_access).
    team = None if admin else local_team_state(db)
    user_id = db.get_meta("user_id")

    def writable(row) -> bool:
        if team is None:
            return True
        found = team.dek_index.get(row["dek_id"]) if row["dek_id"] else None
        if found and teamlog.current_key(team, found[0]) != row["dek_id"]:
            # Manual stateful-deep 46855934415 (R19): a folder this member
            # re-keyed as admin for a while and the admin re-keyed again
            # after taking the role back. The copy under the superseded key
            # is no change of the member's; sent, it was refused (write_acl
            # denied) on every run. The closing pull brings the current one.
            return False
        folder = found[0] if found else team_folder_at_or_above(db, team, row["id"])
        return folder is None or teamlog.may_write(team, folder, user_id)

    node_ids = [
        row["id"] for row in db.fetchall("SELECT id, dek_id FROM nodes")
        if row["dek_id"] not in foreign and writable(row)
    ]
    archive_ids = [
        row["id"] for row in db.fetchall("SELECT id, replaced_by FROM dek_archive")
        if admin and row["replaced_by"] not in foreign
    ]
    audit_ids = []
    for row in [] if not admin else db.fetchall(
        "SELECT a.id, a.parent_ids, a.actor_id, a.action, a.encrypted_details, "
        "a.timestamp, a.signature FROM audit_log a "
        "WHERE NOT EXISTS (SELECT 1 FROM outbox o WHERE o.kind = 'audit' AND o.object_id = a.id)"
    ):
        try:
            client._verify_audit_payload(row["id"], client._serialize_audit_row(row))
        except Exception:
            logger.warning("Reseed keeps unverifiable audit record %s local", row["id"])
            continue
        audit_ids.append(row["id"])

    # R18 #513 (deep run 46488037634): the bootstrap registered the keys held
    # now; a rotation the lost server never took leaves the log naming the old
    # ones. Kept, they sign the member.keys the log goes back with
    # (_identity_link) once the journal is dropped below.
    log_keys = client._pending_old_keypair()
    keep = log_keys is not None and client._named_by_team_log(log_keys)

    db.begin()
    try:
        key_store.keep_all_openable(db, vault.dek_mgr)  # R1, before the journal and the mirror move
        for node_id in node_ids:
            outbox.queue_write(db, node_id)
            outbox.queue_writes(db, "entries", "node_id = ?", (node_id,))
        for audit_id in audit_ids:
            outbox.queue(db, outbox.AUDIT, audit_id)
        for row in db.fetchall("SELECT id, dek_id FROM access_envelopes"):
            if admin and row["dek_id"] not in foreign:
                outbox.requeue(db, outbox.ENVELOPE, row["id"])
        db.execute("DELETE FROM sync_conflicts")
        db.set_meta_json("pushed_dek_versions", {})
        db.set_meta_json(RESEED_ARCHIVES_META, archive_ids)
        if admin:
            # Plan WP4: and what opens another account's keys that what it
            # sends is still sealed with (the trash, R18-H3): their key
            # objects as held and the archives of their re-keys.
            key_resend.send_keys_of_queued_writes(db, vault.dek_mgr)
        # The new server starts at commit_seq 0 and at the local key epoch
        # (sent with the bootstrap): no rollback alarm, no pending rewrap.
        db.set_meta("last_known_commit_seq", "0")
        pending_states.set_last_pushed_key_epoch(db, db.get_meta("key_epoch") or "0")
        pending_states.clear_key_change_journal(db)
        if pending_states.rekey_batch(db).get("identity_rotation"):
            # Its tombstones name envelopes the empty server never held (a
            # member not rejoined yet: 'unknown target user', the atomic batch
            # refused for good); its new envelopes are queued above.
            pending_states.clear_rekey_batch(db)
        settle_lost_rotation_keys(db, vault.dek_mgr._kek, user_id, log_keys, keep)
        log_keys = None
        # Review a159e97: a rollback flagged on the old server stopped the
        # closing pull here for good, so the reseed never finished.
        for key in (_CHECKPOINT_META_KEY, COMMIT_ANCHOR_META, SERVER_ROLLBACK_META):
            db.execute("DELETE FROM vault_meta WHERE key = ?", (key,))
        sync_reask.forget(db)
        pending_states.set_reseed_state(db, f"push {server_url}")
        db.commit()
    except BaseException:
        db.rollback()
        if log_keys is not None:
            log_keys.zeroize()
        raise
