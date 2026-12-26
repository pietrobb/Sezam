"""Lost keys go back with what is sealed with them (plan WP4, critique C3).

A folder or item the server serves is readable on every device of the
account only if the server serves its key as a key object the account opens.
A reseed sent the copies of the folders this account owns, but not the keys
another account made that some of them are still sealed with (a tombstone
stays on the key it was sealed with, R18-H3: a second admin's re-key,
replaced since by this account's), nor the archives under those keys; only
the devices that held such a key read the trash afterwards (d11-saq2, sar2;
x1 class). A restored copy sent again the folders and items the server lost,
but none of its archives or envelopes, nor such keys.

This module says what goes back:

- a key the queued writes are sealed with, or an archive here is under (I15),
  that the server would not get (another account's replaced team key, or one
  this device holds only in key_store): as a key object of this account, under its KEK - the one wrap
  a key object this account signs may have - only while the confirmed log
  lets this account open it now (``unlock_dek``, TeamKeyRefused otherwise),
  with the archives under it that prove which key it is;
- this account's own key objects, archives and envelopes a restored server
  lost: the very objects it sent; an envelope only while the log lets its
  member hold that key at that level (never for a member it removed).

Nothing goes unwrapped or under another account's name, and no envelope is
made for anyone.
"""

from __future__ import annotations

import hmac
import logging
from typing import TYPE_CHECKING, Iterable, Optional

from nacl.exceptions import CryptoError

from .. import teamlog
from ..crypto.aead import decrypt_dek_wrap, parse_envelope
from ..models import bytes_to_ulid, ulid_to_bytes
from . import outbox, sync_core
from .sync_common import RESEED_ARCHIVES_META
from .team_log_local import TeamLogMismatch
from .team_log_state import local_team_state

if TYPE_CHECKING:
    from .db import VaultDB
    from .dek import DEKManager

logger = logging.getLogger(__name__)


def _header_key(blob) -> Optional[str]:
    try:
        return bytes_to_ulid(parse_envelope(bytes(blob)).dek_id)
    except (ValueError, TypeError):
        return None


def _keys_with_archives(db: "VaultDB") -> set[str]:
    """I15 (operator rule x1): the keys an archive on the admin's device is
    under. Only the log's admin may send archives, so nobody else sends those
    of the re-keys a former admin made. Left out, a reseed or this device's
    full resync lost them, and a member with no envelope on the folder's key
    never got it (sync_own_keys._removed_before). For anybody else none."""
    if not _admin(db, db.get_meta("user_id") or ""):
        return set()
    return {row["replaced_by"] for row in db.fetchall("SELECT DISTINCT replaced_by FROM dek_archive")}


def queued_named_keys(db: "VaultDB") -> set[str]:
    """The keys named by the blob headers of every folder and item with a
    queued write: what the next push puts on the server."""
    named: set[str] = set()
    for row in db.fetchall(
        "SELECT n.encrypted_meta AS meta, NULL AS data FROM nodes n WHERE n.id IN "
        "(SELECT object_id FROM outbox WHERE kind = 'write') UNION ALL "
        "SELECT e.encrypted_meta AS meta, e.encrypted_data AS data FROM entries e WHERE e.id IN "
        "(SELECT object_id FROM outbox WHERE kind = 'write')"
    ):
        for blob in (row["meta"], row["data"]):
            key = _header_key(blob) if blob else None
            if key is not None:
                named.add(key)
    return named


def _open(dek_mgr: "DEKManager", dek_id: str) -> Optional[bytearray]:
    """``dek_id`` as this device opens it now, under the confirmed log's
    authority (a copy the caller wipes), or None."""
    try:
        return bytearray(dek_mgr.unlock_dek(dek_id))
    except (KeyError, CryptoError, ValueError) as exc:  # TeamKeyRefused is a CryptoError
        logger.info("Nothing of key %s goes again: %s", dek_id, exc)
        return None


def _archives_opening(db: "VaultDB", wrapping_id: str, wrapping: bytes, wanted: Optional[bytes]) -> list[str]:
    """The archives under ``wrapping_id`` that open (to ``wanted``, if given)."""
    found = []
    for row in db.fetchall(
        "SELECT id, encrypted_dek, version FROM dek_archive WHERE replaced_by = ? ORDER BY id", (wrapping_id,)
    ):
        try:
            raw = decrypt_dek_wrap(
                envelope_blob=row["encrypted_dek"], wrapping_key=bytes(wrapping),
                dek_archive_id=ulid_to_bytes(row["id"]), version=row["version"] or 1,
            )
        except (CryptoError, ValueError):
            continue
        try:
            if wanted is None or hmac.compare_digest(bytes(raw), bytes(wanted)):
                found.append(row["id"])
        finally:
            raw[:] = bytes(len(raw))
    return found


def _sent_as_key_object(db: "VaultDB", dek_mgr: "DEKManager", dek_id: str, foreign: set[str]) -> bool:
    row = db.fetchone("SELECT encrypted_dek, version FROM deks WHERE id = ?", (dek_id,))
    return row is not None and dek_id not in foreign and dek_mgr.can_unwrap(
        dek_id, bytes(row["encrypted_dek"]), row["version"])


def keys_to_send(
    db: "VaultDB", dek_mgr: "DEKManager", named: Iterable[str], served: Optional[set[str]] = None,
) -> list[str]:
    """The team keys of ``named`` whose key object this account does not
    send now and that this device opens: replaced keys of a team folder the
    confirmed log names (a key the log names current that another account
    made is opened by that account's envelope: its folder is its owner's to
    send, the reseed's rule; logged). ``served``: ids the server holds."""
    served = served or set()
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    try:
        team = local_team_state(db)
    except TeamLogMismatch as exc:
        logger.warning("No key goes again: the team log here cannot be replayed: %s", exc)
        return []
    if team is None:
        return []
    found = []
    for dek_id in sorted(set(named) - served):
        if dek_id not in team.dek_index or _sent_as_key_object(db, dek_mgr, dek_id, foreign):
            continue
        folder, gen = team.dek_index[dek_id]
        if gen + 1 >= len(team.folders.get(folder, [])):
            logger.info("Key %s is its folder's current key, another account's: its owner sends it", dek_id)
            continue
        raw = _open(dek_mgr, dek_id)
        if raw is None:
            continue
        raw[:] = bytes(len(raw))
        found.append(dek_id)
    return found


def send_as_own(db: "VaultDB", dek_mgr: "DEKManager", dek_ids: list[str], served: Optional[set[str]] = None) -> list[str]:
    """In the caller's transaction: each of ``dek_ids`` (``keys_to_send``)
    becomes a key object of this account, wrapped under its KEK, one version
    above the row held, and goes with the next push; so do the archives under
    it that open (the proof of which key it is, which a member reaching it
    through its successor's archive reads, ``_is_key``). Returns the archive
    ids queued.

    The account's KEK is the one wrap a key object this account signs may
    have (R7-G: one signed by it that its KEK does not open is a stale copy;
    the server's key change asks every key object it owns), so another
    account's wrap is never sent under this account's name, and no envelope
    is made: the server takes none on a replaced key. The account that made
    the key sends its own copy no more: sync_common.DEK_REFUSALS. The key opens on every
    device of the account by the KEK and, as before, only while the log lets
    it (``_team_key_state`` runs first); the password change wraps it again
    with the rest (D2)."""
    from ..crypto.aead import encrypt_dek_wrap

    served = served or set()
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    pushed = db.get_meta_json("pushed_dek_versions") or {}
    archives: list[str] = []
    for dek_id in dek_ids:
        raw = _open(dek_mgr, dek_id)
        if raw is None:
            continue
        try:
            row = db.fetchone("SELECT version FROM deks WHERE id = ?", (dek_id,))
            version = (int(row["version"] or 1) + 1) if row is not None else 1
            wrap = encrypt_dek_wrap(
                dek_to_wrap=raw, wrapping_key=dek_mgr._kek,
                wrapping_key_id=ulid_to_bytes(dek_mgr._wrapping_kek_id()),
                dek_archive_id=ulid_to_bytes(dek_id), version=version,
            )
            if row is None:
                db.execute("INSERT INTO deks (id, node_id, scope, encrypted_dek, version) VALUES (?, NULL, 'folder', ?, ?)",
                           (dek_id, wrap, version))
            else:
                db.execute("UPDATE deks SET encrypted_dek = ?, version = ? WHERE id = ?", (wrap, version, dek_id))
            archives += [a for a in _archives_opening(db, dek_id, raw, None) if a not in served and a not in archives]
        finally:
            raw[:] = bytes(len(raw))
        foreign.discard(dek_id)
        pushed.pop(dek_id, None)
    db.set_meta_json("foreign_dek_ids", sorted(foreign))
    db.set_meta_json("pushed_dek_versions", pushed)
    _queue_archives(db, archives)
    return archives


def _queue_archives(db: "VaultDB", archives: list[str]) -> None:
    if archives:
        queued = list(db.get_meta_json(RESEED_ARCHIVES_META) or [])
        db.set_meta_json(RESEED_ARCHIVES_META, queued + [a for a in archives if a not in queued])


def send_keys_of_queued_writes(db: "VaultDB", dek_mgr: "DEKManager", served: Optional[set[str]] = None) -> list[str]:
    """In the caller's transaction: every key the queued writes are sealed
    with, or an archive the admin has here is under, that the server would
    otherwise not get (``keys_to_send``) goes with the next push (``send_as_own``). Returns the
    key ids."""
    keys = keys_to_send(db, dek_mgr, queued_named_keys(db) | _keys_with_archives(db), served)
    if keys:
        archives = send_as_own(db, dek_mgr, keys, served)
        logger.warning("Sending %d key(s) the server lacks for what it holds, with %d archive(s)",
                       len(keys), len(archives))
    return keys


# ---- a restored copy (snapshots._forget_server_that_went_back) ----


def own_keys_lost(db: "VaultDB", served_objects: list[dict]) -> list[str]:
    """The key objects this device sent (``pushed_dek_versions``) that the
    server holds no copy of (the shared core's lost_by_server, as for folders
    and items; a deleted copy is a copy)."""
    pushed = db.get_meta_json("pushed_dek_versions") or {}
    held = [{"id": dek_id, "version": int(version or 0), "is_deleted": False, "own": True, "hash": ""}
            for dek_id, version in sorted(pushed.items())]
    served = [{"id": obj["id"], "version": int(obj.get("version") or 0), "hash": obj.get("payload_hash") or ""}
              for obj in served_objects if obj.get("object_type") == "dek"]
    lost = sync_core.call("lost_by_server", held=held, served=served)
    return [copy["id"] for copy in lost if copy.get("base") is None and not copy.get("conflict")]


def drop_lost_own_keys(db: "VaultDB", served_objects: list[dict]) -> list[str]:
    """Stateful test SM87, R11-P0-4: a key object the restored server lost
    goes out again (the collect sends a row whose version the server is not
    known to hold). Returns the ids."""
    lost = own_keys_lost(db, served_objects)
    if lost:
        pushed = db.get_meta_json("pushed_dek_versions") or {}
        db.set_meta_json("pushed_dek_versions", {k: v for k, v in pushed.items() if k not in set(lost)})
    return lost


def _admin(db: "VaultDB", user_id: str) -> bool:
    """The server takes archives (and another account's key objects) from an
    admin only; without a log the account is the organisation."""
    try:
        team = local_team_state(db)
    except TeamLogMismatch:
        return False
    return team is None or teamlog.is_admin(team, user_id)


def own_archives_lost(db: "VaultDB", dek_mgr: "DEKManager", served: set[str]) -> list[str]:
    """Archives of this account's re-keys (under a key its KEK opens) the
    server holds no copy of."""
    foreign = set(db.get_meta_json("foreign_dek_ids") or [])
    return [
        row["id"] for row in db.fetchall(
            "SELECT a.id, d.id AS key, d.encrypted_dek, d.version FROM dek_archive a "
            "JOIN deks d ON d.id = a.replaced_by ORDER BY a.id"
        )
        if row["id"] not in served and row["key"] not in foreign
        and dek_mgr.can_unwrap(row["key"], bytes(row["encrypted_dek"]), row["version"])
    ]


def own_chains_lost(
    db: "VaultDB", dek_mgr: "DEKManager", user_id: str, team, own_wraps: dict, keys_kept: set[str], served: set[str],
) -> tuple[list[str], list[str]]:
    """What a full resync keeps and sends again of this account's re-keys
    (I11, operator rule x1): (keys, archives).

    ``keys_kept``: the keys the server holds or gets again. For a folder whose
    current key is one of those, the own keys before it (``own_wraps``) that
    the server lost; for every own key left, the archives under it that the
    server lost (``served``: the archives it holds). An archive says which
    key the re-key replaced and whom it removed: without it nobody can tell a
    lost one from a removal the server hides, and a member with no envelope on
    the folder's next key never got it (sync_own_keys._removed_before, the
    page's webGrantsWithoutKey). They are the objects this account signed; no
    envelope goes with them. The server takes archives from the log's admin only."""
    if dek_mgr is None or team is None or not teamlog.is_admin(team, user_id):
        return [], []
    keys = [
        key for chain in team.folders.values() if chain[-1][0] in keys_kept
        for key, _author in chain[:-1] if key in own_wraps and key not in keys_kept
    ]
    left = keys_kept | set(keys)
    return keys, [
        archive_id for archive_id in own_archives_lost(db, dek_mgr, served)
        if db.fetchone("SELECT replaced_by FROM dek_archive WHERE id = ?", (archive_id,))["replaced_by"] in left
    ]


def take_over_archived_keys(db: "VaultDB", dek_mgr: Optional["DEKManager"], served: set[str]) -> None:
    """I15: before a full resync looks for this account's lost re-keys
    (``own_chains_lost``): the replaced keys a former admin made that the
    server lost, with the archives under them, become key objects of this
    account (``send_as_own``), as in a reseed. ``served``: what it holds."""
    if dek_mgr is None:
        return
    keys = keys_to_send(db, dek_mgr, _keys_with_archives(db), served)
    if keys:
        with db.transaction():
            send_as_own(db, dek_mgr, keys, served)


def own_envelopes_lost(db: "VaultDB", user_id: str, served: set[str], keys_served: set[str]) -> list[str]:
    """This account's sent envelopes the server holds no copy of that the
    confirmed log still allows: the folder's current key, a member the log
    holds active and lets hold that key at that level (envelope_valid), on a
    key the server holds or gets with the same push. Unsent ones go anyway
    (a grant with its log records)."""
    try:
        team = local_team_state(db)
    except TeamLogMismatch:
        return []
    if team is None or not teamlog.is_admin(team, user_id):
        return []
    lost = []
    for row in db.fetchall(
        "SELECT id, dek_id, user_id, access_level FROM access_envelopes WHERE created_by = ? ORDER BY id",
        (user_id,),
    ):
        found = team.dek_index.get(row["dek_id"])
        member = team.members.get(row["user_id"])
        if (
            row["id"] in served or found is None or row["dek_id"] not in keys_served
            or outbox.is_pending(db, outbox.ENVELOPE, row["id"]) or outbox.body(db, outbox.TEAM_GRANT, row["id"])
            or member is None or not member.active or teamlog.current_key(team, found[0]) != row["dek_id"]
            or not teamlog.envelope_valid(team, user_id, row["user_id"], row["dek_id"], row["access_level"],
                                          member.encryption_pk)
        ):
            continue
        lost.append(row["id"])
    return lost


def requeue_keys_lost_by_restore(
    db: "VaultDB", dek_mgr: "DEKManager", user_id: str, served_objects: list[dict], push_cache: dict,
) -> dict:
    """In the caller's transaction, after the lost folders and items were
    queued again: every key-bearing object this account sent that the
    restored server lost goes with the next push (C3): its key objects (by
    ``drop_lost_own_keys``, which the caller runs next), its re-keys'
    archives, its envelopes the log still allows, and the keys what goes
    again is sealed with that the server would otherwise not get."""
    served = {obj["id"] for obj in served_objects if not obj.get("is_deleted")}
    keys = own_keys_lost(db, served_objects)  # sent again by _resend_audit_lost_by_restore (drop_lost_own_keys)
    chained: list[str] = []
    archives: list[str] = []
    if dek_mgr is not None and _admin(db, user_id):
        archives = own_archives_lost(db, dek_mgr, served)
        _queue_archives(db, archives)
        chained = send_keys_of_queued_writes(db, dek_mgr, served)
    keys_served = {obj["id"] for obj in served_objects
                   if obj.get("object_type") == "dek" and not obj.get("is_deleted")} | set(keys)
    envelopes = own_envelopes_lost(db, user_id, served, keys_served)
    for envelope_id in envelopes:
        outbox.requeue(db, outbox.ENVELOPE, envelope_id)
    for obj_id in [*keys, *chained, *archives, *envelopes]:
        push_cache.pop(obj_id, None)
    if keys or chained or archives or envelopes:
        logger.warning("Sending again %d key(s), %d archive(s) and %d envelope(s) the restored server lost",
                       len(keys) + len(chained), len(archives), len(envelopes))
    return {"keys": keys + chained, "archives": archives, "envelopes": envelopes}
