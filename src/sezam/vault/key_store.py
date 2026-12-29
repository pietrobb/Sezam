"""R1: the key material this device opened under authority, kept append-only.

Plan WP2 with review C4-C9 (docs/ROOT_CAUSE_PLAN.md INV-7, D2, D3). The
mirror tables (deks, dek_archive, access_envelopes) follow the server and are
pruned by a full resync, a reseed, an abandoned re-key, a takeover or a fold;
before this store, a key opened only through a pruned row was gone for good
(d11-saq2, sar2: "DEK not found"). Every key this device opens is kept here
first, under the KEK, and nothing deletes it (schema.KEY_STORE_SQL).

No new authority:
* what is kept is only what DEKManager.unlock_dek returned, after its checks
  (the confirmed team log lets this account hold or open the key);
* the store is a fallback of unlock_dek, after the authority check and the
  mirror paths; each use asks the core (held_key_use) against the confirmed
  log and the record the key was kept under - a fork's binding, a key the log
  no longer lets this account hold and a quarantined row open nothing;
* the one reader that does not ask is own_text.py: what this account typed
  itself and has not sent yet opens with the key it was typed under;
* sealing never reads it: the key a write goes out under is the folder's
  bound key (nodes.dek_id, the log's current one), and the server and every
  client refuse an old generation (item_refusal) - a removed member who keeps
  its keys gains no write.

Rows are written on write paths only (review C8): key creation, an envelope
or archive applied at receipt, the end of a pull and the start of every
destructive transaction (keep_all_openable). Never inside unlock_dek: a read
(get, search, export, the AI access path) takes no write lock for it.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sqlite3
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import CryptoError

from . import sync_core

if TYPE_CHECKING:
    from .db import VaultDB
    from .dek import DEKManager

logger = logging.getLogger(__name__)

_WRAP_CONTEXT = b"sezam/key-store/wrap/v1"
_MAC_CONTEXT = b"sezam/key-store/mac/v1"
_NONCE_LEN = 24
_KEY_LEN = 32
# Review C7: an id under which two different keys were opened; shown as a
# possible attack (pending_states), judged again on every log change.
CONFLICTS_META = "key_store_conflicts"
# Review C9: a vault upgraded from schema 3 fills the store once, from what it
# opens now and from its saved copies.
BACKFILL_DUE_META = "key_store_backfill_due"
SOURCES = ("kek", "envelope", "archive", "created", "import")


def _subkey(kek, context: bytes) -> bytes:
    return hmac.new(bytes(kek), context, hashlib.sha256).digest()


def _field(value: Optional[str]) -> bytes:
    raw = b"" if value is None else value.encode("utf-8")
    return (b"\x00" if value is None else b"\x01") + len(raw).to_bytes(4, "big") + raw


def _binding(dek_id: str, kek_id: str, source: str, binding: Optional[tuple]) -> bytes:
    """What the wrap and the MAC bind besides the key (review C5b): its id,
    the KEK, how it was first opened and the record it was kept under."""
    genesis, folder, author = binding or (None, None, None)
    return _WRAP_CONTEXT + b"".join(_field(v) for v in (dek_id, kek_id, source, genesis, folder, author))


def _seal(kek, kek_id: str, dek_id: str, raw, source: str, binding: Optional[tuple]) -> tuple[bytes, str]:
    aad = _binding(dek_id, kek_id, source, binding)
    nonce = os.urandom(_NONCE_LEN)
    wrapped = nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(
        bytes(raw), aad, nonce, _subkey(kek, _WRAP_CONTEXT))
    mac = hmac.new(_subkey(kek, _MAC_CONTEXT), aad + bytes(raw), hashlib.sha256).hexdigest()
    return wrapped, mac


def _row_binding(row) -> Optional[tuple]:
    if row["team_genesis"] is None:
        return None
    return row["team_genesis"], row["team_folder"], row["team_author"]


def _open_row(kek, row) -> Optional[bytearray]:
    """The key of ``row`` under ``kek``, or None (another KEK, a damaged or
    rebound row: its MAC and AEAD bind every column the decision reads)."""
    blob = bytes(row["wrapped"])
    aad = _binding(row["id"], row["kek_id"], row["source"], _row_binding(row))
    try:
        raw = bytearray(crypto_aead_xchacha20poly1305_ietf_decrypt(
            blob[_NONCE_LEN:], aad, blob[:_NONCE_LEN], _subkey(kek, _WRAP_CONTEXT)))
    except (CryptoError, ValueError):
        return None
    mac = hmac.new(_subkey(kek, _MAC_CONTEXT), aad + bytes(raw), hashlib.sha256).hexdigest()
    if len(raw) != _KEY_LEN or not hmac.compare_digest(mac, row["key_mac"]):
        raw[:] = bytes(len(raw))
        return None
    return raw


def _rows(db: "VaultDB", dek_id: str) -> list:
    return db.fetchall("SELECT * FROM key_store WHERE id = ? ORDER BY slot", (dek_id,))


def has_store(db: "VaultDB") -> bool:
    return db.fetchone("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'key_store'") is not None


# ---- the decision (core/src/key_store.rs) ----


def held_key_use(entry: dict, named: Optional[dict], user: str) -> dict:
    """The core's answer for one kept row: {'use': 'open' | 'inert' | 'quarantined'}."""
    return sync_core.call("held_key_use", entry=entry, named=named, user=user)


def _entry(row) -> dict:
    return {
        "source": row["source"], "genesis": row["team_genesis"], "folder": row["team_folder"],
        "author": row["team_author"], "state": row["state"],
    }


def _named(dek_mgr: "DEKManager", dek_id: str, team) -> Optional[dict]:
    """The confirmed log's record for ``dek_id`` (None: the log does not name
    it). ``team`` is what DEKManager._team_key_state returned: it names the
    key and lets this account hold or open it."""
    if team is None or dek_id not in team.dek_index:
        return None
    folder = team.dek_index[dek_id][0]
    author = next((a for key, a in team.folders.get(folder, []) if key == dek_id), None)
    if author is None:
        return None
    return {"genesis": team.genesis_hash, "folder": folder, "author": author, "may_use": True}


def _user(dek_mgr: "DEKManager") -> str:
    if dek_mgr._identity is None:
        return ""
    user_id, _keys = dek_mgr._identity()
    return user_id or ""


def open_held(dek_mgr: "DEKManager", dek_id: str, team) -> Optional[bytearray]:
    """The kept key ``dek_id`` when exactly one row of it may be used now.

    Called by unlock_dek after its authority check passed (``team``: the log
    names the key and lets this account hold it; None: it does not name it)
    and the mirror did not open it. Not cached: each use is decided again."""
    usable = _usable(dek_mgr._db, dek_id, _named(dek_mgr, dek_id, team), _user(dek_mgr))
    if len(usable) != 1:
        return None
    return _open_row(dek_mgr._kek, usable[0])


def _usable(db: "VaultDB", dek_id: str, named: Optional[dict], user: str) -> list:
    """The rows of ``dek_id`` the core lets this account use now (open_held
    opens one when there is exactly one)."""
    if not has_store(db):
        return []
    rows = _rows(db, dek_id)
    usable = [row for row in rows if held_key_use(_entry(row), named, user)["use"] == "open"]
    return usable


def kept_keys(dek_mgr: "DEKManager", dek_id: str) -> list[bytearray]:
    """Every key kept as ``dek_id``, whatever the log says of it today: for
    this account's own unsent text alone (own_text.py)."""
    if not has_store(dek_mgr._db):
        return []
    return [raw for raw in (_open_row(dek_mgr._kek, row) for row in _rows(dek_mgr._db, dek_id)) if raw is not None]


def may_open_held(db: "VaultDB", dek_id: str, team, user: str) -> bool:
    """open_held would open ``dek_id`` (exactly one usable row), without the
    KEK: plan WP6's 'the key is here' (key_wait), review 1 N2: a quarantined
    or inert row opens nothing and does not count."""
    return len(_usable(db, dek_id, _named(None, dek_id, team), user)) == 1


# ---- keeping ----


def _binding_now(dek_mgr: "DEKManager", dek_id: str, source: str, db: Optional["VaultDB"] = None) -> Optional[tuple]:
    """The record the key is kept under: the confirmed log's for ``dek_id``
    (of ``db``, the vault it was opened in; default the manager's), or None
    when the log does not name it. Review C5a: a key of this account (made
    here, opened by its KEK) is bound only to a record of this account."""
    from .team_log_state import TeamLogMismatch, local_team_state

    try:
        team = local_team_state(db or dek_mgr._db)
    except TeamLogMismatch:
        return None
    named = _named(dek_mgr, dek_id, team)
    if named is None:
        return None
    if source in ("created", "kek") and named["author"] != _user(dek_mgr):
        return None
    return named["genesis"], named["folder"], named["author"]


def _matches_log(dek_mgr: "DEKManager", row_or_entry: dict, dek_id: str) -> bool:
    from .team_log_state import TeamLogMismatch, local_team_state

    try:
        team = local_team_state(dek_mgr._db)
    except TeamLogMismatch:
        return False
    named = _named(dek_mgr, dek_id, team)
    entry = {**row_or_entry, "state": "held"}
    return held_key_use(entry, named, _user(dek_mgr))["use"] == "open"


def keep(dek_mgr: "DEKManager", dek_id: str, raw, source: str, opened_in: Optional["VaultDB"] = None,
         opened_by: Optional[str] = None) -> str:
    """Keep ``raw`` as ``dek_id``: 'kept', 'same' (held already), or
    'conflict': another key under this id (review C7). Only a newcomer is
    ever quarantined: when a held row matches the confirmed log's record.
    The rows kept before keep their state and open only while the log names
    their own record. Neither matching, the newcomer is held and inert as
    well, and the id is noted as a conflict (pending state key_conflict),
    judged again on every log change. ``opened_in``/``opened_by``: the copy
    it was opened in and how (its log gives the binding; source 'import', or
    'kek' for an own key). Write path only; the caller holds the vault lock."""
    db = dek_mgr._db
    if source not in SOURCES or len(raw) != _KEY_LEN or not has_store(db):
        return "skipped"
    # D2 (review 1 note 7): never a row under a KEK the vault no longer has
    # (another process changed the password): KeyChangedElsewhere.
    kek, kek_id = dek_mgr._kek, dek_mgr._wrapping_kek_id()
    rows = _rows(db, dek_id)
    for row in rows:
        held = _open_row(kek, row)
        if held is None:
            continue
        try:
            same = hmac.compare_digest(bytes(held), bytes(raw))
        finally:
            held[:] = bytes(len(held))
        if same:
            if row["team_genesis"] is None and row["state"] == "held" and opened_in is None:
                _bind_once(dek_mgr, row, raw)
            return "same"
    binding = _binding_now(dek_mgr, dek_id, opened_by or source, opened_in)
    wrapped, mac = _seal(kek, kek_id, dek_id, raw, source, binding)
    genesis, folder, author = binding or (None, None, None)
    now = int(time.time() * 1000)
    if not rows:
        db.execute(
            "INSERT INTO key_store (id, wrapped, kek_id, key_mac, source, team_genesis, team_folder, "
            "team_author, kept_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (dek_id, wrapped, kek_id, mac, source, genesis, folder, author, now),
        )
        return "kept"
    first = rows[0]
    newcomer = {"source": source, "genesis": genesis, "folder": folder, "author": author}
    new_matches = _matches_log(dek_mgr, newcomer, dek_id)
    old_matches = any(_matches_log(dek_mgr, _entry(row), dek_id) for row in rows if row["state"] == "held")
    # Review C7: a row kept before is never quarantined by what comes later
    # (a fork confirmed for a while must not lock the honest key out for
    # good); it stays, used only while the confirmed log names its record.
    # The newcomer is quarantined when a kept row matches the log. Neither
    # matching, it is held too and inert like the first: the next log change
    # chooses (exactly one row it names opens; two open nothing).
    newcomer_held = not old_matches
    db.execute(
        "INSERT INTO key_store (id, conflict_of, wrapped, kek_id, key_mac, source, team_genesis, team_folder, "
        "team_author, kept_at, state, why) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (dek_id, first["slot"], wrapped, kek_id, mac, source, genesis, folder, author, now,
         "held" if newcomer_held else "quarantined",
         None if newcomer_held else "a second key under an id this device already holds"),
    )
    logger.warning("Two different keys were opened under id %s (a forked or forged team log?); "
                   "only the one the confirmed log names is used", dek_id)
    if not (new_matches or old_matches):
        _note_conflict(db, dek_id)
    return "conflict"


def _bind_once(dek_mgr: "DEKManager", row, raw) -> None:
    """Review C5a: an unbound row takes the record the confirmed log first
    names it under, once, when that record is this account's (its own key)
    or, for a key opened through an envelope or archive, the one it was
    opened under now. Its wrap and MAC are made again over the binding."""
    binding = _binding_now(dek_mgr, row["id"], row["source"])
    if binding is None:
        return
    db = dek_mgr._db
    wrapped, mac = _seal(dek_mgr._kek, row["kek_id"], row["id"], raw, row["source"], binding)
    with db.key_store_rewrap():
        db.execute(
            "UPDATE key_store SET wrapped = ?, key_mac = ?, team_genesis = ?, team_folder = ?, team_author = ? "
            "WHERE slot = ? AND team_genesis IS NULL",
            (wrapped, mac, *binding, row["slot"]),
        )


def _note_conflict(db: "VaultDB", dek_id: str) -> None:
    noted = dict(db.get_meta_json(CONFLICTS_META) or {})
    noted.setdefault(dek_id, int(time.time() * 1000))
    db.set_meta_json(CONFLICTS_META, noted)


def conflicts(db: "VaultDB") -> dict:
    return dict(db.get_meta_json(CONFLICTS_META) or {})


def _judge_conflicts_again(db: "VaultDB", dek_mgr: "DEKManager") -> None:
    """Review C7: a conflict where no kept key matched the log is judged again
    on each log change; it ends once exactly one held row matches."""
    noted = conflicts(db)
    if not noted:
        return
    left = {
        dek_id: at for dek_id, at in noted.items()
        if sum(_matches_log(dek_mgr, _entry(row), dek_id) for row in _rows(db, dek_id) if row["state"] == "held") != 1
    }
    if left != noted:
        db.set_meta_json(CONFLICTS_META, left)


def _candidate_ids(db: "VaultDB", dek_mgr: "DEKManager") -> list[str]:
    from .team_log_state import TeamLogMismatch, local_team_state

    ids: set[str] = set()
    for sql in (
        "SELECT id FROM deks", "SELECT DISTINCT dek_id FROM access_envelopes", "SELECT DISTINCT dek_id FROM nodes",
        "SELECT DISTINCT dek_id FROM entries WHERE dek_id IS NOT NULL", "SELECT DISTINCT dek_id FROM entry_history",
    ):
        ids.update(row[0] for row in db.fetchall(sql) if row[0])
    with suppress(TeamLogMismatch):
        team = local_team_state(db)
        if team is not None:
            ids.update(team.dek_index)
    return sorted(ids)


def keep_opened(dek_mgr: "DEKManager", dek_id: str) -> str:
    """Open ``dek_id`` as unlock_dek does and keep it; '' when it does not open."""
    try:
        raw = dek_mgr.unlock_dek(dek_id)
    except (KeyError, CryptoError, ValueError):
        return ""
    source = dek_mgr.opened_by(dek_id)
    if source is None:
        return "same"  # the store itself opened it
    return keep(dek_mgr, dek_id, raw, source)


def keep_all_openable(db: "VaultDB", dek_mgr: Optional["DEKManager"]) -> int:
    """Keep every key this device opens now (R1): run at the end of a pull and
    first in every transaction that prunes the mirror or replaces the KEK or
    the identity. Returns how many keys were added."""
    if dek_mgr is None or not has_store(db):
        return 0
    added = 0
    with db.transaction():
        for dek_id in _candidate_ids(db, dek_mgr):
            if keep_opened(dek_mgr, dek_id) in ("kept", "conflict"):
                added += 1
        _judge_conflicts_again(db, dek_mgr)
    return added


def keep_before_identity_change(db: "VaultDB", dek_mgr: Optional["DEKManager"]) -> int:
    """Review C6: first in every transaction that replaces this account's
    identity or KEK (rebind, a takeover of the account KEK, a password or
    identity change, org recovery, forget-pin): an envelope to the identity
    it replaces opens nothing afterwards, so what it opens now is kept now.
    There is no identity store to open such envelopes later."""
    return keep_all_openable(db, dek_mgr)


# ---- the KEK changes (D2: the old password opens nothing) ----


def rewrap(db: "VaultDB", old_kek, new_kek, old_kek_id: str, new_kek_id: str) -> None:
    """Every row under ``old_kek`` goes under ``new_kek``, in the caller's
    transaction (the password change, a takeover of the account KEK), so the
    old password opens none of them (D2). A row the old KEK does not open was
    under no password of this vault (another KEK's wrap): left, it opens
    nothing with either."""
    if not has_store(db):
        return
    with db.key_store_rewrap():
        for row in db.fetchall("SELECT * FROM key_store WHERE kek_id = ?", (old_kek_id,)):
            raw = _open_row(old_kek, row)
            if raw is None:
                continue  # not under the old password either (another KEK's): it opens nothing
            try:
                wrapped, mac = _seal(new_kek, new_kek_id, row["id"], raw, row["source"], _row_binding(row))
            finally:
                raw[:] = bytes(len(raw))
            db.execute("UPDATE key_store SET wrapped = ?, kek_id = ?, key_mac = ? WHERE slot = ?",
                       (wrapped, new_kek_id, mac, row["slot"]))
        others = db.fetchone("SELECT COUNT(*) FROM key_store WHERE kek_id != ?", (new_kek_id,))[0]
        if others:
            logger.warning("%d kept key(s) are under a KEK this vault no longer has; they open nothing", others)


# ---- a restored copy, the saved copies ----


def kept_rows(db: "VaultDB") -> list[dict]:
    """Every kept row, as carry_into takes them."""
    if not has_store(db):
        return []
    return [dict(row) for row in db.fetchall("SELECT * FROM key_store ORDER BY slot")]


def carry_into(rows: list[dict], staged: "VaultDB") -> int:
    """A restored copy keeps what the live vault kept (R1, T-KS4): every live
    row the copy lacks, under the same KEK, goes into it as it is; a
    quarantine the live vault holds holds there too. Rows under another KEK
    stay behind (D2: the copy's password opens nothing more than it did)."""
    if not rows or not has_store(staged):
        return 0
    kek_id = staged.get_meta("kek_dek_id")
    added = 0
    with staged.transaction(immediate=True):
        for row in rows:
            if row["kek_id"] != kek_id:
                continue
            there = staged.fetchone(
                "SELECT slot, state FROM key_store WHERE id = ? AND key_mac = ?", (row["id"], row["key_mac"]))
            if there is not None:
                if row["state"] == "quarantined" and there["state"] == "held":
                    staged.execute("UPDATE key_store SET state = 'quarantined', why = ? WHERE slot = ?",
                                   (row["why"], there["slot"]))
                continue
            first = staged.fetchone(
                "SELECT slot FROM key_store WHERE id = ? AND conflict_of IS NULL", (row["id"],))
            conflict_of = None if first is None else first["slot"]
            state, why = row["state"], row["why"]
            if conflict_of is not None and row["conflict_of"] is None:
                state, why = "quarantined", "a second key under an id the restored copy holds"
            staged.execute(
                "INSERT INTO key_store (id, conflict_of, wrapped, kek_id, key_mac, source, team_genesis, "
                "team_folder, team_author, kept_at, state, why) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (row["id"], conflict_of, row["wrapped"], row["kek_id"], row["key_mac"], row["source"],
                 row["team_genesis"], row["team_folder"], row["team_author"], row["kept_at"], state, why),
            )
            added += 1
    return added


def backfill_if_due(db: "VaultDB", dek_mgr: "DEKManager") -> int:
    """Review C9: once after the 3 -> 4 upgrade, the keys a full resync pruned
    before this version may still be in the copies it saved
    (*-unsent-before-full-resync.db) and in snapshots. Each is read from a
    private temporary copy (the saved file is not touched), with the same
    checks as here: the live KEK and this account's identity open it, its
    own team log lets this account hold it. Then what opens now is kept."""
    if not has_store(db) or db.get_meta(BACKFILL_DUE_META) != "1":
        return 0
    from .snapshots import list_snapshots, unsent_copies

    vault_dir = Path(db.path).parent
    added = 0
    for info in [*unsent_copies(vault_dir), *list_snapshots(vault_dir)]:
        try:
            added += _backfill_from(db, dek_mgr, Path(info.path))
        except (sqlite3.Error, OSError, CryptoError, ValueError, RuntimeError) as exc:
            logger.warning("Kept keys not read from %s (%s)", info.path, type(exc).__name__)
    added += keep_all_openable(db, dek_mgr)
    with db.transaction():
        db.execute("DELETE FROM vault_meta WHERE key = ?", (BACKFILL_DUE_META,))
    return added


def _backfill_from(db: "VaultDB", dek_mgr: "DEKManager", path: Path) -> int:
    from ..securefile import private_temp_path
    from .db import VaultDB as _VaultDB
    from .dek import DEKManager as _DEKManager

    if path.is_symlink() or not path.is_file():
        return 0
    tmp = private_temp_path(path)
    added = 0
    try:
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            dst.write(src.read())
        copy = _VaultDB(tmp, hold_in_use=False)
        copy.open()
        try:
            if copy.get_meta("kek_dek_id") != dek_mgr.kek_dek_id:
                return 0  # another password's copy: it opens nothing here (D2)
            reader = _DEKManager(copy, bytearray(dek_mgr._kek), dek_mgr._identity)
            try:
                with db.transaction():
                    for dek_id in _candidate_ids(copy, reader):
                        try:
                            raw = reader.unlock_dek(dek_id)
                        except (KeyError, CryptoError, ValueError):
                            continue
                        how = reader.opened_by(dek_id)
                        if how is None:
                            continue
                        # Bound to the record the copy's own log had; the live
                        # log decides each use (an older prefix names the same).
                        # An own key (the KEK opened it) stays this account's
                        # (review C5a): bound only to a record of its own.
                        source = "kek" if how in ("kek", "created") else "import"
                        if keep(dek_mgr, dek_id, raw, source, opened_in=copy, opened_by=how) in ("kept", "conflict"):
                            added += 1
            finally:
                reader.zeroize()
        finally:
            copy.close()
    finally:
        for suffix in ("", "-wal", "-shm"):
            with suppress(OSError):
                Path(f"{tmp}{suffix}").unlink()
    return added
