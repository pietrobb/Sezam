"""Attack tests of the append-only key store (plan WP2 3.8 T-KS2..T-KS4, review C5, C7).

The store gives no authority. What it holds was opened under the log's
checks; whether a row is used is decided on every use against the confirmed
log and the record the key was kept under (genesis, folder, author).

* T-KS2: an envelope the log does not accept (not by an admin, to the wrong
  key) opens nothing and so never enters the store.
* T-KS3: a former admin's fork bound a real key id to other bytes. Under the
  honest log that row is inert: nothing reads with it; the honest key, once
  opened, is kept beside it and used, and the fork's row never is.
* C7: a later key under the same id never quarantines the row kept before -
  a fork confirmed for a while cannot lock the honest key out for good.
  Neither matching the log, both stay held and inert and the id waits as
  a key_conflict; the next log change chooses either (review 1 note 3).
* C5b: the binding is inside the wrap's AAD and the MAC: an edited binding
  opens nothing, even with the triggers gone.
* T-KS4: a quarantined row never opens, whatever the log says, and a restore
  of an older copy does not lift it.
"""

from __future__ import annotations

import os

import pytest
from nacl.exceptions import CryptoError

from sezam import teamlog
from sezam.crypto.envelope_crypto import create_envelope
from sezam.models import new_ulid
from sezam.vault import pending_states, revocation
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PARAMS, PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_key_store_survives_full_resync import _second_member
from tests.test_web_queued_change_after_rekey_sm70 import _member


def _team(genesis: str, folder: str, key: str, author: str) -> teamlog.TeamState:
    return teamlog.TeamState(genesis_hash=genesis, folders={folder: [(key, author)]}, dek_index={key: (folder, 0)})


@pytest.fixture
def vault(tmp_path):
    vault = Vault.create(tmp_path / "v", PASSWORD, PARAMS)
    yield vault
    vault.lock()


def _logged(monkeypatch, team) -> None:
    from sezam.vault import team_log_state

    monkeypatch.setattr(team_log_state, "local_team_state", lambda _db: team)


def _rows(vault, key: str) -> list:
    return vault.db.fetchall("SELECT * FROM key_store WHERE id = ? ORDER BY slot", (key,))


def test_tks3_a_fork_binding_is_inert_under_the_honest_log_and_the_honest_key_is_used(vault, monkeypatch):
    from sezam.vault import key_store

    mgr, key = vault.dek_mgr, new_ulid()
    forged, honest = bytearray(os.urandom(32)), bytearray(os.urandom(32))
    fork, honest_log = _team("G", "F", key, "FORMER-ADMIN"), _team("G", "F", key, "ADMIN")

    _logged(monkeypatch, fork)  # the fork is the confirmed log for a while
    with vault.db.transaction():
        assert key_store.keep(mgr, key, forged, "envelope") == "kept"
    [row] = _rows(vault, key)
    assert (row["team_genesis"], row["team_folder"], row["team_author"]) == ("G", "F", "FORMER-ADMIN")

    _logged(monkeypatch, honest_log)  # the fork is undone
    assert key_store.open_held(mgr, key, honest_log) is None, "the fork's bytes open under the honest log"
    assert key_store.open_held(mgr, key, None) is None, "a bound key opens as a personal one"

    with vault.db.transaction():
        assert key_store.keep(mgr, key, honest, "envelope") == "conflict"
    first, second = _rows(vault, key)
    assert first["state"] == "held" and second["state"] == "held" and second["conflict_of"] == first["slot"]
    assert key_store.open_held(mgr, key, honest_log) == honest
    assert key_store.conflicts(vault.db) == {}  # the log names one of them: nothing to wait for


def test_c7_a_fork_confirmed_for_a_while_does_not_lock_the_honest_key_out(vault, monkeypatch):
    from sezam.vault import key_store

    mgr, key = vault.dek_mgr, new_ulid()
    honest, forged = bytearray(os.urandom(32)), bytearray(os.urandom(32))
    honest_log, fork = _team("G", "F", key, "ADMIN"), _team("G", "F", key, "FORMER-ADMIN")
    _logged(monkeypatch, honest_log)
    with vault.db.transaction():
        key_store.keep(mgr, key, honest, "envelope")
    _logged(monkeypatch, fork)
    with vault.db.transaction():
        assert key_store.keep(mgr, key, forged, "envelope") == "conflict"
    assert all(row["state"] == "held" for row in _rows(vault, key)), "the honest key was quarantined"
    _logged(monkeypatch, honest_log)
    assert bytes(key_store.open_held(mgr, key, honest_log)) == bytes(honest)


def _neither_matching(vault, monkeypatch):
    """A kept key bound to a record the log no longer names, then this
    account's own key under the same id while the log names it by another
    author: neither row matches the confirmed log."""
    from sezam.vault import key_store

    mgr, key = vault.dek_mgr, new_ulid()
    first, second = bytearray(os.urandom(32)), bytearray(os.urandom(32))
    _logged(monkeypatch, _team("G", "F", key, "FORMER-ADMIN"))
    with vault.db.transaction():
        key_store.keep(mgr, key, first, "envelope")
    honest_log = _team("G", "F", key, "ADMIN")
    _logged(monkeypatch, honest_log)
    with vault.db.transaction():
        # Its own key under an id the log names by another author: not bound, inert.
        assert key_store.keep(mgr, key, second, "created") == "conflict"
    kept, newcomer = _rows(vault, key)
    assert kept["state"] == "held" and newcomer["state"] == "held", "a row was quarantined although none matched"
    assert newcomer["team_genesis"] is None
    assert key_store.open_held(mgr, key, honest_log) is None
    assert key in key_store.conflicts(vault.db)
    assert "key_conflict" in {state.key for state in pending_states.pending_states(vault)}
    return key, first, second


def test_c7_neither_matching_waits_for_the_log_which_may_choose_the_first(vault, monkeypatch):
    from sezam.vault import key_store

    key, first, _second = _neither_matching(vault, monkeypatch)
    # The log changes and names the record the first key was kept under.
    fork = _team("G", "F", key, "FORMER-ADMIN")
    _logged(monkeypatch, fork)
    key_store.keep_all_openable(vault.db, vault.dek_mgr)
    assert key_store.conflicts(vault.db) == {}
    assert bytes(key_store.open_held(vault.dek_mgr, key, fork)) == bytes(first)


def test_c7_neither_matching_waits_for_the_log_which_may_choose_the_newcomer(vault, monkeypatch):
    """Review 1 note 3: the next log change may name the newcomer's record
    (this account's key); quarantined for good, it could never open."""
    from sezam.vault import key_store

    key, _first, second = _neither_matching(vault, monkeypatch)
    mine = _team("G", "F", key, key_store._user(vault.dek_mgr))
    _logged(monkeypatch, mine)
    key_store.keep_all_openable(vault.db, vault.dek_mgr)
    assert key_store.conflicts(vault.db) == {}
    assert bytes(key_store.open_held(vault.dek_mgr, key, mine)) == bytes(second)
    assert [row["state"] for row in _rows(vault, key)] == ["held", "held"]


def test_c5b_an_edited_binding_opens_nothing_without_the_triggers(vault, monkeypatch):
    """Review C5b: the binding is inside the wrap's AAD and the MAC. A fork's
    row rebound to the honest author by raw file access, its triggers
    dropped, opens nothing under the honest log."""
    import sqlite3

    from sezam.vault import key_store

    key, forged = new_ulid(), bytearray(os.urandom(32))
    _logged(monkeypatch, _team("G", "F", key, "FORMER-ADMIN"))
    with vault.db.transaction():
        assert key_store.keep(vault.dek_mgr, key, forged, "envelope") == "kept"
    honest = _team("G", "F", key, "ADMIN")
    _logged(monkeypatch, honest)
    assert key_store.open_held(vault.dek_mgr, key, honest) is None
    conn = sqlite3.connect(str(vault.db.path))
    try:
        for (name,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'key_store'").fetchall():
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("UPDATE key_store SET team_author = 'ADMIN' WHERE id = ?", (key,))
        conn.commit()
    finally:
        conn.close()
    [row] = _rows(vault, key)
    assert row["team_author"] == "ADMIN"
    assert key_store.open_held(vault.dek_mgr, key, honest) is None, "a rebound row opened under the honest log"
    # Unbound (a personal key, as the log stops naming the id): no row opens either.
    conn = sqlite3.connect(str(vault.db.path))
    try:
        conn.execute("UPDATE key_store SET team_genesis = NULL, team_folder = NULL, team_author = NULL WHERE id = ?",
                     (key,))
        conn.commit()
    finally:
        conn.close()
    _logged(monkeypatch, _team("G", "F", new_ulid(), "ADMIN"))
    assert key_store.open_held(vault.dek_mgr, key, None) is None, "an unbound copy of a bound row opened"


def test_tks4_a_quarantined_key_never_opens_and_a_restore_keeps_the_quarantine(vault, monkeypatch, tmp_path):
    from sezam.vault import key_store
    from sezam.vault.snapshots import install_staged, stage_file

    mgr, key = vault.dek_mgr, new_ulid()
    first, second = bytearray(os.urandom(32)), bytearray(os.urandom(32))
    copy = tmp_path / "copy.db"
    team = _team("G", "F", key, "ADMIN")
    _logged(monkeypatch, team)
    with vault.db.transaction():
        key_store.keep(mgr, key, first, "envelope")
    vault.db.backup(copy)  # an older copy: the first key only
    with vault.db.transaction():
        assert key_store.keep(mgr, key, second, "envelope") == "conflict"
    quarantined = _rows(vault, key)[1]
    assert quarantined["state"] == "quarantined"
    # Its binding matches the log, yet it never opens; unlock_dek never sees it.
    assert key_store.held_key_use(
        {**key_store._entry(quarantined)}, {"genesis": "G", "folder": "F", "author": "ADMIN", "may_use": True},
        vault.db.get_meta("user_id"))["use"] == "quarantined"
    assert key_store.open_held(mgr, key, team) == first, "the quarantined key is used"
    vault.lock()

    install_staged(tmp_path / "v", stage_file(tmp_path / "v", copy, "copy"))
    restored = Vault(tmp_path / "v")
    restored.unlock(PASSWORD)
    try:
        rows = _rows(restored, key)
        assert [row["state"] for row in rows] == ["held", "quarantined"], "the restore lifted the quarantine"
        assert rows[1]["key_mac"] == quarantined["key_mac"]
        assert key_store.open_held(restored.dek_mgr, key, team) == first
    finally:
        restored.lock()


def test_tks2_an_envelope_the_log_refuses_never_enters_the_store(server, tmp_path):  # noqa: F811
    from sezam import cli

    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    other = laptop.create_node("Not shared")
    laptop.create_entry(team, "Mail", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member_id = _member(url, tmp_path, laptop, desk)
    peer_id = _second_member(url, tmp_path, laptop, desk)
    for user in (member_id, peer_id):
        revocation.grant_member(laptop, desk, user, team, "write", confirm_fingerprint=lambda _fp: True)
    desk.push()
    team_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]
    other_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (other,))["dek_id"]
    honest = bytes(laptop.dek_mgr.unlock_dek(team_key))

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    peer = Vault(tmp_path / "other-member")
    peer.unlock(PASSWORD)
    mine = _client(member, url)
    mine.pull()
    forged = os.urandom(32)
    member_pk = bytes(member.keypair.encryption_pk)
    # Sealed by a member who is no admin: for the shared folder's key and for
    # a folder the member was never given, stored as if a server slipped them in.
    for dek_id in (team_key, other_key):
        if not member.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):
            continue
        member.db.execute(
            "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
            "VALUES (?, ?, ?, ?, 'write', ?)",
            (new_ulid(), dek_id, member_id, peer_id, create_envelope(forged, peer.keypair.encryption_sk, member_pk)),
        )
    # Its own envelope from the admin goes: only the forged one is left here.
    member.db.execute("DELETE FROM access_envelopes WHERE dek_id = ? AND created_by != ?", (team_key, peer_id))
    for dek_id in (team_key, other_key):
        member.dek_mgr._forget_cached(dek_id)
    mine.pull()

    from sezam.vault import key_store

    rows = _rows(member, team_key)
    assert len(rows) == 1, "a second key under the folder's id was kept"
    assert bytes(key_store._open_row(member.dek_mgr._kek, rows[0])) == honest
    assert not _rows(member, other_key)
    assert bytes(member.dek_mgr.unlock_dek(team_key)) == honest  # the kept honest key, never the forged one
    with pytest.raises((CryptoError, KeyError)):
        member.dek_mgr.unlock_dek(other_key)
    for vault in (laptop, member, peer):
        vault.lock()
