"""R1 (plan WP2 3.1/3.2, review C4, C5, C9, D2): key_store is append-only, and
the old password opens nothing in it.

Everything is checked on the file itself through a raw sqlite3 connection,
the way any code that bypasses VaultDB would write: review C4's probe got past
the plan's first triggers with INSERT OR REPLACE (no DELETE trigger fires for
a replaced row), an upsert, and plain UPDATEs of the bytes and the binding.
The bytes and the binding change only inside a re-wrap, which a connection
opens for its own thread (VaultDB.key_store_rewrap, a function only that
connection has); no stored flag opens them.
"""

from __future__ import annotations

import shutil
import sqlite3

import pytest

from sezam.vault.crud import Vault
from tests.test_integration_client_server import PARAMS, PASSWORD

NEW_PASSWORD = "integration-test-pw-2!"


def _raw(vault_dir, rewrap: int | None = 0) -> sqlite3.Connection:
    conn = sqlite3.connect(str(vault_dir / "sezam.db"))
    conn.row_factory = sqlite3.Row
    if rewrap is not None:
        conn.create_function("sezam_key_store_rewrap", 0, lambda: rewrap)
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "key_store" in tables, "the vault keeps no key store"
    return conn


def _vault_with_a_folder(tmp_path) -> tuple[Vault, str]:
    vault = Vault.create(tmp_path / "v", PASSWORD, PARAMS)
    folder = vault.create_node("Folder")
    vault.create_entry(folder, "Mail", [{"key": "password", "value": "s3cret", "sensitive": True}])
    return vault, folder


def _refused(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> None:
    before = [tuple(row) for row in conn.execute("SELECT * FROM key_store ORDER BY slot")]
    with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError)):
        conn.execute(sql, params)
        conn.commit()
    conn.rollback()
    assert [tuple(row) for row in conn.execute("SELECT * FROM key_store ORDER BY slot")] == before


def test_every_key_the_vault_makes_is_kept(tmp_path):
    vault, folder = _vault_with_a_folder(tmp_path)
    keys = {row["id"] for row in vault.db.fetchall("SELECT id FROM deks")}
    vault.lock()
    conn = _raw(tmp_path / "v")
    try:
        kept = {row["id"]: row for row in conn.execute("SELECT * FROM key_store")}
        assert set(kept) == keys
        assert {row["source"] for row in kept.values()} == {"created"}
        assert all(row["state"] == "held" and row["conflict_of"] is None for row in kept.values())
    finally:
        conn.close()


def test_nothing_replaces_or_deletes_a_kept_key(tmp_path):
    vault, _folder = _vault_with_a_folder(tmp_path)
    vault.lock()
    conn = _raw(tmp_path / "v")
    try:
        row = conn.execute("SELECT * FROM key_store ORDER BY slot LIMIT 1").fetchone()
        other = conn.execute("SELECT * FROM key_store ORDER BY slot DESC LIMIT 1").fetchone()
        _refused(conn, "DELETE FROM key_store WHERE slot = ?", (row["slot"],))
        _refused(conn, "DELETE FROM key_store")
        # Review C4's probe: a REPLACE removed the row without a DELETE trigger.
        _refused(conn, "INSERT OR REPLACE INTO key_store (slot, id, wrapped, kek_id, key_mac, source, kept_at) "
                       "VALUES (?, ?, x'00', 'K', 'forged', 'kek', 0)", (row["slot"], row["id"]))
        _refused(conn, "REPLACE INTO key_store (id, wrapped, kek_id, key_mac, source, kept_at) "
                       "VALUES (?, x'00', ?, ?, 'kek', 0)", (row["id"], row["kek_id"], row["key_mac"]))
        _refused(conn, "INSERT INTO key_store (id, wrapped, kek_id, key_mac, source, kept_at) "
                       "VALUES (?, x'00', 'K', 'forged', 'kek', 0) ON CONFLICT DO NOTHING", (row["id"],))
        _refused(conn, "INSERT INTO key_store (id, wrapped, kek_id, key_mac, source, kept_at) "
                       "VALUES (?, x'00', 'K', 'forged', 'kek', 0) ON CONFLICT(id, key_mac) DO UPDATE SET "
                       "wrapped = excluded.wrapped", (row["id"],))
        _refused(conn, "INSERT INTO key_store (id, wrapped, kek_id, key_mac, source, kept_at) "
                       "VALUES (?, x'00', 'K', 'forged', 'kek', 0)", (row["id"],))
        # A second key under one id is a row of its own, only beside its first.
        _refused(conn, "INSERT INTO key_store (id, conflict_of, wrapped, kek_id, key_mac, source, kept_at, state) "
                       "VALUES (?, ?, x'00', 'K', 'forged', 'kek', 0, 'quarantined')", (row["id"], other["slot"]))
        # The bytes, the KEK, the MAC and the binding: only in a re-wrap.
        for column, value in (("wrapped", b"\x00"), ("kek_id", "K"), ("key_mac", "forged"),
                              ("team_genesis", "G"), ("team_folder", "F"), ("team_author", "A")):
            _refused(conn, f"UPDATE key_store SET {column} = ? WHERE slot = ?", (value, row["slot"]))
        for column, value in (("id", "X"), ("source", "import"), ("kept_at", 1), ("conflict_of", other["slot"])):
            _refused(conn, f"UPDATE key_store SET {column} = ? WHERE slot = ?", (value, row["slot"]))
    finally:
        conn.close()
    bare = sqlite3.connect(str(tmp_path / "v" / "sezam.db"))  # a connection without the function
    try:
        with pytest.raises(sqlite3.OperationalError):
            bare.execute("UPDATE key_store SET wrapped = x'00'")
        bare.rollback()
    finally:
        bare.close()


def test_a_binding_is_written_once_and_a_quarantine_never_lifts(tmp_path):
    vault, _folder = _vault_with_a_folder(tmp_path)
    vault.lock()
    conn = _raw(tmp_path / "v", rewrap=1)  # as inside a re-wrap
    try:
        row = conn.execute("SELECT * FROM key_store ORDER BY slot LIMIT 1").fetchone()
        conn.execute("UPDATE key_store SET team_genesis = 'G', team_folder = 'F', team_author = 'A' "
                     "WHERE slot = ?", (row["slot"],))
        conn.commit()
        _refused(conn, "UPDATE key_store SET team_author = 'B' WHERE slot = ?", (row["slot"],))
        _refused(conn, "UPDATE key_store SET team_genesis = NULL, team_folder = NULL, team_author = NULL "
                       "WHERE slot = ?", (row["slot"],))
        conn.execute("UPDATE key_store SET state = 'quarantined', why = 'test' WHERE slot = ?", (row["slot"],))
        conn.commit()
        _refused(conn, "UPDATE key_store SET state = 'held' WHERE slot = ?", (row["slot"],))
        _refused(conn, "UPDATE key_store SET why = NULL WHERE slot = ?", (row["slot"],))
    finally:
        conn.close()


def test_the_password_change_rewraps_the_kept_keys_and_the_old_password_opens_none(tmp_path):
    from sezam.vault import key_store

    vault, folder = _vault_with_a_folder(tmp_path)
    old_kek = bytearray(vault.dek_mgr._kek)
    old_kek_id = vault.db.get_meta("kek_dek_id")
    proof = vault.change_password(PASSWORD, NEW_PASSWORD)
    proof[:] = b"\x00" * len(proof)
    new_kek_id = vault.db.get_meta("kek_dek_id")
    assert new_kek_id != old_kek_id
    rows = vault.db.fetchall("SELECT * FROM key_store")
    assert rows and {row["kek_id"] for row in rows} == {new_kek_id}
    assert all(key_store._open_row(old_kek, row) is None for row in rows), "the old password opens a kept key"
    assert all(key_store._open_row(vault.dek_mgr._kek, row) is not None for row in rows)
    vault.lock()

    vault = Vault(tmp_path / "v")
    with pytest.raises(ValueError):
        vault.unlock(PASSWORD)
    vault.unlock(NEW_PASSWORD)
    # The folder's row goes from the mirror: the kept key opens it.
    key = vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    vault.dek_mgr._forget_cached(key)
    vault.db.execute("PRAGMA foreign_keys = OFF")
    vault.db.execute("DELETE FROM deks WHERE id = ?", (key,))
    vault.db.execute("PRAGMA foreign_keys = ON")
    assert [e["name"] for e in vault.list_entries(folder)] == ["Mail"]
    vault.lock()


def _as_version_3(path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        for (name,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'key_store'").fetchall():
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("DROP TABLE key_store")
        conn.execute("UPDATE vault_meta SET value = '3' WHERE key = 'schema_version'")
        conn.commit()
    finally:
        conn.close()


def test_a_version_3_vault_is_upgraded_and_keeps_what_it_and_its_saved_copies_open(tmp_path, monkeypatch):
    vault, folder = _vault_with_a_folder(tmp_path)
    gone = vault.create_node("Pruned since")
    gone_key = vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (gone,))["dek_id"]
    keys = {row["id"] for row in vault.db.fetchall("SELECT id FROM deks")}
    vault.lock()
    live = tmp_path / "v" / "sezam.db"
    _as_version_3(live)
    # The copy a full resync of the older version saved, before it pruned the folder's key.
    saved = tmp_path / "v" / "20261201T000000_000000Z-unsent-before-full-resync.db"
    shutil.copyfile(live, saved)
    conn = sqlite3.connect(str(live))
    try:
        conn.execute("DELETE FROM nodes WHERE id = ?", (gone,))
        conn.execute("DELETE FROM deks WHERE id = ?", (gone_key,))
        conn.commit()
    finally:
        conn.close()
    copy_before = saved.read_bytes()

    vault = Vault(tmp_path / "v")
    vault.unlock(PASSWORD)
    assert vault.db.get_meta("schema_version") == "4"
    kept = {row["id"] for row in vault.db.fetchall("SELECT id FROM key_store")}
    assert kept == keys, "the backfill missed a key the vault or its saved copy opens"
    assert vault.db.get_meta("key_store_backfill_due") is None
    assert saved.read_bytes() == copy_before, "the saved copy was written to"
    assert [e["name"] for e in vault.list_entries(folder)] == ["Mail"]
    # Review 1 note 2 (C5a): the key the saved copy's KEK opened stays this
    # account's own. Once the log names it under this account, it opens.
    from sezam import teamlog
    from sezam.vault import key_store, team_log_state

    me = key_store._user(vault.dek_mgr)
    team = teamlog.TeamState(genesis_hash="G", folders={"F": [(gone_key, me)]}, dek_index={gone_key: ("F", 0)})
    monkeypatch.setattr(team_log_state, "local_team_state", lambda _db: team)
    assert key_store.open_held(vault.dek_mgr, gone_key, team) is not None, (
        "an own key the backfill kept is inert once the log names it under this account")
    vault.lock()


HOLDER = """
import sys, time
from sezam.vault.inuse import InUseLock
lock = InUseLock(sys.argv[1]); lock.acquire(exclusive=False, timeout=5.0)
print('held', flush=True); time.sleep(60)
"""


def test_the_upgrade_waits_for_no_other_program_that_has_the_vault_open(tmp_path):
    """Review C9: the 3 -> 4 upgrade runs only under the exclusive in-use
    lock. Another Sezam program (an older one, a sync daemon) holding the
    vault open refuses it, and nothing changes; once it is closed the
    upgrade runs."""
    import subprocess
    import sys

    from sezam.vault.db import VaultSchemaRefused

    vault = Vault.create(tmp_path / "v", PASSWORD, PARAMS)
    vault.lock()
    live = tmp_path / "v" / "sezam.db"
    _as_version_3(live)
    holder = subprocess.Popen([sys.executable, "-c", HOLDER, str(live)], stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        with pytest.raises(VaultSchemaRefused, match="another Sezam program"):
            Vault(tmp_path / "v").unlock(PASSWORD)
        conn = sqlite3.connect(f"file:{live}?mode=ro", uri=True)
        try:
            assert conn.execute("SELECT value FROM vault_meta WHERE key = 'schema_version'").fetchone()[0] == "3"
            assert conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'key_store'").fetchone() is None
        finally:
            conn.close()
    finally:
        holder.kill()
        holder.wait()
        holder.stdout.close()
    vault = Vault(tmp_path / "v")
    vault.unlock(PASSWORD)
    assert vault.db.get_meta("schema_version") == "4"
    vault.lock()


def test_a_restored_version_3_copy_is_upgraded_and_takes_the_live_kept_keys(tmp_path):
    from sezam.vault.snapshots import install_staged, stage_file

    vault, _folder = _vault_with_a_folder(tmp_path)
    copy = tmp_path / "copy.db"
    vault.db.backup(copy)
    later = vault.create_node("Made after the copy")
    later_key = vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (later,))["dek_id"]
    vault.lock()
    _as_version_3(copy)

    staging = stage_file(tmp_path / "v", copy, "copy")
    install_staged(tmp_path / "v", staging)
    vault = Vault(tmp_path / "v")
    vault.unlock(PASSWORD)
    assert vault.db.get_meta("schema_version") == "4"
    assert vault.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (later,)) is None  # the copy's tree
    assert vault.db.fetchone("SELECT 1 FROM key_store WHERE id = ?", (later_key,)) is not None, (
        "a restore of an older copy took back a key this device kept")
    vault.lock()
