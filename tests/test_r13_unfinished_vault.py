"""Review 13 of 06c2adf, recommendation 3 (low): a vault that crashed between
creating its schema and set_meta was refused as an older Sezam's, and
'sezam init' then answered "Vault already exists": nothing could finish it.

Vault.create writes root_node_id last. A sezam.db without it (and with no
entry and no folder but the root) is an unfinished vault: opening it says so,
and init or the setup wizard sets the file aside (renamed, never deleted) and
creates the vault again.
"""

from __future__ import annotations

import sqlite3

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.vault import ai_access
from sezam.vault.crud import Vault
from sezam.vault.db import VaultDB, VaultUnfinished, unfinished_vault
from sezam.vault.schema import SCHEMA_SQL
from tests.test_integration_client_server import PARAMS, PASSWORD, _vault


def _schema_only(path):
    """Stopped right after create_schema's tables, before set_meta."""
    path.mkdir(parents=True)
    conn = sqlite3.connect(str(path / "sezam.db"))
    try:
        conn.executescript(SCHEMA_SQL)
    finally:
        conn.close()


def _stopped_before_the_end(path, monkeypatch):
    """Stopped late in Vault.create: keypair, DEKs and the root node written."""

    def crash(db, kek):
        db.close()  # the process is gone: nothing holds the file
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(ai_access, "seal_new_vault", crash)
        with pytest.raises(KeyboardInterrupt):
            Vault.create(path, PASSWORD, PARAMS)


@pytest.mark.parametrize("stop", ["schema", "late"])
def test_an_unfinished_vault_is_named_not_refused_as_older(tmp_path, monkeypatch, stop):
    path = tmp_path / "laptop"
    _schema_only(path) if stop == "schema" else _stopped_before_the_end(path, monkeypatch)
    assert unfinished_vault(path / "sezam.db")
    with pytest.raises(VaultUnfinished) as raised:
        Vault(path).unlock(PASSWORD)
    assert "older" not in str(raised.value)
    if stop == "schema":
        db = VaultDB(path / "sezam.db")
        with pytest.raises(VaultUnfinished):
            db.open()


@pytest.mark.parametrize("stop", ["schema", "late"])
def test_creating_the_vault_again_sets_the_unfinished_one_aside(tmp_path, monkeypatch, stop):
    path = tmp_path / "laptop"
    _schema_only(path) if stop == "schema" else _stopped_before_the_end(path, monkeypatch)
    vault = Vault.create(path, PASSWORD, PARAMS)
    vault.lock()
    aside = [p for p in path.glob("sezam.db.unfinished-*") if not p.name.endswith(("-wal", "-shm"))]
    assert len(aside) == 1 and unfinished_vault(aside[0])
    Vault(path).unlock(PASSWORD)


def test_cli_init_finishes_over_an_unfinished_vault(tmp_path, monkeypatch):
    path = tmp_path / "laptop"
    _schema_only(path)
    monkeypatch.setattr(cli, "_get_new_password", lambda *a, **k: PASSWORD)
    monkeypatch.setattr(cli, "benchmark_argon2", lambda **k: PARAMS)
    done = CliRunner().invoke(cli.main, ["init", "--path", str(path)])
    assert done.exit_code == 0, done.output
    assert "Vault already exists" not in done.output
    assert "set aside as" in done.output
    assert not unfinished_vault(path / "sezam.db")
    Vault(path).unlock(PASSWORD)


def test_a_finished_vault_is_never_set_aside(tmp_path, monkeypatch):
    path = tmp_path / "laptop"
    _vault(path, "admin").lock()
    assert not unfinished_vault(path / "sezam.db")
    monkeypatch.setattr(cli, "_get_new_password", lambda *a, **k: PASSWORD)
    monkeypatch.setattr(cli, "benchmark_argon2", lambda **k: PARAMS)
    done = CliRunner().invoke(cli.main, ["init", "--path", str(path)])
    assert done.exit_code == 1
    assert "Vault already exists" in done.output
    assert not list(path.glob("sezam.db.unfinished-*"))


def test_a_vault_with_data_but_no_root_mark_is_not_unfinished(tmp_path):
    """Only a file with nothing in it is set aside: a folder below the root
    or an entry keeps it, whatever else it lacks."""
    path = tmp_path / "laptop"
    vault = _vault(path, "admin")
    vault.create_node("Work", vault.db.get_meta("root_node_id"))
    vault.lock()
    conn = sqlite3.connect(str(path / "sezam.db"))
    try:
        conn.execute("DELETE FROM vault_meta WHERE key = 'root_node_id'")
        conn.commit()
    finally:
        conn.close()
    assert not unfinished_vault(path / "sezam.db")
