"""R11 part 3 (review 11 of de4a8891): a vault from before the current schema
is refused, not upgraded.

Nobody runs the older versions, so the upgrade on open (is_dirty and the
object_base_* tables to the outbox, pending operations in vault_meta to
outbox rows, schema 1 to 2) was code for nobody. One schema; an older vault
is left as it is with a message to create it again.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from sezam.vault.crud import Vault
from tests.test_integration_client_server import PASSWORD, _vault
from tests.test_r16_cli_errors import _sezam, _set_schema

# A real vault of the public release d14d368 (tests/fixtures/make_vault_d14d368.py).
FIXTURE = Path(__file__).parent / "fixtures" / "vault_d14d368"


def _copy(tmp_path) -> tuple[Path, dict]:
    path = tmp_path / "laptop"
    shutil.copytree(FIXTURE, path)
    (path / "expected.json").unlink()
    return path, json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))


# db.VaultSchemaRefused is a RuntimeError.


def _digest(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_vault_of_the_public_release_is_refused_untouched(tmp_path):
    path, expected = _copy(tmp_path)
    before = _digest(path / "sezam.db")
    with pytest.raises(RuntimeError, match="Create the vault again"):
        Vault(path).unlock(expected["password"])
    assert _digest(path / "sezam.db") == before


def test_a_vault_marked_schema_1_is_a_message(tmp_path):
    vault = _vault(tmp_path / "laptop", "admin")
    vault.lock()
    db_path = tmp_path / "laptop" / "sezam.db"
    _set_schema(db_path, "1")
    done = _sezam(tmp_path / "laptop", "list")
    assert done.returncode != 0
    assert "Traceback" not in done.stderr, done.stderr
    assert "Create the vault again" in done.stderr, done.stderr
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("SELECT value FROM vault_meta WHERE key = 'schema_version'").fetchone()[0] == "1"
    finally:
        conn.close()


def test_a_vault_without_a_schema_mark_is_refused(tmp_path):
    vault = _vault(tmp_path / "laptop", "admin")
    vault.lock()
    conn = sqlite3.connect(str(tmp_path / "laptop" / "sezam.db"))
    try:
        conn.execute("DELETE FROM vault_meta WHERE key = 'schema_version'")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(RuntimeError, match="Create the vault again"):
        Vault(tmp_path / "laptop").unlock(PASSWORD)
