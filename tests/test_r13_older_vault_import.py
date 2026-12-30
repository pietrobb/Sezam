"""Review 13 of 06c2adf, recommendation 2: an older Sezam's vault or backup
was only refused, and the changes it never sent were lost with it.

The vault's schema_version is the backup's format version; read_older_vault
opens the real vault of the public release d14d368 (schema 1,
tests/fixtures/vault_d14d368) read-only, and 'sezam import --format
older-sezam' writes its unsent changes into today's vault as local changes.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.vault import crud
from tests.test_integration_client_server import PASSWORD, _vault

FIXTURE = Path(__file__).parent / "fixtures" / "vault_d14d368"
EXPECTED = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
OLDER = FIXTURE / "sezam.db"


def _older():
    # Imported here: on the code before the reader the CLI test still runs
    # (and fails on the refused format) instead of the module not collecting.
    from sezam.vault import older_vault

    return older_vault


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _values(vault, path: str) -> list[str]:
    entry = vault.find_entry_by_path(path)
    return [f["value"] for f in entry["fields"]] if entry else []


def test_the_public_release_vault_is_read_untouched():
    before = _digest(OLDER)
    older = _older().read_older_vault(OLDER, EXPECTED["password"])
    assert _digest(OLDER) == before
    assert older.schema_version == 1 and older.root_id == EXPECTED["root"]
    assert older.unreadable == []
    unsent = {f.id for f in older.folders.values() if f.unsent} | {e.id for e in older.entries if e.unsent}
    assert unsent == set(EXPECTED["dirty"])
    [entry] = older.entries
    assert (entry.id, entry.name, entry.fields[0]["value"]) == (EXPECTED["entry"], "db01", "v2 unsent")


def test_a_wrong_password_or_a_current_vault_is_refused(tmp_path):
    with pytest.raises(_older().OlderVaultError, match="Wrong master password"):
        _older().read_older_vault(OLDER, "not-the-password!")
    _vault(tmp_path / "laptop", "admin").lock()
    with pytest.raises(_older().OlderVaultError, match="sezam restore"):
        _older().read_older_vault(tmp_path / "laptop" / "sezam.db", PASSWORD)


def test_unsent_changes_land_in_a_new_local_vault(tmp_path):
    """No server: init, then import. The entry's folder was sent, so it is
    not in the unsent set, and is created for it."""
    vault = _vault(tmp_path / "laptop", "admin")
    report = _older().import_older_vault(vault, _older().read_older_vault(OLDER, EXPECTED["password"]))
    assert sorted(report["created_folders"]) == ["Never sent", "Other, unsent", "Servers"]
    assert report["created_entries"] == ["db01"] and report["not_applied"] == []
    assert _values(vault, "Servers/db01") == ["v2 unsent"]
    queued = {r["object_id"] for r in vault.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")}
    assert len(queued) >= 4  # root + three folders + the entry, all to be pushed
    vault.lock()


def test_an_object_pulled_from_the_server_is_updated_in_place(tmp_path, monkeypatch):
    """After the upgrade the new vault pulled what the older one had sent
    (same ids); its unsent edit lands on that copy, not beside it."""
    vault = _vault(tmp_path / "laptop", "admin")
    ids = iter([EXPECTED["servers"], EXPECTED["entry"]])
    real = crud.new_ulid
    monkeypatch.setattr(crud, "new_ulid", lambda: next(ids, None) or real())
    servers = vault.create_node("Servers", vault.db.get_meta("root_node_id"))
    vault.create_entry(servers, "db01", [{"key": "password", "value": "v1"}])
    monkeypatch.setattr(crud, "new_ulid", real)
    assert servers == EXPECTED["servers"]

    report = _older().import_older_vault(vault, _older().read_older_vault(OLDER, EXPECTED["password"]))
    assert report["updated_entries"] == ["db01"] and report["created_entries"] == []
    assert "Servers" not in report["created_folders"]
    assert _values(vault, "Servers/db01") == ["v2 unsent"]
    assert vault.db.fetchone("SELECT COUNT(*) AS n FROM entries")["n"] == 1

    again = _older().import_older_vault(vault, _older().read_older_vault(OLDER, EXPECTED["password"]))
    assert again["updated_entries"] == []
    vault.lock()


def test_cli_import_older_sezam(tmp_path, monkeypatch):
    vault = _vault(tmp_path / "laptop", "admin")
    vault.lock()
    monkeypatch.setattr(cli, "_get_vault_path", lambda: tmp_path / "laptop")
    monkeypatch.setattr(cli, "_get_password", lambda *a, **k: EXPECTED["password"])
    monkeypatch.setattr(cli, "_unlock_vault", lambda v, *a: v.unlock(PASSWORD))
    for quiet in ("_check_rate_limit", "_record_failed_attempt", "_clear_failed_attempts"):
        monkeypatch.setattr(cli, quiet, lambda: None)
    done = CliRunner().invoke(cli.main, ["import", "--format", "older-sezam", str(OLDER)])
    assert done.exit_code == 0, done.output
    assert "schema version 1" in done.output
    assert "Entries created: db01" in done.output
    assert "sezam push" in done.output
