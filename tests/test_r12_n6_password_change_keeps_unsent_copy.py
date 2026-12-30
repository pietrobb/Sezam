"""Review 12 of d70aba5, N6 (desktop): a password change before
``sezam restore`` deleted the only copy of the lost work.

A full resync saves what the server lost as ``<ts>-unsent-before-full-resync.db``
next to the vault. R11-P1-7 made a password change drop every copy the old
password opens - this one too, though nothing else holds that work. And
``sezam status`` did not name it. The change now seals the copy again under
the new password (the old one opens nothing in it) and status names it with
the command that loads it back.
"""

from __future__ import annotations

import shutil

from click.testing import CliRunner

from sezam import cli
from sezam.mcp import control
from sezam.vault.crud import Vault
from sezam.vault.snapshots import snapshots_of_other_passwords
from tests.key_changes import change_keys
from tests.test_ai_r1_snapshots import MASTER, _cli_env, _make_vault, _opens_with
from tests.test_r11_p1_7_unsent_copies import _unsent_copy

NEW = "r12-n6-new-master-pw"
NEW2 = "r12-n6-newer-master-pw"


def _lose_work(path):
    """The vault holds 'lost' only in the copy a full resync saved."""
    vault = _make_vault(path)
    folder = vault.create_node("Lost")
    vault.create_entry(folder, "lost", [{"key": "password", "value": "only-here"}])
    copy = _unsent_copy(vault)
    vault.delete_node(folder)
    return vault, copy


def _names(vault) -> set[str]:
    return {e["name"] for n in vault.list_nodes() for e in vault.list_entries(n["id"])}


def test_a_password_change_keeps_the_lost_work_and_restore_brings_it_back(
    tmp_path, monkeypatch
):
    path = tmp_path / "v"
    vault, copy = _lose_work(path)
    change_keys(vault, MASTER, NEW)
    vault.lock()
    reopened = Vault(path)
    reopened.unlock(NEW)  # drops the change's own snapshot
    salt = reopened.db.get_meta("argon2_salt")
    reopened.lock()

    assert copy.exists(), "the password change deleted the only copy of the lost work"
    assert _opens_with(copy, tmp_path, NEW), (
        "the copy does not open with the current password"
    )
    assert not _opens_with(copy, tmp_path, MASTER), (
        "the old password still opens today's keys"
    )
    assert copy.name not in {i.name for i in snapshots_of_other_passwords(path, salt)}
    assert copy.read_bytes()[18:20] == b"\x01\x01", (
        "the resealed copy is left in WAL mode"
    )
    assert not [p for p in path.iterdir() if p.name.startswith(copy.name) and p != copy]

    _cli_env(path, monkeypatch)
    monkeypatch.setattr(control, "send_all", lambda cmd: [])
    result = CliRunner().invoke(
        cli.main, ["restore", str(copy), "--yes"], input=NEW + "\n"
    )
    assert result.exit_code == 0, result.output
    restored = Vault(path)
    restored.unlock(NEW)
    assert "lost" in _names(restored)
    restored.lock()


def test_status_names_the_copy_and_how_to_load_it(tmp_path, monkeypatch):
    path = tmp_path / "v"
    vault, copy = _lose_work(path)
    vault.lock()
    _cli_env(path, monkeypatch)

    result = CliRunner().invoke(cli.main, ["status"], input=MASTER + "\n")
    assert result.exit_code == 0, result.output
    assert str(copy) in result.output, result.output
    assert f"sezam restore {copy}" in result.output, result.output


def test_a_copy_the_old_password_does_not_open_is_kept_and_named(tmp_path, monkeypatch):
    path = tmp_path / "v"
    vault, copy = _lose_work(path)
    kept = tmp_path / copy.name
    shutil.copy2(copy, kept)
    change_keys(vault, MASTER, NEW)
    shutil.copy2(kept, copy)  # under MASTER: NEW's key opens nothing in it
    change_keys(vault, NEW, NEW2)
    vault.lock()

    assert copy.exists(), "a password change deleted a copy it could not seal again"
    assert _opens_with(copy, tmp_path, MASTER)
    _cli_env(path, monkeypatch)
    result = CliRunner().invoke(cli.main, ["status"], input=NEW2 + "\n")
    assert result.exit_code == 0, result.output
    assert f"{copy} (opens with an earlier master password)" in result.output, (
        result.output
    )
