"""R11-P1-7 (review 11 of de4a8891): the copies a full resync saves.

``<ts>-unsent-before-full-resync.db`` next to the vault was never deleted and
a password change did not drop it, so the old password still opened today's
keys; a restore staging dir (``.restore-*``) left by a crash the same. The
copy was also written in WAL mode, so reading it left -wal/-shm behind.
"""

from __future__ import annotations

import shutil

from click.testing import CliRunner

from sezam import cli
from sezam.mcp import control
from sezam.vault.crud import Vault
from sezam.vault.snapshots import (
    snapshots_of_other_passwords,
    stage_file,
    take_snapshot,
    unsent_copy_path,
)
from tests.key_changes import change_keys
from tests.test_ai_r1_snapshots import MASTER, _cli_env, _make_vault

NEW = "r11-p1-7-new-master-pw"


def _unsent_copy(vault) -> object:
    path = unsent_copy_path(vault.db)
    vault.db.backup(path)
    return path


def test_a_password_change_leaves_no_old_password_copy_and_no_restore_dir(tmp_path):
    path = tmp_path / "v"
    vault = _make_vault(path)
    copy = _unsent_copy(vault)
    left = stage_file(path, take_snapshot(vault.db, "import"), "left by a crash")
    change_keys(vault, MASTER, NEW)
    vault.lock()
    reopened = Vault(path)
    reopened.unlock(NEW)
    salt = reopened.db.get_meta("argon2_salt")
    reopened.lock()

    # R12-N6: the unsent copy is sealed again under NEW, not deleted.
    assert copy.exists()
    assert not snapshots_of_other_passwords(path, salt)
    assert not left.exists()


def test_the_old_password_copies_are_named_before_they_go(tmp_path):
    path = tmp_path / "v"
    vault = _make_vault(path)
    copy = _unsent_copy(vault)
    kept = tmp_path / copy.name
    shutil.copy2(copy, kept)
    change_keys(vault, MASTER, NEW)
    shutil.copy2(kept, copy)  # as a release before the fix left it
    salt = vault.db.get_meta("argon2_salt")
    vault.lock()

    assert copy.name in {info.name for info in snapshots_of_other_passwords(path, salt)}


def test_the_unsent_copy_is_one_file_in_a_rollback_journal(tmp_path):
    vault = _make_vault(tmp_path / "v")
    copy = _unsent_copy(vault)
    vault.lock()
    header = copy.read_bytes()[:20]
    assert header[18:20] == b"\x01\x01", "written in WAL mode"


def test_restoring_the_unsent_copy_deletes_it(tmp_path, monkeypatch):
    path = tmp_path / "v"
    vault = _make_vault(path)
    copy = _unsent_copy(vault)
    vault.lock()
    _cli_env(path, monkeypatch)
    monkeypatch.setattr(control, "send_all", lambda cmd: [])

    result = CliRunner().invoke(cli.main, ["restore", str(copy), "--yes"], input=MASTER + "\n")
    assert result.exit_code == 0, result.output
    assert not copy.exists()
    assert not [p for p in path.iterdir() if p.name.startswith(".restore-")]
