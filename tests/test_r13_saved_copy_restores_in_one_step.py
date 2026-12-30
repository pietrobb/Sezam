"""R13 d13-sae1 (SecondAdminMachine, triage tri-d13-sae1): the copy a full
resync saves is a way out that finishes in one restore.

RC1 rule (b): 'sezam pull --full-resync' (step 3 of the recovery the
rollback message names) takes the server's state and saves this device's
whole copy first; 'sezam restore PATH' opens it. When the device ran that
full resync without a pull first (as the hint says, and as every device but
the one that saw the rollback does after another device's reseed), the copy
carried no rollback flag: restored, it did not sync from scratch, did not
queue again what it had sent and the server lost, and its first pull only
said 'the server went back' again. The item came back only after a second
full resync and a second restore.

The flag goes into the saved copy only when the full resync's own reply
shows the server went back (the pull's gate). A copy saved against a server
that did not go back is an ordinary older copy: restored, it learns what was
deleted meanwhile, and it still notices a server that goes back later.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.mcp import control
from sezam.vault.crud import Vault
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    server,
)
from tests.test_rollback_commit_token_sm7 import _add, _folder, _names, _restore, _two_devices


def _restore_with_cli(vault, saved: Path, monkeypatch) -> Vault:
    """'sezam restore PATH' as the full resync's message names it, then unlock."""
    vault_dir = vault.db.path.parent
    vault.lock()
    _cli_env(vault_dir, monkeypatch)
    monkeypatch.setattr(control, "send_all", lambda cmd: [])
    result = CliRunner().invoke(cli.main, ["restore", str(saved), "--yes"], input=PASSWORD + "\n")
    assert result.exit_code == 0, result.output
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    return restored


def _live_on_server(db, name_id: str) -> bool:
    return any(o["id"] == name_id and not o.get("is_deleted") for o in db._storage.get("vault_objects", []))


@pytest.mark.parametrize("pushed_after", [0, 3], ids=["head-behind", "numbers-reissued"])
def test_the_copy_of_a_full_resync_without_a_pull_first_restores_in_one_step(
    server, tmp_path, monkeypatch, pushed_after  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    backup = copy.deepcopy(db._storage)
    client = _client(laptop, url)
    _add(laptop, "lost")
    assert client.push()["accepted"]
    client.pull()
    _restore(db, backup)
    phone_client = _client(phone, url)
    for name in [f"p{i}" for i in range(pushed_after)]:
        _add(phone, name)
        assert phone_client.push()["accepted"]

    # Step 3 of the named recovery, with no pull before it.
    result = client.full_resync(confirmed=True)
    assert "lost" not in _names(laptop)

    restored = _restore_with_cli(laptop, Path(result["saved_to"]), monkeypatch)
    again = _client(restored, url)
    pulled = again.pull()
    assert not pulled.get("rollback_warning"), pulled
    assert again.push()["accepted"]
    phone_client.pull()
    assert "lost" in _names(phone)
    assert {"lost"} | {f"p{i}" for i in range(pushed_after)} <= _names(restored)
    restored.lock()


def test_a_copy_saved_against_a_server_that_did_not_go_back_is_an_ordinary_older_copy(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    _add(laptop, "kept")
    _add(laptop, "gone")
    assert client.push()["accepted"]
    client.pull()
    phone_client = _client(phone, url)
    phone_client.pull()
    gone = next(e["id"] for e in phone.list_entries(_folder(phone)) if e["name"] == "gone")
    phone.delete_entry(gone)
    assert phone_client.push()["conflicts"] == []

    # Honest server: nothing went back. The laptop still holds 'gone' as sent.
    result = client.full_resync(confirmed=True)
    assert "gone" not in _names(laptop)

    # Restored, it learns of the delete and sends 'gone' to nobody.
    restored = _restore_with_cli(laptop, Path(result["saved_to"]), monkeypatch)
    assert "gone" in _names(restored)
    again = _client(restored, url)
    assert not again.pull().get("rollback_warning")
    assert "gone" not in _names(restored)
    again.push()
    phone_client.pull()
    assert "gone" not in _names(phone)
    assert not _live_on_server(db, gone)

    # It kept what it knew of the server: one that goes back after the copy
    # was saved is noticed, and nothing is sent to it unasked.
    earlier = copy.deepcopy(db._storage)
    _add(restored, "later")
    assert again.push()["accepted"]
    again.pull()
    result = again.full_resync(confirmed=True)
    _restore(db, earlier)
    restored = _restore_with_cli(restored, Path(result["saved_to"]), monkeypatch)
    again = _client(restored, url)
    assert "Sync rollback detected" in (again.pull().get("rollback_warning") or "")
    assert "later" in _names(restored)
    restored.lock()
