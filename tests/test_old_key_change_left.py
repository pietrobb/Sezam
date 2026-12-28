"""A change an older Sezam version began and did not finish (PLAN.md, stop lines).

The older desktop stored a change of the password, the keys or the recovery
shares first and sent it with the next push. A device updated in between holds
the new password while the server has the old one. The new version cannot send
that change and must not guess: it changes nothing, says "finish this with the
old version first", and the vault opens and reads as before.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.vault import org_recovery_server, oplock, outbox, pending_states
from sezam.vault.crud import Vault
from sezam.vault.pending_states import OldChangeUnfinished
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _vault,
    server,
)

NEW = "integration-new-pw!"
SAYS = "finish this with the old version first"


def _older_version_began(vault: Vault, how: str) -> None:
    """The rows the older version kept until its push landed."""
    with oplock.exclusive(vault.db.path):
        if how == "epoch":  # the journal itself lost, the epoch above the server's
            vault.db.set_meta("key_epoch", "1")
            return
        if how == "rotation batch":
            pending_states.set_rekey_batch(vault.db, {"identity_rotation": True, "object_ids": []})
            return
        vault.db.execute(
            "INSERT INTO outbox (kind, object_id, body, state) VALUES (?, ?, ?, 'queued')",
            ("key_change", outbox.ONE, json.dumps({"epoch": 1, "current_auth_proof": "00"})))


@pytest.fixture
def laptop(server, tmp_path):  # noqa: F811
    url, _db = server
    vault = _vault(tmp_path / "laptop", "admin")
    folder = vault.create_node("Servers")
    vault.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, vault, PASSWORD)
    yield vault
    if vault.is_unlocked:
        vault.lock()


def _rows(vault: Vault) -> list:
    return [
        [tuple(r) for r in vault.db.fetchall(f"SELECT * FROM {table} ORDER BY 1, 2")]
        for table in ("vault_meta", "outbox", "deks", "nodes", "entries")
    ]


@pytest.mark.parametrize("how", ["journal", "epoch", "rotation batch"])
def test_the_new_version_changes_nothing_and_says_so(laptop, server, tmp_path, how):  # noqa: F811
    url, db = server
    _older_version_began(laptop, how)
    before, on_server = _rows(laptop), repr(db._storage["users"]) + repr(db._storage["vault_objects"])
    client = _client(laptop, url)
    for refused in (
        client.pull, client.push, lambda: client.full_resync(confirmed=True),
        lambda: change_keys(laptop, PASSWORD, NEW),
        lambda: change_keys(laptop, PASSWORD, PASSWORD, rotate_identity=True),
        lambda: org_recovery_server.setup_and_register(laptop, PASSWORD, 2, 3),
    ):
        with pytest.raises(OldChangeUnfinished, match=SAYS):
            refused()
    assert _rows(laptop) == before
    assert repr(db._storage["users"]) + repr(db._storage["vault_objects"]) == on_server
    [state] = [s for s in pending_states.pending_states(laptop) if s.key == "old_change"]
    assert SAYS in state.summary and "old version" in state.resolve
    laptop.lock()
    laptop.unlock(PASSWORD)
    assert _entry_value(laptop, "Servers", "db01", "password") == "s3cret"


def test_the_command_line_says_it_too(laptop, tmp_path, monkeypatch):
    _older_version_began(laptop, "journal")
    laptop.lock()
    monkeypatch.setenv("SEZAM_VAULT", str(tmp_path / "laptop"))
    monkeypatch.setattr(cli, "_load_session", lambda: None)
    for args, lines in ((["push"], [PASSWORD]), (["pull"], [PASSWORD]), (["change-password"], [PASSWORD, NEW, NEW])):
        result = CliRunner().invoke(cli.main, args, input="".join(f"{line}\n" for line in lines))
        assert result.exit_code != 0 and SAYS in result.output, result.output
    held = Vault(tmp_path / "laptop")
    held.unlock(PASSWORD)
    held.lock()


def test_a_vault_that_had_no_server_then_is_not_stopped(server, tmp_path):  # noqa: F811
    """Without a server the older version kept the same rows and nobody waited
    for them: the account starts with the keys the vault has when it connects."""
    url, _db = server
    vault = _vault(tmp_path / "alone", "admin")
    folder = vault.create_node("Servers")
    vault.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    _older_version_began(vault, "journal")
    _older_version_began(vault, "epoch")
    change_keys(vault, PASSWORD, NEW)
    cli._server_connect_flow(url, vault, NEW)
    assert vault.db.get_meta("key_epoch") == "0"
    assert not pending_states.old_change_unfinished(vault.db)
    assert _client(vault, url).push()["conflicts"] == []
    fresh = _vault(tmp_path / "fresh", "admin")
    cli._server_connect_flow(url, fresh, NEW)
    assert _entry_value(fresh, "Servers", "db01", "password") == "s3cret"
    fresh.lock()
    vault.lock()
