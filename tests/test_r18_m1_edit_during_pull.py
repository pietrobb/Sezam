"""R18-M1 (review f474fc4): an edit made while a pull is out is a conflict, never stuck silently.

The pull's requests let other processes of the vault write (R16-M3). An
entry edited here while the pull fetched another device's newer version of
it must end in sync_conflicts (shown, resolvable), not stay queued forever
with nothing telling the user. The edit is made between the fetch and the
apply, the state another process's write during the fetch leaves.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PASSWORD
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


@pytest.mark.parametrize("where", ["this process", "another process"])
def test_an_edit_made_while_the_pull_is_out_is_a_conflict(team, monkeypatch, where):
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    ops = _ops(admin)
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "write")
    _confirm_founder(admin, bob)
    bob_client.pull()
    entry = bob.create_entry(ops, "x", [{"key": "password", "value": "1"}])  # bob's: he may edit it
    bob_client.push()
    client.pull()
    admin.update_entry(entry, name="admin-edit")
    client.push()

    fetch = bob_client._fetch_pull_pages

    def fetch_then_edit(*args, **kwargs):
        reply = fetch(*args, **kwargs)
        if where == "this process":
            bob.update_entry(entry, name="bob-edit")
        else:  # e.g. `sezam edit` while the GUI pulls: its own connection
            other = Vault(bob.path)
            other.unlock(PASSWORD)
            other.update_entry(entry, name="bob-edit")
            other.lock()
        return reply

    monkeypatch.setattr(bob_client, "_fetch_pull_pages", fetch_then_edit)
    pulled = bob_client.pull()
    monkeypatch.setattr(bob_client, "_fetch_pull_pages", fetch)

    assert [c["id"] for c in pulled["conflicts"]] == [entry]
    assert bob.read_entry(entry)["name"] == "bob-edit"  # kept until the user chooses
    assert [c["id"] for c in bob_client.pull()["conflicts"]] == [entry]  # still shown
    bob_client.resolve_conflict(entry, "local")
    assert entry in {a["id"] for a in bob_client.push()["accepted"]}
    client.pull()
    assert admin.read_entry(entry)["name"] == "bob-edit"

