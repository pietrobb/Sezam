"""R18-M4 (review f474fc4): the network is gone while the keys change.

'sezam change-password' and 'sezam rotate-identity' changed the keys here and
then ended in an error as if nothing had changed. Since step 3.1 the server
has the change first: offline nothing is changed, both say so, and the
password and the keys of before go on working (SPEC section 2).
"""

from __future__ import annotations

import copy
import urllib.error

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.vault.sync_client import SyncClient
from tests.test_grant_folder_access import team  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_review_web import pytestmark  # noqa: F401

NEW_PASSWORD = "r18-m4-new-password!"


def _offline(monkeypatch):
    def request(self, *a, **k):
        raise urllib.error.URLError(ConnectionRefusedError(10061, "No connection could be made"))

    monkeypatch.setattr(SyncClient, "_request", request)


def _invoke(vault, monkeypatch, command: str):
    monkeypatch.setattr(cli, "_open_vault", lambda: vault)
    monkeypatch.setattr(cli, "_get_password", lambda *a, **k: PASSWORD)
    monkeypatch.setattr(cli, "_get_new_password", lambda *a, **k: NEW_PASSWORD)
    return CliRunner().invoke(cli.main, [command])


@pytest.mark.parametrize("command", ["change-password", "rotate-identity"])
def test_offline_nothing_is_changed_and_the_command_says_so(team, monkeypatch, command):  # noqa: F811
    url, db, admin, _admin_client, _bob_id, _folders = team
    before = admin.keypair.fingerprint
    server_before = copy.deepcopy(db._storage["users"])
    with monkeypatch.context() as m:
        _offline(m)
        result = _invoke(admin, m, command)
    assert result.exit_code == 1, result.output
    assert "You are offline. Nothing was changed; the current password stays." in result.output, result.output
    assert "New fingerprint" not in result.output and "password changed" not in result.output
    admin.lock()
    with pytest.raises(ValueError):
        admin.unlock(NEW_PASSWORD)
    admin.unlock(PASSWORD)
    assert admin.keypair.fingerprint == before
    client = _client(admin, url)
    client.pull()
    assert client.push()["conflicts"] == []
    assert db._storage["users"] == server_before
