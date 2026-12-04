"""R18-M4 (review f474fc4): the network fails after the local key change.

'sezam change-password' and 'sezam rotate-identity' change the keys locally,
then push. A push the network broke (URLError, an OSError) escaped the
'except RuntimeError' meant for it: the command ended in an error as if
nothing had changed, though the change was made and kept, and
rotate-identity never printed the new fingerprint the members need. Both now
say the change holds locally and the next push sends it; the next push does.
"""

from __future__ import annotations

import urllib.error

from click.testing import CliRunner

from sezam import cli
from sezam.vault.sync_client import SyncClient
from tests.test_grant_folder_access import team  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_review_web import pytestmark  # noqa: F401

NEW_PASSWORD = "r18-m4-new-password!"


def _offline_push(monkeypatch):
    def push(self, *a, **k):
        raise urllib.error.URLError(ConnectionRefusedError(10061, "No connection could be made"))

    monkeypatch.setattr(SyncClient, "push", push)


def _invoke(vault, monkeypatch, command: str):
    monkeypatch.setattr(cli, "_open_vault", lambda: vault)
    monkeypatch.setattr(cli, "_get_password", lambda *a, **k: PASSWORD)
    monkeypatch.setattr(cli, "_get_new_password", lambda *a, **k: NEW_PASSWORD)
    monkeypatch.setattr(vault, "lock", lambda: None)
    return CliRunner().invoke(cli.main, [command])


def _sent_by_next_push(vault, url):
    client = _client(vault, url)
    assert client.has_pending_key_change()
    assert client.push()["conflicts"] == []
    assert not client.has_pending_key_change()


def test_change_password_offline_after_the_local_change(team, monkeypatch):  # noqa: F811
    url, _db, admin, _admin_client, _bob_id, _folders = team
    with monkeypatch.context() as m:
        _offline_push(m)
        result = _invoke(admin, m, "change-password")
    assert result.exit_code == 0, result.output
    assert "Master password changed" in result.output
    assert "next 'sezam push'" in result.output, result.output
    _sent_by_next_push(admin, url)


def test_rotate_identity_offline_shows_the_new_fingerprint(team, monkeypatch):  # noqa: F811
    url, _db, admin, _admin_client, _bob_id, _folders = team
    with monkeypatch.context() as m:
        _offline_push(m)
        result = _invoke(admin, m, "rotate-identity")
    assert result.exit_code == 0, result.output
    assert f"New fingerprint: {admin.keypair.fingerprint}" in result.output, result.output
    assert "next 'sezam push'" in result.output, result.output
    _sent_by_next_push(admin, url)
