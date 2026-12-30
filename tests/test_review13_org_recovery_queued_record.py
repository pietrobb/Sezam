"""Review c78fd19 R13-10, capability run 378: the log's org.recovery record.

A desktop setup queued the record naming its key in the team log and the next
push sent it. When the admin set the shares up again on the web page before
that push, the record reached the log after the page's blob and the server
ranked the desktop's older key as the current one: the page's shares stopped
working. The record goes with the setup in one request now (step 3.1); only a
log founded after the setup still names it later, and the server refuses that
record when it holds a newer recovery.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault.key_rotation import org_recovery_signing_key
from sezam.vault.team_log_local import queued_changes
from tests.key_changes import print_shares
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review11_org_recovery_current import _recovers, _store
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)


def _queued_keys(vault) -> list[str]:
    return [data["recovery_pk"] for kind, data in queued_changes(vault.db) if kind == "org.recovery"]


def _logged(client, *pks: str) -> list[str]:
    """Which of ``pks`` the log's records name, in log order."""
    records = client._request("GET", "/api/team-log", auth=True)["records"]
    return [pk for record in records for pk in pks if pk in record["body"]]


@pytest.mark.parametrize("web_anchor", [False, True])
def test_a_desktop_setup_does_not_replace_the_newer_web_setup(team, server, web_anchor):  # noqa: F811
    _, admin, admin_client, bob, _ = team
    _found_with_bob(admin_client, bob)
    admin_client.pull()
    admin_id = admin.db.get_meta("user_id")

    print_shares(admin, PASSWORD)
    desktop_pk = admin.db.get_meta("org_recovery_signing_pk")
    assert _logged(admin_client, desktop_pk) == [desktop_pk]  # with the setup itself
    assert _queued_keys(admin) == []

    web = _store(admin, admin_client, anchor=web_anchor, replace=True)
    web_pk = bytes(org_recovery_signing_key(web).verify_key).hex()
    for _ in range(2):
        admin_client.push()
        status = admin_client._request("GET", "/api/org-recovery/status", auth=True)
        assert status["recovery_signing_pk"] == web_pk
        assert _recovers(admin_client, web) == admin_id
        assert _queued_keys(admin) == []
    assert _logged(admin_client, desktop_pk, web_pk) == [desktop_pk, *([web_pk] if web_anchor else [])]


@pytest.fixture
def alone(server, tmp_path):  # noqa: F811
    """An admin with nobody else and so, until his first invitation, no log."""
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    assert client.team_state() is None
    yield admin, client
    admin.lock()


def test_a_log_founded_after_the_setup_names_it(alone):
    admin, client = alone
    print_shares(admin, PASSWORD)
    desktop_pk = admin.db.get_meta("org_recovery_signing_pk")
    client.create_invitation()
    client.push()
    assert _logged(client, desktop_pk) == [desktop_pk]
    assert _queued_keys(admin) == []
    status = client._request("GET", "/api/org-recovery/status", auth=True)
    assert status["recovery_signing_pk"] == desktop_pk


def test_the_server_refuses_the_record_of_an_older_setup(alone):
    """Operator 2026-11-20: the server refuses an org.recovery record naming
    another key than the admin's stored blob, and the desktop stops sending it."""
    admin, client = alone
    print_shares(admin, PASSWORD)
    desktop_pk = admin.db.get_meta("org_recovery_signing_pk")
    web = _store(admin, client, anchor=False, replace=True)
    web_pk = bytes(org_recovery_signing_key(web).verify_key).hex()
    client.create_invitation()

    for _ in range(2):
        client.push()
        assert _logged(client, desktop_pk) == []  # before: logged, the current one
        status = client._request("GET", "/api/org-recovery/status", auth=True)
        assert status["recovery_signing_pk"] == web_pk
        assert _recovers(client, web) == admin.db.get_meta("user_id")
        assert _queued_keys(admin) == [] and not client.set_aside_team_changes()
    assert admin.db.get_meta("org_recovery_signing_pk") == desktop_pk  # kept, not sent (#428)
