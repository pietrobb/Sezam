"""Review 4acfdde R11 (medium): the only admin of an organisation without a
team log, whose password change the server refuses (no old password: a reset
with the printed shares after the server lost the recovery registration).

'sezam status' and the refused push sent that admin to another admin's
'sezam allow-key-reset' - there is no other admin. An admin alone on the server
now starts the team log inside the reset: it names the vault's recovery key,
and the server takes the reset signed by it. An organisation an older server
made (other accounts, no log) is told to start the log first; the shares and
the password of before go on opening the vault.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli, teamlog
from sezam.vault.crud import Vault
from sezam.vault.key_change import NotChanged
from sezam.vault.org_recovery_server import registration_issue, reset_with_shares
from sezam.vault.pending_states import key_reset_way_out
from sezam.vault.team_migration import found_team_log
from tests.test_grant_folder_access import team as shared_team  # noqa: F401  (fixture)
from tests.key_changes import print_shares
from tests.legacy_org import allow_members_without_log
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_lone_admin_org_recovery import _recover
from tests.test_rollback_commit_token_sm7 import _restore


@pytest.fixture
def older_server():
    """ROOT_CAUSE_PLAN S6; ``undo()``: it is upgraded to today's."""
    with pytest.MonkeyPatch.context() as older:
        allow_members_without_log(older)
        yield older


@pytest.fixture
def team(older_server, shared_team):  # noqa: F811
    """An organisation of two an older server made without a team log."""
    _url, _db, _admin, admin_client, bob_id, _folders = shared_team
    admin_client.approve_user(bob_id)
    return shared_team


RECOVERED = "recovered-r11-lone!"


def _the_server_lost_the_registration(db, admin):
    backup = copy.deepcopy(db._storage)
    shares = print_shares(admin, PASSWORD)
    admin.lock()
    _restore(db, backup)  # from before the registration
    assert not db._storage.get("org_recovery_blobs")
    return shares


def test_an_admin_alone_on_the_server_resets_without_a_log(server, tmp_path):  # noqa: F811
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    folder = admin.create_node("Servers")
    admin.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    shares = _the_server_lost_the_registration(db, admin)
    recovered = Vault(tmp_path / "admin")
    reset_with_shares(recovered, shares[:2], RECOVERED, take_server_state=True)
    recovered.lock()
    recovered.unlock(RECOVERED)
    try:
        client = _client(recovered, url)
        assert client.push()["conflicts"] == []
        assert teamlog.recovery_key(client.team_state(), client._user_id) == recovered.db.get_meta("org_recovery_signing_pk")
        assert _recover(recovered, url, RECOVERED)["user_id"] == client._user_id
        assert registration_issue(recovered) is None  # the shares work there again
    finally:
        recovered.lock()


def test_an_older_organisation_without_a_log_changes_nothing_and_says_what_is_needed(  # noqa: F811
    team, older_server, tmp_path,
):
    url, db, admin, admin_client, bob_id, folders = team
    admin_id = admin.db.get_meta("user_id")
    shares = _the_server_lost_the_registration(db, admin)
    older_server.undo()
    recovered = Vault(tmp_path / "admin")
    with pytest.raises(NotChanged, match="has no team log") as refused:
        reset_with_shares(recovered, shares[:2], RECOVERED, take_server_state=True)
    assert "sezam team-log init" in str(refused.value) and "Nothing was changed" in str(refused.value)
    assert db._storage.get("team_log") in (None, [])
    recovered.unlock(PASSWORD)
    recovered.lock()

    # The shares open the vault here; once its admin started the log, they work there.
    secret = recovered.open_with_shares(shares[:2])
    secret[:] = bytes(len(secret))
    client = _client(recovered, url)
    found_team_log(recovered, client, lambda user_id, fingerprint: True)
    assert client.push()["conflicts"] == []
    recovered.lock()
    reset_with_shares(recovered, shares[:2], RECOVERED)
    try:
        assert _recover(recovered, url, RECOVERED)["user_id"] == admin_id
    finally:
        recovered.lock()


def test_without_a_recovery_key_the_way_out_is_the_server_password(team):  # noqa: F811
    url, db, admin, admin_client, bob_id, folders = team
    way_out = key_reset_way_out(admin.db, admin.db.get_meta("user_id"))
    assert "only admin" in way_out and "only the password the server has works" in way_out, way_out
    assert "team-log init" not in way_out
