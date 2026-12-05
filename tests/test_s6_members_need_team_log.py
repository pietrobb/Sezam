"""ROOT_CAUSE_PLAN S6 (INV-1): no organisation of several accounts without a team log.

The log is founded at the latest when the first member is invited: the server
refuses an invitation and the approval of a pending account while it holds no
log, and the desktop founds the log of an admin alone before it invites.
"""

from __future__ import annotations

import pytest

from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user,
    _create_jwt,
    app_client,
    mock_db,
)
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_team_log_server import ADMIN, BOB, Team, _append, _auth, _row


@pytest.mark.asyncio
async def test_no_invitation_without_a_team_log(app_client, mock_db):  # noqa: F811
    _create_admin_user(mock_db._storage, ADMIN, "admin")  # the lone account
    resp = await app_client.post("/api/users/invite", headers=_auth(_create_jwt(ADMIN, "admin", True)))
    assert resp.status_code == 409, resp.text
    assert resp.json()["code"] == "team_log_required"
    assert not mock_db._storage.get("invitation_tokens")


@pytest.mark.asyncio
async def test_no_approval_without_a_team_log(app_client, mock_db, monkeypatch):  # noqa: F811
    from server.app import authority

    team = Team(mock_db)
    _row(mock_db, BOB)["status"] = "pending"
    # S6.3: next to a pending account and without a log nobody is the admin.
    resp = await app_client.patch(f"/api/users/{BOB}/approve", headers=_auth(team.token[ADMIN]))
    # R11-P1-9: the founder is told why (409 team_log_required).
    assert resp.status_code == 409 and resp.json()["code"] == "team_log_required", resp.text

    async def older_server_admin(cur, user_id):
        return True

    # The approval's own check, for a cache that still named the admin.
    monkeypatch.setattr(authority, "lone_account", older_server_admin)
    resp = await app_client.patch(f"/api/users/{BOB}/approve", headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 409, resp.text
    assert resp.json()["code"] == "team_log_required"
    assert _row(mock_db, BOB)["status"] == "pending"


@pytest.mark.asyncio
async def test_invitation_and_approval_once_the_log_is_founded(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    genesis = team.genesis()
    assert (await _append(app_client, team, ADMIN, genesis)).status_code == 200
    resp = await app_client.post("/api/users/invite", headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 200, resp.text
    _row(mock_db, BOB)["status"] = "pending"
    resp = await app_client.patch(f"/api/users/{BOB}/approve", headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 200, resp.text
    assert _row(mock_db, BOB)["status"] == "active"


def test_the_desktop_founds_the_log_of_an_admin_alone_before_it_invites(server, tmp_path):  # noqa: F811
    from sezam import cli

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    assert client.team_state() is None
    invitation = client.create_invitation()
    state = client.team_state()
    assert state is not None and list(state.members) == [admin.db.get_meta("user_id")]
    assert invitation["genesis_hash"] == state.genesis_hash
    admin.lock()


def test_the_desktop_does_not_found_a_log_over_other_accounts(server, tmp_path, monkeypatch):  # noqa: F811
    """An organisation that already has members goes through 'sezam team-log
    init', where their fingerprints are confirmed; an invitation founds nothing."""
    from sezam import cli
    from sezam.vault.sync_client import SyncClient

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    monkeypatch.setattr(SyncClient, "list_users", lambda self: [
        {"id": self._user_id, "status": "active"}, {"id": "01JM00000000000000000OTHER", "status": "active"},
    ])
    with pytest.raises(RuntimeError, match="team-log init"):
        client.create_invitation()
    assert client.team_state() is None
    admin.lock()


def test_no_share_without_a_team_log(server, tmp_path, monkeypatch):  # noqa: F811
    """S6.2: a grant is an access.set in the team log. Without a log (an
    organisation of an older server) nothing is sealed and nothing goes out;
    before, the bare envelope went to the server and a later log had to adopt
    or withdraw it (log_pre_log_grants)."""
    from sezam import cli
    from sezam.vault.revocation import grant_member
    from sezam.vault.sync_client import SyncClient

    from tests.legacy_org import allow_members_without_log
    from tests.test_revoke_unseen_grant_sm23 import invite_bob

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    allow_members_without_log(monkeypatch)  # an organisation of an older server
    bob_id = invite_bob(url, client, tmp_path, monkeypatch)
    assert client.team_state() is None
    folder = admin.create_node("Ops")
    pushes = []
    monkeypatch.setattr(SyncClient, "push", lambda self: pushes.append(1) or {"conflicts": []})
    before = admin.db.fetchone("SELECT COUNT(*) AS n FROM access_envelopes")["n"]
    with pytest.raises(RuntimeError, match="team-log init"):
        grant_member(admin, client, bob_id, folder, confirm_fingerprint=lambda fp: True)
    assert admin.db.fetchone("SELECT COUNT(*) AS n FROM access_envelopes")["n"] == before
    assert pushes == []
    admin.lock()


def test_a_member_who_pastes_the_invitation_link_pins_its_genesis(server, tmp_path, monkeypatch):  # noqa: F811
    """INV-9: the member's first pull must meet the founder the admin named
    in the link (#g=), on the desktop as on the web and the phone; the pin
    goes up in the account envelope, so the member's next device has it."""
    from urllib.parse import quote

    from sezam import cli
    from sezam.vault.team_log_local import CONFIRMED_GENESIS_META

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    issued = _client(admin, url).create_invitation()
    link = f"{url}/?invite={quote(issued['invitation_token'], safe='')}#g={issued['genesis_hash']}"
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    bob = _vault(tmp_path / "bob", "bob")
    cli._server_register_and_upload(url, bob, PASSWORD, is_bootstrap=False, invitation_token=link)
    assert bob.db.get_meta(CONFIRMED_GENESIS_META) == issued["genesis_hash"]
    assert bob.keypair.confirmed_genesis == issued["genesis_hash"]
    admin.lock()
    bob.lock()


def test_pin_invited_genesis_pins_only_a_named_genesis(tmp_path):
    from sezam.vault.onboarding import pin_invited_genesis
    from sezam.vault.team_log_local import CONFIRMED_GENESIS_META

    vault = _vault(tmp_path / "bob", "bob")
    pin_invited_genesis(vault, None)  # a bare token names none
    assert vault.db.get_meta(CONFIRMED_GENESIS_META) is None
    pin_invited_genesis(vault, "cd" * 32)
    assert vault.db.get_meta(CONFIRMED_GENESIS_META) == "cd" * 32
    assert vault.keypair.confirmed_genesis == "cd" * 32
    vault.lock()


@pytest.mark.parametrize("text, expected", [
    ("tok123", ("tok123", None)),
    ("  https://s.example/?invite=a%2Bb#g=" + "ab" * 32 + " ", ("a+b", "ab" * 32)),
    ("https://s.example/?invite=tok", ("tok", None)),
])
def test_parse_invitation(text, expected):
    from sezam.vault.onboarding import parse_invitation

    assert parse_invitation(text) == expected


@pytest.mark.parametrize("text", [
    "https://s.example/?x=1", "https://s.example/?invite=a&invite=b", "https://s.example/?invite=t#g=zz",
    "https://s.example/?invite=t#g=" + "a" * 64 + "&g=" + "b" * 64,
])
def test_a_broken_invitation_link_is_refused(text):
    from sezam.vault.onboarding import parse_invitation

    with pytest.raises(ValueError):
        parse_invitation(text)
