"""A small team, made the way a team is made today.

Somebody is alone on the server with a folder; the first invitation starts the
team's log, and the others come in one after the other. For tests that need a
team and are not about its beginning. (``tests/legacy_org.py`` makes one the
way an old server did, without a log; it goes with the move of such teams.)
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.models import new_ulid
from sezam.vault.sync_client import SyncClient
from tests.test_integration_client_server import (
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault,
)


def starts_the_log_alone(vault, url: str) -> SyncClient:
    """What the first invitation does first, for somebody who invites nobody."""
    client = _client(vault, url)
    client.found_team_log(new_ulid())
    return client


@pytest.fixture
def alone(server, tmp_path):
    """The admin before the team: her folder Ops with the item "vpn". A test
    that needs something from that time asks for ``alone`` before ``org``."""
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw"}])
    cli._server_connect_flow(server[0], admin, PASSWORD)
    yield admin, ops
    admin.lock()


@pytest.fixture
def org(alone, server, tmp_path, monkeypatch):
    """Bob writes in Ops and Carol reads it. Dan has an account and is in
    nobody's team yet."""
    url, db = server
    admin, ops = alone
    vaults, ids = {}, {}
    for name, level in (("bob", "write"), ("carol", "read")):
        ids[name], vaults[name] = _logged_member(url, tmp_path, admin, name, keep=True)
        _share_with_logged_member(url, admin, ids[name], ops, level)
    admin_client = _client(admin, url)
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    dan, invitation = _vault(tmp_path / "dan", "dan"), admin_client.create_invitation()
    cli._server_register_and_upload(
        url, dan, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
        genesis_hash=invitation.get("genesis_hash"))
    ids["dan"] = dan.db.get_meta("user_id")
    admin_client.approve_user(ids["dan"])
    yield db, admin, admin_client, vaults["bob"], _client(vaults["bob"], url), vaults["carol"], ids, ops, dan
    for vault in (*vaults.values(), dan):
        vault.lock()
