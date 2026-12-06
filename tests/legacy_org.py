"""An organisation made before ROOT_CAUSE_PLAN S6 (review c02cc47, INV-9).

Older servers invited and approved members without a team log, so upgraded
servers hold organisations of several accounts and folders shared the old
way: the data 'sezam team-log init' migrates. Today's server refuses to make
one (409 team_log_required) and today's desktop founds the log before its
first invitation; this fixture stands in for the older server and client.
"""

from __future__ import annotations

import pytest


def allow_members_without_log(monkeypatch) -> None:
    """The older server also took its cache's admin as the admin next to other
    accounts (S6.3 today: only the lone account's, authority.lone_account)."""
    from server.app import authority, team_log
    from server.app.routers import users
    from sezam.vault.sync_client import SyncClient

    async def older_server(cur, what):
        return None

    async def older_admin(cur, user_id):
        return True

    monkeypatch.setattr(authority, "lone_account", older_admin)
    # It also took another account's envelope without a log (review 12 of
    # d70aba5, part 3: today's server refuses it), the shares founding adopts.
    monkeypatch.setattr(team_log, "ANOTHER_ACCOUNT_NEEDS_ACCESS_SET", None)

    def older_client_invitation(self):
        if not self._token:
            self.authenticate()
        return self._request("POST", "/api/users/invite", auth=True)

    monkeypatch.setattr(users, "_require_team_log", older_server)
    monkeypatch.setattr(SyncClient, "create_invitation", older_client_invitation)


def legacy_grant(vault, client, user_id: str, node_id: str, access_level: str = "read") -> str:
    """A share an older desktop made without a team log (S6.2 removed that
    path from grant_member): the bare envelope, pushed alone."""
    from sezam.vault.sync_common import confirm_member_keys

    encryption_pk = client.verified_encryption_pk(user_id)
    fingerprint = vault.db.fetchone("SELECT fingerprint FROM known_keys WHERE user_id = ?", (user_id,))["fingerprint"]
    confirm_member_keys(vault.db, {user_id: fingerprint})
    with vault.db.transaction(immediate=True):
        envelope_id = vault.grant_folder_access(node_id, user_id, encryption_pk, access_level)
    client.push()
    return envelope_id


@pytest.fixture
def before_s6(monkeypatch):
    allow_members_without_log(monkeypatch)
