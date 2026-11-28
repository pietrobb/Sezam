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
    from server.app.routers import users
    from sezam.vault.sync_client import SyncClient

    async def older_server(cur, what):
        return None

    def older_client_invitation(self):
        if not self._token:
            self.authenticate()
        return self._request("POST", "/api/users/invite", auth=True)

    monkeypatch.setattr(users, "_require_team_log", older_server)
    monkeypatch.setattr(SyncClient, "create_invitation", older_client_invitation)


@pytest.fixture
def before_s6(monkeypatch):
    allow_members_without_log(monkeypatch)
