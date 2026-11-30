"""R18-L9 (review f474fc4, deep case 7): the admin invites after the server
lost its team log.

With other accounts and no log the server takes nobody as the admin (S6,
INV-1), so 'sezam invite' got a raw 403 "Admin required" until some sync put
the log back. The admin's device holds the log: it puts it back first
(INV-7), then invites under it.
"""

from __future__ import annotations

from tests.test_integration_client_server import server  # noqa: F401
from tests.test_team_log_desktop import _forget_server_cache, _found_with_bob, team  # noqa: F401


def test_the_admin_invites_after_the_server_lost_the_log(team):  # noqa: F811
    db, admin, admin_client, bob, _bob_client = team
    _found_with_bob(admin_client, bob)
    held = admin_client.team_state()
    db._storage["team_log"] = []
    _forget_server_cache()

    invitation = admin_client.create_invitation()

    assert invitation["invitation_token"]
    assert invitation["genesis_hash"] == held.genesis_hash
    assert [r["hash"] for r in sorted(db._storage["team_log"], key=lambda r: r["seq"])] == [
        row["hash"] for row in admin.db.fetchall("SELECT hash FROM team_log ORDER BY seq")]
