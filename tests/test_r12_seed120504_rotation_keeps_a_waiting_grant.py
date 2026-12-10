"""R12 reviewer seed 120504 (TeamLogMachine, rerun on fd932f1): an identity
rotation dropped a grant still waiting for its push, and the member never got
the folder.

In the seed, C (a device of the admin's account) shared a team folder (one
the log holds, with nobody's access on it) while its
key epoch was stale: the grant said 'it goes with the next push'. C then
rotated the account's identity. The rotation reissues the folder keys to the
recipients the team log names and withdraws the old envelopes; the waiting
grant was no recipient of the log yet, so its envelope was withdrawn and none
was sealed again, while its access.set stayed queued. A grant waiting for its
log records stays a grant: it is sealed again with the new key and goes out
with its access.set.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_sync_state_machine import _fail_once
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def test_a_grant_waiting_for_its_push_survives_an_identity_rotation(team, server):  # noqa: F811
    db, admin, admin_client, bob, _ = team
    url, _ = server
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(admin_client, bob)
    ops = _ops(admin)
    # As in the seed, the folder is in the log already, shared with nobody.
    dek_id = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (ops,))["dek_id"]
    admin_client.append_team_log([("folder.key", {"folder": ops, "dek_id": dek_id, "prev_dek_id": None})])
    assert ops in admin_client.team_state().folders

    _fail_once(admin_client, "POST", "/api/sync", "before")
    with pytest.raises(RuntimeError, match="goes with the next push"):
        revocation.grant_member(admin, admin_client, bob_id, ops, "write")
    assert admin_client.pending_team_grants()

    admin_client.prepare_key_change()
    admin.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    client = _client(admin, url)
    [waiting] = client.pending_team_grants()
    assert admin.db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (waiting,)), (
        "the rotation dropped the waiting grant's envelope")

    assert client.push()["conflicts"] == []
    assert not client.pending_team_grants()
    [envelope] = _bob_envelopes_live(db, bob_id)
    assert envelope["access_level"] == "write"
    assert client.team_state().access[ops] == {bob_id: "write"}
