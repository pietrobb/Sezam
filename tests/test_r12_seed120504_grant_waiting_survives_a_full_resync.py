"""R12 reviewer seed 120504 (SecondAdminMachine, rerun on fd932f1): a grant
reported as going with the next push was lost by the full resync that came
before that push - with no server rollback anywhere.

In the seed, B shared a folder while A's password change had left B's key
epoch stale: the push refused, the grant said 'it goes with the next push',
and the push needed the full resync. The resync took the server's state
(rule (b)) and put the envelope and its access.set only in its saved file;
the member never got the folder. The same holds for any grant waiting when
a full resync runs (here: the push did not get out). A grant is the admin's
decision, not a copy to win over: it stays queued and goes with the next push.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_sync_state_machine import _fail_once
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def test_a_grant_waiting_for_its_push_goes_out_after_a_full_resync(team):  # noqa: F811
    db, admin, admin_client, bob, _ = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(admin_client, bob)
    ops = _ops(admin)

    _fail_once(admin_client, "POST", "/api/sync", "before")
    with pytest.raises(RuntimeError, match="goes with the next push"):
        revocation.grant_member(admin, admin_client, bob_id, ops, "read")
    assert admin_client.pending_team_grants()
    assert not _bob_envelopes_live(db, bob_id)

    admin_client.full_resync(confirmed=True)
    assert admin_client.pending_team_grants(), "the full resync dropped the waiting grant"
    assert admin_client.push()["conflicts"] == []
    [envelope] = _bob_envelopes_live(db, bob_id)
    assert envelope["access_level"] == "read"
    assert admin_client.team_state().access[ops] == {bob_id: "read"}
