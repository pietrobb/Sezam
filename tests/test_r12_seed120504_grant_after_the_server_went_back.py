"""R12 reviewer seed 120504 (SecondAdminMachine, rerun on e2019e4): a grant
made after the server went back (restored from a backup) was reported done
while nothing was sent.

The grant's pull saw the server behind this device's checkpoint and marked
the rollback; the push that followed sends nothing until a full resync, and
the grant took that empty push as success. The full resync then took the
server's state (rule (b)): the envelope and its access.set went into the
saved file, and the member never got the folder, with no word to the admin.
The grant now refuses up front and names the full resync; after it, the same
grant goes out.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import revocation
from sezam.vault.sync_common import SERVER_ROLLBACK_META
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_team_log_desktop import _forget_server_cache, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def test_a_grant_after_the_server_went_back_shares_nothing_and_names_the_full_resync(team):  # noqa: F811
    db, admin, admin_client, bob, _ = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(admin_client, bob)
    ops = _ops(admin)
    backup = copy.deepcopy(db._storage)
    admin.create_node("Later")
    assert admin_client.push()["conflicts"] == []  # a commit the restore loses
    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))
    _forget_server_cache()

    with pytest.raises(RuntimeError, match="full-resync") as refused:
        revocation.grant_member(admin, admin_client, bob_id, ops, "read")
    assert "nothing was shared" in str(refused.value)
    assert admin.db.get_meta(SERVER_ROLLBACK_META) is not None
    assert not admin.db.fetchall("SELECT id FROM access_envelopes WHERE user_id = ?", (bob_id,))
    assert not admin_client.pending_team_grants()
    assert not _bob_envelopes_live(db, bob_id)

    # The way out the message names: the full resync, then the grant goes.
    admin_client.full_resync(confirmed=True)
    revocation.grant_member(admin, admin_client, bob_id, ops, "read")
    [envelope] = _bob_envelopes_live(db, bob_id)
    assert envelope["access_level"] == "read"
    assert admin_client.team_state().access[ops] == {bob_id: "read"}
