"""R18-M7 (review f474fc4, deep case 2): after a reseed no push ends 'unknown target user' for good.

The server lost its database and a device of the admin reseeded it. An
envelope this device holds for an account the emptied server does not know
was refused 'unknown target user' on every push: one for a member the log
removed can never land (that account is never coming back), and one for a
current member waits for that member's own 'sezam server rejoin', while
'sezam status' said the next push sends it. The reseed never finished.
"""

from __future__ import annotations

from sezam.vault import pending_states, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_common import unsent_envelope_count
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def _unknown_target(result) -> list:
    return [c for c in result.get("conflicts") or [] if c.get("error") == "unknown target user"]


def _states(vault) -> dict:
    return {s.key: s for s in pending_states.pending_states(vault)}


def _reseeded(db, admin, client, url):
    _wipe(db)
    result = reseed_server(admin, url, PASSWORD)
    return result, _client(admin, url)


def test_a_removed_members_envelope_does_not_refuse_every_push_after_a_reseed(team, server):  # noqa: F811
    url, _ = server
    db, admin, client, bob, _ = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(client, bob)
    revocation.grant_member(admin, client, bob_id, _ops(admin), "read")
    client.push()
    revocation.revoke_member(admin, client, bob_id)
    client.push()

    result, client = _reseeded(db, admin, client, url)
    admin.create_entry(_ops(admin), "after", [{"key": "password", "value": "pw"}])
    again = client.push()

    assert not _unknown_target(result) and not _unknown_target(again), (result, again)
    assert pending_states.reseed_state(admin.db) is None  # the reseed finished
    assert "unpushed" not in _states(admin)


def test_a_current_members_envelope_waits_for_the_rejoin_and_says_so(team, server):  # noqa: F811
    url, _ = server
    db, admin, client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(client, bob)
    revocation.grant_member(admin, client, bob_id, _ops(admin), "read")
    client.push()
    _confirm_founder(admin, bob)
    bob_client.pull()

    result, client = _reseeded(db, admin, client, url)
    assert result["waiting_for_rejoin"] == [bob_id]
    admin.create_entry(_ops(admin), "after", [{"key": "password", "value": "pw"}])
    again = client.push()

    assert not _unknown_target(again), again
    states = _states(admin)
    assert "unpushed" not in states, states["unpushed"].summary
    waiting = states["envelopes_wait_for_rejoin"]
    assert bob_id in waiting.summary and "rejoin" in waiting.resolve
    assert waiting.drop and "revoke" in waiting.drop
    assert pending_states.reseed_state(admin.db) is None  # the reseed finished
    assert unsent_envelope_count(admin.db) == 1  # it stays queued: it goes after the rejoin

    rejoined = rejoin_server(bob, url, PASSWORD)
    assert rejoined["conflicts"] == []
    client.push()
    assert unsent_envelope_count(admin.db) == 0
    assert "envelopes_wait_for_rejoin" not in _states(admin)
