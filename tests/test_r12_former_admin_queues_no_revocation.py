"""R12 seed 120506 (SecondAdminMachine @73, @74 at 300 examples on 073e63b):
'member m7's desktop keeps waiting: 1 removed member(s) wait for their
folders to be re-keyed'.

A hands the admin role to m7, m7 to m6, m6 back to A; m7 sealed m6's
envelopes while it held the role. The server is lost and A reseeds it, the
members rejoin, then B revokes m6. m7's pull found its own envelopes of the
removed m6 on a key the log had replaced and queued m6 for withdrawal
(withdraw_from_removed_members). m7 is a member now: the queued re-key never
runs on it, and its sync waited for good. A former admin's envelopes are the
current admin's to re-key (queue_revoked_holders); only an admin queues.

Red on c84a77a: the settle ends with m7's desktop waiting.

Since R12-TL2 (1f368f8) m7's rejoin takes the server's state over its own
envelopes, so this path no longer leaves m7 holding m6's and mutant SA73
survived (manual run 48687804982). The second test puts m7's envelopes of m6
back after the revocation and pulls: what the guard decides on directly.
"""

from __future__ import annotations

import sys

import pytest

from sezam import teamlog
from sezam.vault import pending_states
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


def test_a_former_admin_does_not_wait_on_a_revocation_it_cannot_run(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        ids = {m.name: u for u, m in machine.members.items()}
        m6, m7 = ids["m6"], ids["m7"]
        _invariants(machine)
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=m7, device="A", **{"next admin": m6}), chain=True, unsent=False)
        assert "m7: hands the admin role to m6" in machine.log, machine._trace()
        _invariants(machine)
        machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
        assert "m7: server rejoin" in "\n".join(machine.log), machine._trace()
        _invariants(machine)
        machine.revoke(_Scripted(device="B", member=m6), None)
        assert m6 in machine.revoked, machine._trace()
        _invariants(machine)
        # The settle syncs m7 and asserts no desktop keeps waiting; the
        # current admin withdraws what m6 still holds (no live envelope of a
        # revoked member).
        machine._settle(lambda _obj: "server")
        assert pending_states.revocation_queue(machine.members[m7].vault.db) == [], machine._trace()
    finally:
        machine.teardown()


def test_a_former_admin_holding_a_removed_members_envelopes_queues_nothing(loopback_server):  # noqa: F811
    """m7 sealed m6's envelopes as admin; after B revoked m6 they are still on
    m7 (put back here) on keys no folder uses. m7 is a member: its pull
    queues no withdrawal (SA73 queues m6 and m7 waits)."""
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        ids = {m.name: u for u, m in machine.members.items()}
        m6, m7 = ids["m6"], ids["m7"]
        _invariants(machine)
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=m7, device="A", **{"next admin": m6}), chain=True, unsent=False)
        db = machine.members[m7].vault.db
        sealed = [dict(r) for r in db.fetchall(
            "SELECT * FROM access_envelopes WHERE user_id = ? AND created_by = ?", (m6, m7))]
        assert sealed, machine._trace()
        machine.revoke(_Scripted(device="B", member=m6), None)
        machine._settle(lambda _obj: "server")
        for row in sealed:
            if not db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (row["id"],)):
                db.execute(f"INSERT INTO access_envelopes ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                           tuple(row.values()))
        client = machine._new_client(machine.members[m7].vault)
        team = client.team_state()
        assert not teamlog.is_admin(team, m7) and not team.members[m6].active
        client.pull()
        queue = pending_states.revocation_queue(db)
        # Out again before the teardown's settle: the log no longer lets m7 hold them.
        db.execute(f"DELETE FROM access_envelopes WHERE id IN ({', '.join('?' * len(sealed))})",
                   tuple(r["id"] for r in sealed))
        assert queue == [], machine._trace()
    finally:
        machine.teardown()
