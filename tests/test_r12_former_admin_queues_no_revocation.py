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
"""

from __future__ import annotations

import sys

import pytest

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
