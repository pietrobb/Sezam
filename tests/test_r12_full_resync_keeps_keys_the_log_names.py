"""R12 seed 120506 (SecondAdminMachine @74): a full resync after the server
lost its data must not drop this account's folder key the team log names
current, nor the copies and envelopes sealed with it.

A's re-key after the admin role came back landed; the server lost its data
and B reseeded it without that key. A's full resync pruned the key: no device
held the folder's current key, so the folder was gone and every later re-key
of it (B revoking m6) waited for good.
"""
import sys

import pytest

from sezam import teamlog
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


def test_full_resync_keeps_the_folder_key_the_log_names(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        ids = {m.name: u for u, m in machine.members.items()}
        m6, m7 = ids["m6"], ids["m7"]
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=m7, device="A", **{"next admin": m6}), chain=True, unsent=False)
        _invariants(machine)
        machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="B"))
        _invariants(machine)
        state = teamlog.replay(machine._server_log())
        for folder in state.folders:
            key = teamlog.current_key(state, folder)
            holders = [
                d for d, dev in machine.devices.items()
                if dev.vault.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,))
            ]
            assert holders, f"no device holds {folder}'s current key {key}\n" + machine._trace()
        machine.revoke(_Scripted(device="B", member=m6), None)
        _invariants(machine)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()
