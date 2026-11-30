"""Review f474fc4 R18 (#512): one bad item does not hold up the whole sync.

The state machine's server_refuses_one_write rule, driven once on each
admin device: the server refuses one of two new entries in a push and takes
the other. The push does not raise, the accepted entry leaves the queue,
the refused one stays queued, and the settle (an honest server) sends it
with no other way out.
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as smm
from tests.test_sync_state_machine import TeamLogMachine, _Scripted as D, loopback_server  # noqa: F401


@pytest.mark.parametrize("device", ["A", "B"])
def test_one_refused_write_holds_up_nothing_else(loopback_server, monkeypatch, device):
    events: list[str] = []
    monkeypatch.setattr(smm, "coverage_event", events.append)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    m.invite_member(D(device="A"))
    m.pull(D(device="B"), None)
    folder = m._folders(device)[0]
    m.server_refuses_one_write(D(device=device, folder=folder))
    assert "one write refused, the rest of the push went out" in events, "\n".join(m.log[-12:])
    m.settle(D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()
