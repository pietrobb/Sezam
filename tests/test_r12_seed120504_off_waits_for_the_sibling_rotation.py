"""R12 reviewer seed 120504 (TeamLogMachine, rerun on e2019e4): the oracle of
'ai off' takes a refusal as identity_key_retired while a sibling device holds
the rotation the log waits for.

C, a device of A's account that missed A's identity rotation, reseeded the
lost server, so the users row holds the key the log retired and C still signs
in on it (key_retired scope). Its 'off' stays on C, refused with that cause,
as its sync waits (_waits_for_sibling_rotation). This pins what the narrowing
relies on: the wait ends. Once A's sync sends the rotation again, C's next
pull takes the account keys over and the same 'off' is anchored. And without
a sibling holding the rotation, the refusal still fails the oracle.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam.mcp import control, remote_policy
from sezam.vault import ai_access
from tests import property_seeds
from tests.test_sync_state_machine import (  # noqa: F401  (fixture)
    TeamLogMachine,
    loopback_server,
    resync_cut_before_the_keys,
)

PROGRAM = "TeamLogMachine-r12-seed120504-tl2"


def _until_the_off(machine_type, then) -> None:
    """The saved program up to C's 'off' (its last step), then ``then``."""
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)
    assert program["steps"][-1]["rule"] == "ai_off", program["steps"][-1]
    prefix = dict(program, steps=program["steps"][:-1])

    class Run(machine_type):
        def _full_resync(self, device, lie=None):
            # A made the change and B took it over: either would put it back.
            if device in ("A", "B") and getattr(self, "reseeding", False):
                return resync_cut_before_the_keys(super()._full_resync, device)
            return super()._full_resync(device, lie)

        def teardown(self):
            try:
                then(self)
            finally:
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, prefix)

    once()


def test_the_off_waits_for_the_sibling_and_is_anchored_once_its_rotation_is_sent(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(control, "send_all", lambda *a, **k: [])
    TeamLogMachine.server = loopback_server
    seen = {}

    def then(machine):
        vault = machine.devices["C"].vault
        result = control.pull_brake(vault, "cli")
        assert result.unanchored and "identity_key_retired" in result.unanchored, result
        assert not ai_access.read_state(vault).enabled
        assert machine._rotation_the_log_waits_for(skip="C") == "A"
        machine._full_resync("A")
        machine._pull("C")
        assert "C: took the account keys over" in " ".join(machine.log), machine._trace()
        assert control._anchor_off(vault, result.state.epoch) is None
        home = ai_access.anchor_home(vault)
        client = remote_policy._anchor_client(vault, home, {})
        assert remote_policy.ServerAnchor(vault, {})._held(client, home.anchor) == result.state.epoch
        seen["done"] = True

    _until_the_off(TeamLogMachine, then)
    assert seen.get("done")


def test_without_a_sibling_holding_the_rotation_the_refusal_fails_the_oracle(loopback_server, monkeypatch):  # noqa: F811
    TeamLogMachine.server = loopback_server
    monkeypatch.setattr(TeamLogMachine, "_rotation_the_log_waits_for", lambda self, skip=None: None)

    def then(machine):
        data = property_seeds._ProgramData({"name": PROGRAM, "target": "TeamLogMachine"}, 0,
                                           [["device", "index", 2]])
        with pytest.raises(AssertionError, match="off not anchored.*identity_key_retired"):
            machine.ai_off(data=data, held=False, down=False)

    _until_the_off(TeamLogMachine, then)
