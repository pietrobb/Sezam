"""R12 reviewer seed 120504 (TeamLogMachine, rerun on fd932f1): an invitation
on a device whose identity rotation the server had not taken was refused
with a bare '403 Scoped JWT (key_rotation) not allowed on this endpoint'.

Since step 3.1 the rotation is on the server or did not happen, so at the end
of that program nothing waits and the invitation goes through at once.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from tests import property_seeds
from tests.key_changes import server_has_the_keys_of
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAM = "TeamLogMachine-r12-seed120504-g"


def test_an_invitation_after_a_rotation_goes_through(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)
    assert program["steps"][-1]["rule"] == "invite_member", program["steps"][-1]
    prefix = dict(program, steps=program["steps"][:-1])
    seen = {}

    class Run(TeamLogMachine):
        def teardown(self):
            try:
                device = sorted(self.devices)[program["steps"][-1]["draws"][0][2]]
                assert server_has_the_keys_of(self.db, self.devices[device].vault), self._trace()
                members = len(self.members)
                self.invite_member(data=property_seeds._ProgramData(program, len(program["steps"]),
                                                                    program["steps"][-1]["draws"]))
                assert len(self.members) == members + 1, self._trace()
                seen["done"] = True
            finally:
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, prefix)

    once()
    assert seen.get("done")
