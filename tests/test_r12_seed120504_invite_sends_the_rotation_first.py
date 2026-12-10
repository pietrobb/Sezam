"""R12 reviewer seed 120504 (TeamLogMachine, rerun on fd932f1): an invitation
on a device whose identity rotation the server had not taken was refused
with a bare '403 Scoped JWT (key_rotation) not allowed on this endpoint'.

Until the server takes the rotation it signs the device in on the old key
for one thing only, sending that rotation (the log already names the new
key: put back after the server lost the rotation). 'sezam invite' now sends
the rotation first, the push the message would have asked for, and then
invites signed in on the new key.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam.vault import pending_states
from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAM = "TeamLogMachine-r12-seed120504-g"


def test_an_invitation_sends_the_waiting_rotation_first(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)
    assert program["steps"][-1]["rule"] == "invite_member", program["steps"][-1]
    prefix = dict(program, steps=program["steps"][:-1])
    seen = {}

    class Run(TeamLogMachine):
        def teardown(self):
            try:
                device = sorted(self.devices)[program["steps"][-1]["draws"][0][2]]
                db = self.devices[device].vault.db
                assert pending_states.key_change_pending(db), "the seed's rotation is no longer waiting"
                members = len(self.members)
                self.invite_member(data=property_seeds._ProgramData(program, len(program["steps"]),
                                                                    program["steps"][-1]["draws"]))
                assert len(self.members) == members + 1, self._trace()
                assert not pending_states.key_change_pending(db), "the rotation did not go first"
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
