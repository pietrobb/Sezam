"""R13 finding 1114 (f1): what the narrowed oracle relies on.

The state machine lets a member's rejoin wait when the reseeder's log lacks a
record the member saw ('once its author makes that change again'), as a
member pull does (R16-H1). This test replays f1 and checks that such a rejoin
did wait, that the member's next sync ran it again, and that at the end no
member is left in a rejoin or waiting.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam.vault import pending_states as pending_store
from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAM = "TeamLogMachine-r13-f1-reseed-rotation-lock"


def test_a_rejoin_that_waits_for_a_lost_record_resumes_and_ends(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)
    seen = {"waited": 0, "resumed": 0, "done": False}

    class Run(TeamLogMachine):
        def _rejoin(self, user_id):
            resuming = (pending_store.reseed_state(self.members[user_id].vault.db) or "").startswith("rejoin ")
            rejoined = super()._rejoin(user_id)
            if rejoined is None:
                seen["waited"] += 1
            elif resuming:
                seen["resumed"] += 1
            return rejoined

        def _check_new_device_matches(self):
            # Runs in teardown after the closing settle, before the vaults go.
            super()._check_new_device_matches()
            assert seen["waited"], "f1 no longer makes a member's rejoin wait"
            assert seen["resumed"], "a rejoin that waited was not run again"
            assert not self._waiting_members(), f"members still wait: {self._waiting_members()}"
            stuck = [m.name for m in self.members.values() if m.vault is not None
                     and (pending_store.reseed_state(m.vault.db) or "").startswith("rejoin ")]
            assert not stuck, f"a rejoin never finished: {stuck}"
            seen["done"] = True

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, program)

    once()
    assert seen["done"]
