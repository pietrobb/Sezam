"""R12 reviewer seed 120504 (TeamLogMachine, rerun on fd932f1, TL-f): C's
revoke of m6 could not be sent ('Removal stays queued'); the removal landed
with C's next push. After the server was lost and a device reseeded it, m6's
rejoin was refused (401 Rejoin proof rejected) and the machine's oracle,
which still held m6 a current member, failed the run. The refusal is right.

The oracle now counts a removal once the server's log holds its signed
member.remove. Capability run 1060: the server's own 'revoked' status alone
is no removal; a member the server revokes without a signed record stays
current for the oracle.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAM = "TeamLogMachine-r12-seed120504-f"
REVOKE = 18  # revoke(failure='after') of m6 by C
RESEED = 24  # operator_loses_the_server_and_a_device_reseeds


def _program():
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)
    assert program["steps"][REVOKE - 1]["rule"] == "revoke", program["steps"][REVOKE - 1]
    assert program["steps"][RESEED - 1]["rule"] == "operator_loses_the_server_and_a_device_reseeds"
    return program


def _run(program, upto, check):
    seen = {}

    class Run(TeamLogMachine):
        def teardown(self):
            try:
                check(self)
                seen["done"] = True
            finally:
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, dict(program, steps=program["steps"][:upto]))

    once()
    assert seen.get("done")


def _m6(machine):
    return next(u for u, m in machine.members.items() if m.name == "m6")


def _reseed(machine, program):
    step = program["steps"][RESEED - 1]
    machine.operator_loses_the_server_and_a_device_reseeds(
        data=property_seeds._ProgramData(program, RESEED, step["draws"]))


def test_a_rejoin_after_the_queued_removal_landed_is_refused_as_expected(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    program = _program()

    def check(machine):
        m6 = _m6(machine)
        state = teamlog.replay(machine._server_log())
        assert not state.members[m6].active, "the queued removal of m6 is not in the server's log"
        assert machine._member_status(m6) == "revoked"
        assert m6 not in machine.revoked, "the revoke rule saw the removal land (no longer the seed's path)"
        machine._note_removals_that_landed()
        assert m6 in machine.revoked, machine._trace()
        _reseed(machine, program)  # m6's rejoin is refused; the oracle expects it
        assert machine._member_status(m6) is None, "the member the signed log removed rejoined"

    _run(program, RESEED - 1, check)


def test_a_server_revocation_without_a_signed_removal_is_no_removal_for_the_oracle(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    program = _program()

    def check(machine):
        m6 = _m6(machine)
        assert teamlog.replay(machine._server_log()).members[m6].active
        user = next(u for u in machine.db._storage["users"] if u["id"] == m6)
        user["status"] = "revoked"  # the server alone, no member.remove in the log
        machine._note_removals_that_landed()
        assert m6 not in machine.revoked, "a revocation the log does not back counted as a removal"

    _run(program, REVOKE - 1, check)
