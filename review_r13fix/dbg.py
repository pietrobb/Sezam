"""Run a recorded program; on failure (or at the end) call inspect(run, exc) before teardown."""
import json, os
from hypothesis import HealthCheck, Phase, given, settings, strategies as st
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine

HERE = os.path.dirname(__file__)

def run_program(name, server, inspect, cut=None, before_step=None):
    M = SecondAdminMachine if name.startswith("sa") else TeamLogMachine
    M.server = server
    steps = json.load(open(os.path.join(HERE, f"rec_d9_{name}.json")))["all_steps"]
    if cut: steps = steps[:cut]
    program = {"steps": steps, "target": M.__name__, "file": "test_sync_state_machine.py", "name": name}

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate], suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        state = M.setup_state()
        rules = {r.function.__name__: r for r in [*state.rules, *state.initializers]}
        run = M()
        def invariants():
            for inv in state.invariants:
                if all(pre(run) for pre in inv.preconditions):
                    inv.function(run)
        exc = None
        try:
            try:
                invariants()
                for number, step in enumerate(program["steps"], 1):
                    if before_step: before_step(run, number, step)
                    rule = rules[step["rule"]]
                    args = dict(step["args"])
                    if "data" in rule.arguments:
                        args["data"] = property_seeds._ProgramData(program, number, step["draws"])
                    rule.function(run, **args)
                    invariants()
            except BaseException as e:  # noqa
                exc = e
            inspect(run, exc)
        finally:
            try: run.teardown()
            except BaseException: pass
    once()
