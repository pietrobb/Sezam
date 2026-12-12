"""Replay a reproduce_failure blob and record it as a named-step program."""
import json, os, sys
from hypothesis import HealthCheck, reproduce_failure, settings
from hypothesis.stateful import get_state_machine_test
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine, loopback_server  # noqa

BLOBS = {l.split()[0]: l.split()[1] for l in open(os.path.join(os.path.dirname(__file__), "blobs.txt")).read().splitlines() if l.strip()}
MACH = {"sa": SecondAdminMachine, "tl": TeamLogMachine}


class _Rec:
    def __init__(self, data, draws):
        self._d, self._draws = data, draws

    def draw(self, strategy, label=None):
        value = self._d.draw(strategy, label=label)
        options = property_seeds._sampled(strategy)
        if options is not None:
            idx = next((i for i, o in enumerate(options) if o is value), None)
            if idx is None:
                idx = options.index(value)
            self._draws.append([label, "index", idx])
        else:
            self._draws.append([label, "value", value])
        return value


def record(machine, blob):
    steps = []
    state = machine.setup_state()
    originals = []
    for r in [*state.rules, *state.initializers]:
        fn = r.function

        def wrapped(self, *a, __fn=fn, **kw):
            draws = []
            step = {"rule": __fn.__name__, "args": {k: v for k, v in kw.items() if k != "data"}, "draws": draws}
            steps.append(step)
            if "data" in kw:
                kw["data"] = _Rec(kw["data"], draws)
            return __fn(self, *a, **kw)
        wrapped.__name__ = fn.__name__
        wrapped.__qualname__ = fn.__qualname__
        originals.append((r, fn))
        object.__setattr__(r, "function", wrapped)
    err = None
    try:
        t = get_state_machine_test(machine, settings=settings(max_examples=300, stateful_step_count=25, deadline=None, derandomize=False, database=None, suppress_health_check=list(HealthCheck), print_blob=True))
        last = []
        try:
            reproduce_failure('6.170.15', blob.encode())(t)()
        except BaseException as exc:  # noqa
            err = exc
    finally:
        for r, fn in originals:
            object.__setattr__(r, "function", fn)
    return steps, err
