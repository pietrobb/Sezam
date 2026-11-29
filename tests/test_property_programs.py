"""#501: a saved step program replays by rule name and draw, and one that no
longer fits fails loudly (tests/property_seeds.py)."""

from __future__ import annotations

import pytest
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from tests import property_seeds


class _Counter(RuleBasedStateMachine):
    seen: list = []

    def __init__(self):
        super().__init__()
        self.total = 0

    @rule(data=st.data())
    def add(self, data):
        self.total += data.draw(st.sampled_from([1, 2, 5]), label="amount")

    @precondition(lambda self: self.total > 0)
    @rule(flag=st.booleans())
    def reset(self, flag):
        self.total = 0 if flag else self.total

    @invariant()
    def small(self):
        _Counter.seen.append(self.total)
        assert self.total < 10


def _program(*steps) -> dict:
    return {"name": "toy", "target": "_Counter", "steps": [
        {"rule": r, "args": a, "draws": d} for r, a, d in steps]}


def test_a_program_replays_rules_and_draws_by_index():
    _Counter.seen = []
    property_seeds.replay_program(_Counter, _program(
        ("add", {}, [["amount", "index", 2]]),
        ("add", {}, [["amount", "index", 1]]),
        ("reset", {"flag": True}, []),
        ("add", {}, [["amount", "index", 0]])))
    assert _Counter.seen == [0, 5, 7, 0, 1]


def test_an_oracle_failure_fails_the_replay():
    with pytest.raises(AssertionError):
        property_seeds.replay_program(_Counter, _program(
            ("add", {}, [["amount", "index", 2]]), ("add", {}, [["amount", "index", 2]])))


@pytest.mark.parametrize(("steps", "why"), [
    ([("subtract", {}, [])], "no rule subtract"),
    ([("reset", {"flag": True}, [])], "reset not allowed here"),
    ([("add", {}, [])], "draws more than recorded"),
    ([("add", {}, [["size", "index", 0]])], "draws 'amount', recorded 'size'"),
    ([("add", {}, [["amount", "index", 3]])], "has no option 3"),
])
def test_a_program_that_no_longer_fits_fails(steps, why):
    with pytest.raises(pytest.fail.Exception, match="no longer fits") as failed:
        property_seeds.replay_program(_Counter, _program(*steps))
    assert why in str(failed.value)
