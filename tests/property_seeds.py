"""Saved counterexamples of the property tests (review e443cbc P2).

A failing Hypothesis run prints ``@reproduce_failure('<version>', b'<blob>')``.
The nightly CI job (property-deep) runs with many examples and keeps its log
as an artifact; a counterexample it finds, or one a mutant run found, goes as
one line into ``property_seeds.txt``:

    <test file> <target> <version> <blob>  <why, free text>

``target`` is the state machine class, or the ``@given`` test function. Each
module replays its lines in a ``..._saved_counterexample`` test on every push:
the fixed code must pass them. A line whose blob no longer fits the test
(``DidNotReproduce`` with a changed shape) fails too; regenerate or delete it,
a saved case is never skipped silently.

A state machine blob stops fitting whenever the machine gains a rule. Such a
case can be kept as a step program in ``property_programs.json`` instead: the
rules by name with their arguments and each draw (an index into the sampled
list, else the value), recorded from the blob on a commit where it still fits.
A program that no longer fits (a rule gone or not allowed, another draw) fails
the same way. ``"phone": true`` marks a program the stateful-phone job found:
it runs with the phone app's rules on (and needs flutter).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from hypothesis import HealthCheck, Phase, given, reproduce_failure, settings
from hypothesis import strategies as st
from hypothesis.errors import DidNotReproduce, HypothesisException
from hypothesis.stateful import run_state_machine_as_test

SEEDS = Path(__file__).with_name("property_seeds.txt")
PASSED = "completed successfully"  # DidNotReproduce text when the case now passes


@dataclass(frozen=True)
class Seed:
    module: str
    target: str
    version: str
    blob: str
    why: str
    line: int

    def __str__(self) -> str:
        return f"{self.target}@{self.line}"


def load(module: str) -> list[Seed]:
    seeds = []
    for number, raw in enumerate(SEEDS.read_text(encoding="utf-8").splitlines(), 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(maxsplit=4)
        if len(parts) < 4:
            raise ValueError(f"{SEEDS.name}:{number}: expected '<file> <target> <version> <blob> [why]'")
        if parts[0] == module:
            seeds.append(Seed(*parts[:4], parts[4] if len(parts) > 4 else "", number))
    return seeds


def _passed(seed: Seed, exc: DidNotReproduce) -> None:
    if PASSED not in str(exc):
        pytest.fail(f"{SEEDS.name}:{seed.line} no longer fits {seed.target} ({exc}); regenerate or delete it")


def replay_machine(machine: type, seed: Seed, settings) -> None:
    replay = reproduce_failure(seed.version, seed.blob.encode())(type(machine.__name__, (machine,), {}))
    try:
        run_state_machine_as_test(replay, settings=settings)
    except DidNotReproduce as exc:
        _passed(seed, exc)


PROGRAMS = Path(__file__).with_name("property_programs.json")


def load_programs(module: str) -> list[dict]:
    """The saved step programs of ``module``. A blob stops fitting whenever a
    rule is added (Hypothesis draws the rule by its index, #501: six seeds at
    once); a program names each rule and each draw, so it does not."""
    programs = json.loads(PROGRAMS.read_text(encoding="utf-8"))
    return [dict(p, name=name) for name, p in programs.items() if p["file"] == module]


def _sampled(strategy) -> list | None:
    for _ in range(10):
        if isinstance(getattr(strategy, "elements", None), (list, tuple)):
            return list(strategy.elements)
        strategy = getattr(strategy, "wrapped_strategy", None)
        if strategy is None:
            return None
    return None


class _ProgramData:
    """st.data() answering one rule's recorded draws in order: a sampled draw
    by its index, any other by its value."""

    def __init__(self, program: dict, step: int, draws: list):
        self.program, self.step, self.draws = program, step, list(draws)

    def draw(self, strategy, label=None):
        if not self.draws:
            _no_fit(self.program, f"step {self.step} draws more than recorded ({label})")
        want, kind, answer = self.draws.pop(0)
        if want != label:
            _no_fit(self.program, f"step {self.step} draws {label!r}, recorded {want!r}")
        if kind == "value":
            return answer
        options = _sampled(strategy)
        if options is None or answer >= len(options):
            _no_fit(self.program, f"step {self.step} ({label}) has no option {answer}")
        return options[answer]


def _no_fit(program: dict, why: str) -> None:
    pytest.fail(f"{PROGRAMS.name} {program['name']} no longer fits {program['target']} ({why}); "
                "record it again or delete it")


def replay_program(machine: type, program: dict) -> None:
    """Run the program's rules in order, each invariant after each rule (as
    Hypothesis does), then the teardown; inside one Hypothesis example, where
    the machine's events and notes are allowed."""

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        _run_program(machine, program)

    once()


def _run_program(machine: type, program: dict) -> None:
    state = machine.setup_state()
    rules = {r.function.__name__: r for r in [*state.rules, *state.initializers]}
    run = machine()

    def invariants():
        for inv in state.invariants:
            if all(pre(run) for pre in inv.preconditions):
                inv.function(run)

    try:
        invariants()
        for number, step in enumerate(program["steps"], 1):
            rule = rules.get(step["rule"])
            if rule is None:
                _no_fit(program, f"step {number}: no rule {step['rule']}")
            if not all(pre(run) for pre in rule.preconditions):
                _no_fit(program, f"step {number}: {step['rule']} not allowed here")
            args = dict(step["args"])
            if "data" in rule.arguments:
                args["data"] = _ProgramData(program, number, step["draws"])
            rule.function(run, **args)
            invariants()
    finally:
        keep_step_failure(run.teardown)


def keep_step_failure(teardown) -> None:
    """Run ``teardown``; when it fails while a step's failure is on its way
    out, the step's failure is what is raised, the teardown's attached.

    Plan WP0 (tldk3): the settle of the teardown failed too ('holds ...
    which no device ever wrote') and its error replaced the step's ('W:
    create folder ... failed'), so the case was named after what followed
    it. The test fails either way; it now fails on the first thing that went
    wrong, and the teardown's failure is its context and a note. Only a
    failure is kept: Hypothesis' own control flow (an unsatisfied assume, a
    stopped example) gives way to the teardown's failure as before."""
    step = sys.exception()
    try:
        teardown()
    finally:
        failed = sys.exception()
        if (failed is not None and failed is not step
                and isinstance(step, (Exception, pytest.fail.Exception))
                and not isinstance(step, HypothesisException)):
            first = str(failed).splitlines()[0] if str(failed) else ""
            step.add_note(f"the teardown failed too: {type(failed).__name__}: {first}")
            raise step


def replay_given(test, seed: Seed, **kwargs) -> None:
    test._hypothesis_internal_use_reproduce_failure = (seed.version, seed.blob.encode())
    try:
        test(**kwargs)
    except DidNotReproduce as exc:
        _passed(seed, exc)
    finally:
        test._hypothesis_internal_use_reproduce_failure = None
