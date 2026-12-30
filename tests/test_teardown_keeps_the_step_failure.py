"""Plan WP0 (tldk3): a case is named after the step that failed, not after its teardown.

The random deep run's tldk3 failed in a step (the page's create of a folder
was refused) and then in the settle of the teardown ('W: ... holds ...,
which no device ever wrote'). Hypothesis calls the machine's teardown in a
``finally`` after the failing step, and a saved program does the same
(property_seeds._run_program): the teardown's error replaced the step's and
the case went by the wrong name. The step's failure is now what is raised;
the teardown's is its context and a note. A teardown that fails after steps
that all passed still fails the test, and Hypothesis' own control flow (an
unsatisfied assumption) still gives way to the teardown's failure.
"""

from __future__ import annotations

import pytest
from hypothesis.errors import UnsatisfiedAssumption
from hypothesis.stateful import RuleBasedStateMachine, rule

from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine


class _Steps(RuleBasedStateMachine):
    """A step that fails, and a teardown that fails as well."""

    @rule()
    def the_step_fails(self):
        raise ValueError("the step's own failure")

    @rule()
    def the_step_passes(self):
        pass

    def teardown(self):
        raise AssertionError("the settle failed too")


def _program(*rules: str) -> dict:
    return {"name": "teardown-keeps-the-step", "target": "_Steps", "file": "-",
            "steps": [{"rule": name, "args": {}, "draws": []} for name in rules]}


def test_a_saved_program_fails_on_its_step_not_on_its_teardown():
    with pytest.raises(ValueError, match="the step's own failure") as caught:
        property_seeds._run_program(_Steps, _program("the_step_passes", "the_step_fails"))
    assert any("the settle failed too" in note for note in getattr(caught.value, "__notes__", [])), (
        "the teardown's failure is not attached to the step's")
    assert isinstance(caught.value.__context__, AssertionError)


def test_a_teardown_that_fails_after_passing_steps_still_fails():
    with pytest.raises(AssertionError, match="the settle failed too"):
        property_seeds._run_program(_Steps, _program("the_step_passes"))


def _machine_whose_settle_fails(tmp_path, monkeypatch) -> SecondAdminMachine:
    """The state machine's own teardown (what Hypothesis calls after a step),
    on a machine with one device whose settle fails."""
    machine = SecondAdminMachine.__new__(SecondAdminMachine)
    vault = type("Vault", (), {"lock": lambda self: None})()
    machine.devices = {"A": type("Device", (), {"vault": vault})()}
    machine.second, machine.members, machine.web, machine.phone = {}, {}, None, None
    machine.tmp = tmp_path / "machine"

    def settle(_choose):
        raise AssertionError("sync did not settle in 6 rounds")

    monkeypatch.setattr(machine, "_settle", settle, raising=False)
    return machine


def test_the_state_machine_teardown_keeps_the_step_failure(tmp_path, monkeypatch):
    machine = _machine_whose_settle_fails(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="W: create folder F11 under ROOT failed") as caught:
        try:
            raise ValueError("W: create folder F11 under ROOT failed: Atomic batch conflict")
        finally:
            machine.teardown()
    assert any("sync did not settle" in note for note in getattr(caught.value, "__notes__", []))


def test_the_state_machine_teardown_fails_alone_when_the_steps_passed(tmp_path, monkeypatch):
    machine = _machine_whose_settle_fails(tmp_path, monkeypatch)
    with pytest.raises(AssertionError, match="sync did not settle"):
        machine.teardown()


def test_hypothesis_control_flow_gives_way_to_the_teardown_failure(tmp_path, monkeypatch):
    machine = _machine_whose_settle_fails(tmp_path, monkeypatch)
    with pytest.raises(AssertionError, match="sync did not settle"):
        try:
            raise UnsatisfiedAssumption()
        finally:
            machine.teardown()
