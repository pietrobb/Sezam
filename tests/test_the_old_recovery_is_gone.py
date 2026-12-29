"""What the simplification has taken out, and that it stays out.

The old recovery after a loss goes in many small commits. Each of them adds
here the test, or the line of SEARCHES, that was red before it.

L1-3: the server clears no delete mark (since 50f5213), so no test may make a
server that did. The programs read what such a server said until L1-6; the
tests that hold how they read it are named in UNTIL_L1_6 and go or change with
that commit, together with tests/cleared_marks_until_l1_6.py.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from hypothesis.stateful import RULE_MARKER

from tests import test_sync_state_machine as sm
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]
UNTIL_L1_6 = {
    "tests/cleared_marks_until_l1_6.py",
    "tests/test_r11_phone_gc_410.py",
    "tests/test_r11_rollback_one_reply.py",
    "tests/test_r11_web_rollback_one_reply.py",
    "tests/test_r12_410_pull_learns_the_server.py",
    "tests/test_r13_phone_edit_of_a_collected_item.py",
    "tests/test_r13_saved_copy_restores_in_one_step.py",
    "tests/test_review8_full_snapshot_below_gc_floor.py",
}
# (commit, what no line holds any more, in which files, the files that still may)
SEARCHES = [
    ("L1-3: a server cleared of its delete marks", r"legacy_gc|gc_tombstones|clear_marks",
     ("tests/*.py", "scripts/*.py"), UNTIL_L1_6),
]


@pytest.mark.parametrize("what, pattern, where, still", SEARCHES, ids=[line[0].split(":")[0] for line in SEARCHES])
def test_nothing_holds_it_any_more(what, pattern, where, still):
    found = {path.relative_to(ROOT).as_posix() for glob in where for path in ROOT.glob(glob)
             if path != Path(__file__).resolve() and re.search(pattern, path.read_text(encoding="utf-8"))}
    assert found == still, f"{what}: new {sorted(found - still)}, no longer there {sorted(still - found)}"


def _marks(machine) -> set[str]:
    return {row["id"] for row in machine.db._storage["vault_objects"] if row.get("is_deleted")}


def test_no_step_of_the_random_test_takes_a_delete_mark_from_the_server(loopback_server, monkeypatch):  # noqa: F811
    """Every step that draws nothing runs once on a server that holds marks."""
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)  # only a random run has it
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.delete_folder(_Scripted(device="A", folder=machine._folders("A")[0]))
        machine.push(_Scripted(device="A"), None)
        marks, ran = _marks(machine), []
        assert marks
        for name in dir(SecondAdminMachine):
            step = getattr(getattr(SecondAdminMachine, name), RULE_MARKER, None)
            if step is None or step.arguments or not all(holds(machine) for holds in step.preconditions):
                continue
            step.function(machine)
            machine.track_member_keys()  # as Hypothesis does after each step
            ran.append(name)
            assert marks <= _marks(machine), f"the step {name} took a delete mark from the server"
        assert {"server_backup", "connect_another_device"} <= set(ran), ran
    finally:
        machine.teardown()
