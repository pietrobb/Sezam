"""What the simplification has taken out, and that it stays out.

The old recovery after a loss goes in many small commits. Each of them adds
here the test, or the line of SEARCHES, that was red before it.

L1-3: the server clears no delete mark (since 50f5213), so no test may make a
server that did.
L1-5: the server neither says nor remembers what an older one had cleared.
L1-6: and no program asks: not the shared core, the desktop, the page or the
phone. The core refuses a field it does not know, so they went all at once.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from hypothesis.stateful import RULE_MARKER

from sezam import cli
from tests import test_sync_state_machine as sm
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]
# (commit, what no line holds any more, in which files, the files that still may)
SEARCHES = [
    ("L1-3: a server cleared of its delete marks", r"legacy_gc|gc_tombstones|clear_marks|cleared_marks_until",
     ("tests/*.py", "scripts/*.py"), set()),
    ("L1-5: a server that knows of cleared marks", r"(?i)gc_floor|gc_clock|collected_object|\bcollected\[",
     ("server/**/*.py",), set()),
    ("L1-6: a program that asks for them",
     r"(?i)gc_?floor|collected_?object|live_?state_?hash|liveSyncObjects|gc_explains|rebased_?on_?collected|tombstone.gc",
     ("core/*/src/*.rs", "core/src/**/*.rs", "core/*.py", "src/sezam/**/*.py", "web/static/js/**/*.js",
      "mobile/lib/**/*.dart", "docs/CORE_CALLS.json", "tests/vectors/*.json"), set()),
]


@pytest.mark.parametrize("what, pattern, where, still", SEARCHES, ids=[line[0].split(":")[0] for line in SEARCHES])
def test_nothing_holds_it_any_more(what, pattern, where, still):
    found = {path.relative_to(ROOT).as_posix() for glob in where for path in ROOT.glob(glob)
             if path != Path(__file__).resolve() and re.search(pattern, path.read_text(encoding="utf-8"))}
    assert found == still, f"{what}: new {sorted(found - still)}, no longer there {sorted(still - found)}"


def test_the_answer_to_a_pull_names_no_cleared_marks(server, tmp_path):  # noqa: F811
    """What a program gets when it asks for news, from the start and from the
    first number there ever was. The newest number the server has given out
    stays in the answer: by it a program sees that the server went back."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    laptop.delete_entry(gone)
    client = _client(laptop, url)
    assert client.push()["conflicts"] == []
    for since in (0, 1):
        answer = client._request("GET", f"/api/sync?since_commit_seq={since}", auth=True)
        assert "gc_floor_seq" not in answer, sorted(answer)
        assert answer["head_commit_seq"] == max(obj["commit_seq"] for obj in answer["objects"])
        assert [obj["is_deleted"] for obj in answer["objects"] if obj["id"] == gone] == [1]
    laptop.lock()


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
