"""R13 i16: the state machine follows a change the page put into the file it
downloaded when the user took the state of a server that lied it went back.

The rule server_lies_to_the_web_in_a_field answers the page's question with
yes, and did not look at the answer: the change was in the file, and the
settle called it "lost without a conflict". Now the user imports the file at
the next sign-in (_web_imports_what_the_lie_took) and the usual checks go on.

Nothing is excused by it. These tests replay the reduced program with a page
that breaks one half each time, and the run has to fail: nobody asked, the
change not in the file, an import that brings nothing back, and the old
failure itself, a queue dropped with no question and no file.
"""

from __future__ import annotations

import copy
import json

import pytest

from tests import property_seeds
from tests import test_sync_state_machine as smm
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401

PROGRAM = "SecondAdminMachine-r13-i16-min-lying-head-takes-the-pages-move"


def _steps() -> list[dict]:
    (program,) = [p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM]
    return copy.deepcopy(program["steps"])


def _run(server, steps: list[dict], log: list[str] | None = None) -> None:
    class Watched(SecondAdminMachine):
        def _check_nothing_lost(self):
            if log is not None:
                log[:] = self.log
            super()._check_nothing_lost()

    Watched.server = server
    property_seeds.replay_program(Watched, {"name": PROGRAM, "target": "SecondAdminMachine", "steps": steps})


def _page(monkeypatch, change) -> None:
    """Every answer of the page goes through ``change(action, step, answer)``."""
    real = smm.WebTab.do

    def do(self, action, **step):
        if action == "import_unsent" and change == _an_import_that_does_nothing:
            return real(self, "view")
        answer = real(self, action, **step)
        if "error" in answer:
            change(action, step, answer)
        return answer

    monkeypatch.setattr(smm.WebTab, "do", do)


def _objects(answer: dict, change) -> None:
    files = [json.loads(text) for text in answer["downloads"]]
    for file in files:
        file["objects"] = [obj for obj in map(change, file["objects"]) if obj]
    answer["downloads"] = [json.dumps(file) for file in files]


def _nobody_asked(_action, _step, answer):
    answer["confirms"] = []


def _not_in_the_file(_action, _step, answer):
    _objects(answer, lambda obj: None)


def _listed_as_a_delete(_action, _step, answer):
    _objects(answer, lambda obj: {**obj, "is_deleted": 1})


def _an_import_that_does_nothing(_action, _step, _answer):
    pass


def _dropped_without_a_word(_action, _step, answer):
    answer["confirms"], answer["downloads"] = [], []


def test_the_user_imports_the_file_and_the_change_is_a_conflict_again(loopback_server):  # noqa: F811
    log: list[str] = []
    _run(loopback_server, _steps(), log)
    lied = next(i for i, line in enumerate(log) if "the user took that server's state (1 file(s) downloaded)" in line)
    imported = next(i for i, line in enumerate(log) if line.startswith("W: import the unsent changes"))
    chosen = next(i for i, line in enumerate(log) if line.startswith("W: use the server's version of"))
    assert lied < imported < chosen, log


@pytest.mark.parametrize("change, failure", [
    (_nobody_asked, "asked nobody"),
    (_not_in_the_file, "in the downloaded file, which only the page held"),
    (_listed_as_a_delete, "did not bring .* back"),
    (_an_import_that_does_nothing, "did not bring .* back"),
    (_dropped_without_a_word, "was lost without a conflict"),
], ids=lambda value: getattr(value, "__name__", ""))
def test_a_page_that_loses_the_change_still_fails(loopback_server, monkeypatch, change, failure):  # noqa: F811
    _page(monkeypatch, change)
    with pytest.raises(AssertionError, match=failure):
        _run(loopback_server, _steps())


def test_an_edit_the_user_then_deleted_stays_out(loopback_server):  # noqa: F811
    """The user's last word on the item was a delete, unsent like the edit
    below it: the file lists the delete, and the import brings none back."""
    move, lie = _steps()[1], _steps()[-1]
    delete = {"rule": "web_delete_entry", "args": {"failure": "before"}, "draws": [["entry", "index", 0]]}
    edit = {"rule": "web_edit_entry", "args": {"failure": "before"}, "draws": [["entry", "index", 0]]}
    assert move["rule"] == "web_move"
    log: list[str] = []
    _run(loopback_server, [_steps()[0], edit, delete, lie, lie], log)
    assert any("the user took that server's state" in line for line in log), log
    assert not any(line.startswith("W: import") for line in log), log
