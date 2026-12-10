"""R12 reviewer seed 120504 (SecondAdminMachine SA-a): what the state
machine's export of a full resync relies on.

A moves an entry away and back, unsent, then takes the server's state (full
resync, RC1 #528 rule (b)): this device's copy, the moves with it, is saved
to a file first. The server copy A holds then equals A's last move by state,
not by history; B deletes that server copy knowing it. A's moves went to the
saved file, not to the server: nothing was lost without a conflict.
"""
import sqlite3
import sys

import pytest

from sezam.vault.snapshots import UNSENT_COPY
from tests import test_sync_state_machine as sm
from tests.test_sync_state_machine import TeamLogMachine, _Scripted, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


def _top_sub_entry(machine) -> tuple[str, str, str]:
    db = machine.devices["A"].vault.db
    top = db.fetchone(
        "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
        "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
    )["id"]
    sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
    entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
    return top, sub, entry


def _moved_away_and_back_then_resynced(machine) -> tuple[str, int]:
    top, sub, entry = _top_sub_entry(machine)
    machine.edit_entry(_Scripted(device="A", entry=entry))
    machine.push(_Scripted(device="A"), None)
    machine.pull(_Scripted(device="B"), None)  # B holds A's edit
    machine.move_entry(_Scripted(device="A", entry=entry, target=sub))
    machine.move_entry(_Scripted(device="A", entry=entry, target=top))
    db = machine.devices["A"].vault.db
    unsent = db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))["version"]
    assert machine._full_resync("A") is True, machine._trace()
    return entry, unsent


def test_a_move_away_and_back_saved_by_a_full_resync_is_not_lost(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        entry, _ = _moved_away_and_back_then_resynced(machine)
        machine.delete_entry(_Scripted(device="B", entry=entry))
        machine.push(_Scripted(device="B"), None)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_the_full_resync_saves_the_unsent_moves_it_replaces(loopback_server):  # noqa: F811
    """What the oracle's export relies on: the saved file holds A's copy at
    the version of its unsent moves, above the server's it now holds."""
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        entry, unsent = _moved_away_and_back_then_resynced(machine)
        db = machine.devices["A"].vault.db
        held = db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))["version"]
        assert held < unsent, (held, unsent)
        saved = sorted(db.path.parent.glob(f"*-{UNSENT_COPY}.db"))
        assert saved, "the full resync saved no copy"
        with sqlite3.connect(saved[-1]) as copy:
            (version,) = copy.execute("SELECT version FROM entries WHERE id = ?", (entry,)).fetchone()
        assert version == unsent, (version, unsent)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()
