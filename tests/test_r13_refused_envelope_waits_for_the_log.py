"""R13 (r12 sa, manual stateful-deep 48687804982): an envelope the team log
refuses waits for the log; it is not forgotten.

The admin's laptop (A) shared a folder: the envelope and its access.set went in
one request. The server then lost its team log, and the admin's second device
(B), which had not pulled the grant, put back its shorter copy. Until A makes
the access.set again (its next sync), the server's log gives the member no
access to the folder, and every device refuses the envelope: right. But a
device that pulled in that window forgot the envelope, and no delta pull sends
it again once the log gives the access back. The member's desktop never opened
the folder the log gave it, and 'sezam status' said nothing.

``fork``: B also wrote on the copy it put back (it added a member), so A's
copy forks from the server's; A follows the fork and makes its grant again
(team_log_fork.follow_fork). Without it A puts its longer copy back.

The folder is a team folder before (another member holds it): the lost grant
is its access.set alone. (A key the log does not name yet is the case R19
covered, UNKNOWN_KEY_ENVELOPES_META.)
"""

from __future__ import annotations

import contextlib
import sys

import pytest

from sezam import teamlog
from sezam.vault.pending_states import pending_states
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import TeamLogMachine, loopback_server, snapshot  # noqa: F401  (fixture)


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


WAITING = "envelopes_the_log_does_not_take_yet"  # sync_writers.LOG_REFUSED_ENVELOPES_META


def _opened(vault, entries: set[str]) -> set[str]:
    return {obj for obj, (_alive, name, _parent) in snapshot(vault).items()
            if obj in entries and not name.startswith("<unreadable")}


def _team(loopback_server):  # noqa: F811
    """A and B of the admin, a folder with entries another member already
    holds (its key is in the log), and a member with a desktop that holds
    nothing yet. Everything settled."""
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    _invariants(machine)
    member = next(iter(machine.members))
    machine._member_sync(member)
    machine._invite_member("A")
    other = next(reversed(machine.members))
    folder = machine._folders("A")[0]
    machine._grant("A", other, folder, "read")
    _invariants(machine)
    machine._settle(lambda _obj: "server")
    entries = {row["id"] for row in machine.devices["A"].vault.db.fetchall(
        "SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0", (folder,))}
    assert entries and not _opened(machine.members[member].vault, entries)
    assert folder in teamlog.replay(machine._server_log()).folders
    return machine, member, folder, entries


def _envelope_rows(vault, member: str) -> list:
    return vault.db.fetchall("SELECT id, dek_id FROM access_envelopes WHERE user_id = ?", (member,))


@pytest.mark.parametrize("fork", [False, True])
def test_a_member_opens_the_folder_once_the_lost_grant_is_back(loopback_server, fork):  # noqa: F811
    machine, member, folder, entries = _team(loopback_server)
    try:
        desktop = machine.members[member].vault
        machine._grant("A", member, folder, "write")  # B does not pull it
        _invariants(machine)
        assert teamlog.replay(machine._server_log()).access.get(folder, {}).get(member) == "write"
        machine.operator_loses_the_log()
        if fork:
            machine._invite_member("B")  # puts B's copy back and adds a member on it
        else:
            machine._pull("B")  # puts B's copy back
        state = teamlog.replay(machine._server_log())
        assert member in state.members and not state.access.get(folder, {}).get(member), machine._trace()

        # The member syncs while the server's log lacks the grant: the
        # envelope is refused, the folder stays closed.
        machine._member_sync(member)
        assert not _opened(desktop, entries), machine._trace()
        assert not _envelope_rows(desktop, member)

        # A's sync makes the grant again (or puts its record back).
        machine._pull("A")
        machine._push("A")
        assert teamlog.replay(machine._server_log()).access.get(folder, {}).get(member) == "write", machine._trace()
        machine.an_envelope_goes_with_its_access(settled=True)

        machine._member_sync(member)
        assert _opened(desktop, entries) == entries, (
            "the member's desktop does not open the folder the log gives it\n" + machine._trace())
        assert [s.key for s in pending_states(desktop) if s.key not in machine.ADVISORY] == []

        # B, the admin's device that refused the envelope too, knows the
        # member holds the folder's key again (its re-key seals to them).
        machine._pull("B")
        key = machine.devices["A"].vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
        assert key in {row["dek_id"] for row in _envelope_rows(machine.devices["B"].vault, member)}, machine._trace()
        _invariants(machine)
        machine._settle(lambda _obj: "server")
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_what_waits_is_not_used_and_a_withdrawal_ends_the_wait(loopback_server):  # noqa: F811
    """With the grant not made again, the member's desktop stores no envelope
    and opens nothing, however often it syncs. The envelope's tombstone (the
    member is removed, the folder re-keyed) ends the wait on the admin's other
    device: nothing of it is stored there."""
    from sezam.vault import revocation

    machine, member, folder, entries = _team(loopback_server)
    try:
        desktop, other = machine.members[member].vault, machine.devices["B"].vault
        machine._grant("A", member, folder, "read")
        _invariants(machine)
        machine.operator_loses_the_log()
        machine._pull("B")
        for _ in range(3):
            machine._member_sync(member)
            assert not _opened(desktop, entries), machine._trace()
        for vault in (desktop, other):
            waits = list((vault.db.get_meta_json(WAITING) or {}).values())
            assert len(waits) == 1, (waits, machine._trace())
            envelope = waits[0]
            assert envelope["target_user_id"] == member and not envelope.get("is_deleted")
            assert not _envelope_rows(vault, member)

        dev = machine.devices["A"]
        assert revocation.revoke_member(dev.vault, dev.client, member) == 1, machine._trace()
        machine.revoked.add(member)
        stored = next(o for o in machine.db._storage["vault_objects"] if o["id"] == envelope["id"])
        assert stored["is_deleted"], machine._trace()
        machine._pull("B")
        assert not other.db.get_meta_json(WAITING), machine._trace()
        assert not _envelope_rows(other, member)
        _invariants(machine)
        machine._settle(lambda _obj: "server")
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()
