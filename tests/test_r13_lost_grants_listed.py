"""Review 13 (06c2adf) recommendation 6: after a server restore nothing said
which grants the server lost.

The admin's full resync takes the server's state (RC1 #528 rule (b)): a grant
sent after the backup is gone, and step 4 of the recovery ('sezam
grant-access') had the admin find each member's folder again. The full resync
now lists each grant this account made that the server no longer holds; the
CLI prints it with its command. A grant the backup kept, and one to a member
removed since, are not listed.
"""
import contextlib
import sys

import pytest

from sezam import cli
from sezam.vault import oplock, pending_states
from sezam.vault.sync_client import SyncClient
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import SyncMachine, TeamLogMachine, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


@pytest.fixture
def resyncs(monkeypatch):
    results = []
    real = SyncClient.full_resync

    def recording(self, **kwargs):
        result = real(self, **kwargs)
        results.append(result)
        return result

    monkeypatch.setattr(SyncClient, "full_resync", recording)
    return results


def _team(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    _invariants(machine)
    machine._invite_member("A")
    _invariants(machine)
    member = next(reversed(machine.members))
    machine._settle(lambda _obj: "server")
    folder = sorted(machine._folders("A"))[0]
    return machine, member, folder


def test_the_full_resync_lists_a_grant_the_restore_took(loopback_server, resyncs):  # noqa: F811
    machine, member, folder = _team(loopback_server)
    try:
        machine.server_backup()
        machine._grant("A", member, folder, "write")
        machine.server_restore()
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        lost = resyncs[-1]["lost_grants"]
        assert lost == [{"folder": folder, "user_id": member, "access_level": "write"}], machine._trace()

        vault = machine.devices["A"].vault
        lines = cli._lost_grant_lines(vault, lost)
        assert "1 grant(s)" in lines[0]
        assert lines[1].split("   ")[0] == f"  sezam grant-access {member} {folder} --write"
        assert "(unreadable here)" not in lines[1] and "'?'" not in lines[1]

        machine._grant("A", member, folder, "write")  # what the line says
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert resyncs[-1]["lost_grants"] == [], "a grant shared again is listed again\n" + machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_grant_the_backup_kept_is_not_listed(loopback_server, resyncs):  # noqa: F811
    machine, member, folder = _team(loopback_server)
    try:
        machine._grant("A", member, folder, "read")
        machine._settle(lambda _obj: "server")
        machine.server_backup()
        machine.server_restore()
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert resyncs[-1]["lost_grants"] == [], machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_folder_below_with_a_key_of_its_own_is_listed(loopback_server):  # noqa: F811
    """Capability run 1106 (sa2, manual stateful-deep 48905873841): a folder
    below a listed one was left out as covered by it, also with a key of its
    own, which 'sezam grant-access' on the folder above does not seal: the
    admin followed the list and the member still lost the folder below."""
    machine, member, folder = _team(loopback_server)
    try:
        # Made before the folder above is shared: a key of its own (since R15
        # one made in a team folder takes the folder's key), which the grant
        # above puts into the log with it.
        name, before = machine._token("F"), set(machine._folders("A"))
        machine._local("A", f"create folder {name} under {folder}", lambda v: v.create_node(name, folder))
        (below,) = set(machine._folders("A")) - before
        client = machine.devices["A"].client
        assert client._db.fetchone(
            "SELECT 1 FROM nodes n JOIN deks d ON d.id = n.dek_id WHERE n.id = ? AND d.node_id = n.id", (below,))
        machine._settle(lambda _obj: "server")
        machine._grant("A", member, folder, "write")
        machine._grant("A", member, below, "write")
        machine._settle(lambda _obj: "server")
        grants = client._own_grants()
        assert grants.get((below, member)) == "write", machine._trace()
        with client._db.transaction():
            client._db.execute(
                "DELETE FROM access_envelopes WHERE user_id = ? AND created_by = ?", (member, client._user_id))
        listed = {(g["folder"], g["user_id"], g["access_level"]) for g in client._grants_the_server_lost(grants)}
        assert listed == {(folder, member, "write"), (below, member, "write")}, machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_grant_to_a_member_queued_for_removal_is_not_listed(loopback_server, resyncs):  # noqa: F811
    machine, member, folder = _team(loopback_server)
    try:
        machine.server_backup()
        machine._grant("A", member, folder, "read")
        machine.server_restore()
        client = machine.devices["A"].client
        grants = client._own_grants()
        assert grants.get((folder, member)) == "read"
        with client._db.transaction():
            client._db.execute(
                "DELETE FROM access_envelopes WHERE user_id = ? AND created_by = ?", (member, client._user_id))
        assert client._grants_the_server_lost(grants) == [
            {"folder": folder, "user_id": member, "access_level": "read"}]
        with oplock.exclusive(client._db.path):  # INV-6
            pending_states.set_revocation_queue(client._db, [member])
        assert client._grants_the_server_lost(grants) == []
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()
