"""R12 seed 120506 (TeamLogMachine @73/@74): what the state machine's step 4
after a server restore relies on.

A grant sent after the server's backup is gone with the restore: the
admin's full resync takes the server's state (RC1 #528 rule (b)) and puts
no envelope back on its own. Step 4 of the recovery the rollback message
names, 'sezam grant-access', gives the member the folder again: it opens
the envelope and reads the folder's items once the machine settles.
"""
import contextlib
import sys

import pytest

from sezam.vault.sync_client import SyncClient
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import SyncMachine, TeamLogMachine, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


def _member_envelopes(machine, user_id: str) -> set[str]:
    return {o.get("parent_ref") for o in machine.db._storage.get("vault_objects", [])
            if o["object_type"] == "envelope" and not o.get("is_deleted") and o.get("target_user_id") == user_id}


def test_a_restore_loses_a_grant_and_grant_access_shares_it_again(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        _invariants(machine)
        machine._invite_member("A")
        _invariants(machine)
        member = next(reversed(machine.members))
        machine._settle(lambda _obj: "server")
        folder = sorted(machine._folders("A"))[0]
        key = machine.devices["A"].vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
        machine.server_backup()
        machine._grant("A", member, folder, "read")
        assert key in _member_envelopes(machine, member)
        machine.server_restore()
        _invariants(machine)
        # The base machine's full resync: no step 4 of the oracle.
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert key not in _member_envelopes(machine, member), (
            "the full resync after a restore put back a grant the server lost (rule (b))\n" + machine._trace())
        machine._grant("A", member, folder, "read")
        assert key in _member_envelopes(machine, member), machine._trace()
        _invariants(machine)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_an_envelope_the_restore_did_not_take_stays_missing_for_the_oracle(loopback_server, monkeypatch):  # noqa: F811
    """Capability run 871: step 4 shares again only what the restore took. A
    member's envelope the server lost another way (a product bug) after a
    restore stays missing, and the oracle reports the member's lost folder."""
    # R13 lost grant D: the admin's device seals such a key again on a later
    # pull (tests/test_r13_grant_key.py). Without that, the oracle says so.
    monkeypatch.setattr(SyncClient, "_seal_again_what_the_log_keys_do_not_open", lambda _self: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        _invariants(machine)
        machine._invite_member("A")
        _invariants(machine)
        member = next(reversed(machine.members))
        machine._settle(lambda _obj: "server")
        folder = sorted(machine._folders("A"))[0]
        key = machine.devices["A"].vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
        machine._grant("A", member, folder, "read")
        _invariants(machine)
        machine._settle(lambda _obj: "server")
        machine.server_backup()
        machine.server_restore()  # the backup holds the grant: nothing lost
        assert key in _member_envelopes(machine, member)
        machine.db._storage["vault_objects"] = [
            o for o in machine.db._storage["vault_objects"]
            if not (o["object_type"] == "envelope" and o.get("target_user_id") == member
                    and o.get("parent_ref") == key)]
        machine._full_resync("A")
        assert key not in _member_envelopes(machine, member), (
            "the machine shared again an envelope the restore did not take\n" + machine._trace())
        with pytest.raises(AssertionError, match="lost the shared folder"):
            machine._settle(lambda _obj: "server")
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()
