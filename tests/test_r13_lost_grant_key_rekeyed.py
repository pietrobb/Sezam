"""R13 removed-holds-key (pin-reconcile review 1, B1): a member removed from
the team keeps no key of a live folder that a grant the server lost gave it.

The member opened the folder's key while the server held the grant (an
envelope this account sealed). The server then went back and lost the
envelope, and the admin's full resync, which takes the server's state (RC1
rule (b)), dropped it without a trace. The re-key of a removal finds a
member's folders through their envelopes and the log's access. Where the log
keeps the access (a plain restore: the device puts back the records the
server lost) that is enough; where the log the device follows never had the
grant (the d13-sae1 -v2 pins: a reseed from another device's log, which
removes the member; here: the restored server's log moved on with another
device's removal, and the device follows that fork) nothing named the folder
any more, nothing re-keyed it, and the removed member read every later write
there.

The full resync now notes, for each envelope this account sealed that it
drops (the server no longer holds it and it does not go out again), the key
its member could take (withdrawn_holder_keys, as an envelope withdrawn
without a re-key, SM24a); a member the followed log has removed is queued for
the re-key at once, one removed later at the first pull that brings the
removal (requeue_withdrawn_holders). The re-key goes with the next explicit
push ('sezam push'), as for a revocation (D1: no automatic send after the
rollback; the queue is the pending state 'sezam status' names).
"""
import contextlib
import sys

import pytest

from sezam.vault import pending_states
from tests import test_sync_state_machine as sm
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import SyncMachine, TeamLogMachine, loopback_server  # noqa: F401


@pytest.fixture(autouse=True)
def _outside_hypothesis(monkeypatch):
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)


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


def _folder_key(machine, device: str, folder: str) -> str:
    return machine.devices[device].vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]


def _granted_and_lost(machine, member: str, folder: str) -> str:
    """A grants ``member`` write on ``folder``; the member syncs and opens its
    key; the server goes back to a backup from before the grant. Returns the
    key the member holds."""
    machine.server_backup()
    machine._grant("A", member, folder, "write")
    machine._member_sync(member)
    machine.track_member_keys()
    key = _folder_key(machine, "A", folder)
    assert key in machine.member_deks[member], machine._trace()
    machine.server_restore()
    return key


def _live_under(machine, keys: set[str]) -> list[str]:
    """Live content objects on the server sealed under one of ``keys``."""
    from sezam.crypto.aead import parse_envelope
    from sezam.models import bytes_to_ulid

    found = []
    for obj in machine.db._storage.get("vault_objects", []):
        if obj.get("is_deleted") or obj["object_type"] not in ("node", "entry") or obj.get("parent_ref") is None:
            continue
        payload = bytes(obj["payload"])
        if obj["object_type"] == "entry":
            payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
        if bytes_to_ulid(parse_envelope(payload).dek_id) in keys:
            found.append(obj["id"])
    return sorted(found)


def _revoke_on(machine, device: str, member: str) -> None:
    from sezam.vault import revocation

    dev = machine.devices[device]
    count = revocation.revoke_member(dev.vault, dev.client, member)
    machine.log.append(f"{device}: revoke {machine.members[member].name} -> re-keyed {count}")
    assert machine._member_status(member) == "revoked", machine._trace()
    machine.revoked.add(member)


def test_the_full_resync_notes_the_key_of_an_envelope_the_restore_took(loopback_server):  # noqa: F811
    """A plain restore took the envelope (sent, opened by the member); A
    puts back the log records the server lost (the access.set), so the log
    still gives the member the folder and their removal re-keys it through
    the log's access, before this change too. The full resync drops the
    envelope and now notes its key all the same: a log without that access
    (a reseed from another device's copy, the d13-sae1 -v2 pins) no longer
    hides that the member knows it."""
    machine, member, folder = _team(loopback_server)
    try:
        key = _granted_and_lost(machine, member, folder)
        # The resync alone, without the step 4 the machine adds ('sezam
        # grant-access' of what it listed).
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        db = machine.devices["A"].vault.db
        assert not db.fetchone("SELECT 1 FROM access_envelopes WHERE user_id = ?", (member,)), machine._trace()
        assert pending_states.withdrawn_holder_keys(db) == {key: [member]}, (
            "the full resync dropped the envelope of a key the member opened without noting it\n"
            + machine._trace())
        assert not pending_states.revocation_queue(db), "an active member was queued\n" + machine._trace()
        _revoke_on(machine, "A", member)
        machine._push("A")
        machine._pull("A")
        assert _folder_key(machine, "A", folder) != key, (
            "the removed member still holds the folder's current key\n" + machine._trace())
        assert not _live_under(machine, machine.member_deks[member]), machine._trace()
        assert not pending_states.revocation_queue(db), machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_member_the_followed_log_removed_is_queued_by_the_full_resync(loopback_server):  # noqa: F811
    """B (same account, not rolled back) removed the member on the restored
    server, where the grant was gone: its re-key found no folder. A's full
    resync follows that log and queues the member; A's next push re-keys."""
    machine, member, folder = _team(loopback_server)
    try:
        key = _granted_and_lost(machine, member, folder)
        machine._pull("B")
        _revoke_on(machine, "B", member)
        assert _folder_key(machine, "B", folder) == key, "B's removal re-keyed the folder\n" + machine._trace()
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert member in pending_states.revocation_queue(machine.devices["A"].vault.db), (
            "A's full resync dropped the lost envelope of a member the log removed without queueing "
            "the folder's re-key\n" + machine._trace())
        machine._push("A")
        assert _folder_key(machine, "A", folder) != key, machine._trace()
        assert not _live_under(machine, machine.member_deks[member]), machine._trace()
        # Nobody who keeps the folder loses it, and the views agree.
        machine._settle(lambda _obj: "server")
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_grant_the_full_resync_sends_again_notes_no_key(loopback_server):  # noqa: F811
    """A grant whose push failed goes out again after the full resync (R15:
    the grant with its envelope): it is no envelope the server lost, so no
    key is noted for it and nothing is queued; the member keeps the folder."""
    machine, member, folder = _team(loopback_server)
    try:
        dev = machine.devices["A"]
        undo = sm._fail_once(dev.client, "POST", "/api/sync", "before")
        try:
            machine._grant("A", member, folder, "write")
        finally:
            undo()
        db = dev.vault.db
        assert db.fetchone("SELECT 1 FROM access_envelopes WHERE user_id = ?", (member,)), machine._trace()
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert db.fetchone("SELECT 1 FROM access_envelopes WHERE user_id = ?", (member,)), machine._trace()
        assert not pending_states.withdrawn_holder_keys(db), machine._trace()
        assert not pending_states.revocation_queue(db), machine._trace()
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        assert _folder_key(machine, "A", folder) in machine.member_deks[member], machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_who_the_full_resync_queues_for_the_rekey(loopback_server, monkeypatch):  # noqa: F811
    """At once only a member the server's log has removed, that no change
    waiting here adds back, and only on an admin's device; a member the log
    does not name is not taken for removed (another device or account may
    make their lost member.add again later and give the folder back to them;
    a remake by this device's own follow shows them active in the projected
    state, the case of the 'gone, team' line)."""
    from dataclasses import replace

    from sezam.vault import lost_grant_keys, oplock

    machine, member, folder = _team(loopback_server)
    try:
        db = machine.devices["A"].vault.db
        me = db.get_meta("user_id")
        team = lost_grant_keys.local_team_state(db)
        assert team.members[member].active, machine._trace()
        gone = replace(team, members={**team.members, member: replace(team.members[member], active=False)})
        unknown = replace(team, members={u: m for u, m in team.members.items() if u != member})
        with oplock.exclusive(db.path):
            pending_states.note_withdrawn_holder(db, _folder_key(machine, "A", folder), member)

        def queued(log, projected, admin=True) -> list:
            with monkeypatch.context() as patched, oplock.exclusive(db.path):
                patched.setattr(lost_grant_keys, "local_team_state", lambda _db: log)
                patched.setattr(lost_grant_keys, "projected_team_state", lambda _db, _me: projected)
                patched.setattr(lost_grant_keys.teamlog, "is_admin", lambda _state, _user: admin)
                pending_states.set_revocation_queue(db, [])
                lost_grant_keys.queue_removed_holders(db, me)
                found = pending_states.revocation_queue(db)
                pending_states.set_revocation_queue(db, [])
                return found

        assert queued(gone, gone) == [member]
        assert queued(team, team) == []  # still in the team
        assert queued(gone, team) == []  # a change waiting here adds them back
        assert queued(unknown, unknown) == []  # the log does not name them
        assert queued(gone, gone, admin=False) == []  # the re-key is an admin's
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_the_full_resync_notes_no_key_of_an_envelope_another_account_sealed(loopback_server):  # noqa: F811
    """Review 1 B1 (mutant LG8): only an envelope this account sealed is
    noted. A noted key reaches rekey_after_revocation as one sealed here,
    past its filter of keys this account cannot open (Review 7c10379, the
    second admin gets stuck: every push raised CryptoError while the member
    stayed queued, INV-7). An envelope another admin account sealed, which
    the server lost, is that account's to note on its own full resync."""
    from sezam.models import new_ulid
    from sezam.vault import oplock

    machine, member, folder = _team(loopback_server)
    try:
        machine._invite_member("A")
        other = next(reversed(machine.members))
        assert other != member, machine._trace()
        db = machine.devices["A"].vault.db
        key = _folder_key(machine, "A", folder)
        envelope = new_ulid()
        # As pulled from the server while it held it (a second admin's grant
        # of the folder to the member), then lost by a restore.
        with oplock.exclusive(db.path):
            db.execute(
                "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                "VALUES (?, ?, ?, ?, 'write', ?)",
                (envelope, key, member, other, b"\x00" * 80),
            )
        assert SyncMachine._full_resync(machine, "A") is True, machine._trace()
        assert not db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (envelope,)), (
            "the full resync kept an envelope the server does not hold\n" + machine._trace())
        assert not pending_states.withdrawn_holder_keys(db, member), (
            "the full resync noted the key of an envelope another account sealed: the re-key of the "
            "member's removal would take it as sealed here\n" + machine._trace())
        assert not pending_states.revocation_queue(db), machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()
