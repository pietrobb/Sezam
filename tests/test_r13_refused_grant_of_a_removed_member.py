"""R13 (r12 sa, review probe): a member removed while their grant's record is
lost keeps no live envelope, also when the device that made the grant stays
away.

The admin's laptop (A) shared a folder; the server lost its team log and took
back the shorter copy of the admin's second device (B), without the grant. B
refuses the envelope (the log gives the member no access) and holds no
envelope of theirs. Removed on B, the member left nothing to re-key: the log
named no access and B held no envelope. The server kept the envelope live on
the folder's current key for as long as A stayed away, and a removed member
with the key reads what goes under it.

B keeps the refused envelope (LOG_REFUSED_ENVELOPES_META). Once the log has
removed its member, B's pull hands this account's own envelope to the
removal's re-key (sync_apply._apply_envelope, R16-N8), which withdraws it; the
removal made on B pulls for that itself and re-keys at once.
"""

from __future__ import annotations

import contextlib

import pytest

from sezam import teamlog
from sezam.vault import revocation
from tests.test_r13_refused_envelope_waits_for_the_log import (  # noqa: F401  (fixtures)
    WAITING, _envelope_rows, _outside_hypothesis, _team,
)
from tests.test_review10_stateful_seeds import _invariants
from tests.test_sync_state_machine import loopback_server  # noqa: F401  (fixture)


def _envelopes_to(machine, member: str) -> list[dict]:
    """The server's live envelopes to ``member``."""
    return [obj for obj in machine.db._storage["vault_objects"]
            if obj["object_type"] == "envelope" and not obj.get("is_deleted")
            and obj.get("target_user_id") == member]


def _lost_grant(machine, member: str, folder: str) -> dict:
    """A shares the folder, the server loses its log and takes back B's copy."""
    machine._grant("A", member, folder, "write")  # B does not pull it
    _invariants(machine)
    (envelope,) = _envelopes_to(machine, member)
    machine.operator_loses_the_log()
    machine._pull("B")  # puts B's copy back and refuses the envelope
    state = teamlog.replay(machine._server_log())
    assert state.members[member].active and not state.access.get(folder, {}).get(member), machine._trace()
    assert envelope["parent_ref"] == teamlog.current_key(state, folder)
    assert not _envelope_rows(machine.devices["B"].vault, member)
    return envelope


@pytest.mark.parametrize("member_synced", [False, True])
def test_a_removal_rekeys_for_a_grant_the_log_lost(loopback_server, member_synced):  # noqa: F811
    machine, member, folder, _entries = _team(loopback_server)
    try:
        envelope = _lost_grant(machine, member, folder)
        if member_synced:
            machine._member_sync(member)
        dev = machine.devices["B"]
        rekeyed = revocation.revoke_member(dev.vault, dev.client, member)
        machine.revoked.add(member)
        machine.log.append(f"B: revoke {machine.members[member].name} -> re-keyed {rekeyed}")
        for _ in range(2):  # A stays away
            machine._pull("B")
            machine._push("B")
        state = teamlog.replay(machine._server_log())
        assert not state.members[member].active
        key = teamlog.current_key(state, folder)
        assert not [obj["id"] for obj in _envelopes_to(machine, member) if obj["parent_ref"] == key], (
            "the removed member keeps a live envelope of the folder's current key\n" + machine._trace())
        assert key != envelope["parent_ref"] and len(state.folders[folder]) == 2, machine._trace()
        # Withdrawn, not left live on the old key.
        assert not [obj["id"] for obj in _envelopes_to(machine, member)], machine._trace()
        assert rekeyed == 1, "the removal itself did not re-key the folder\n" + machine._trace()
        assert not dev.vault.db.get_meta_json(WAITING), machine._trace()

        # A comes back: its copy of the grant is gone with the member.
        machine._pull("A")
        machine._push("A")
        _invariants(machine)
        machine._settle(lambda _obj: "server")
        assert len(teamlog.replay(machine._server_log()).folders[folder]) == 2, machine._trace()
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()


def test_a_removal_made_elsewhere_withdraws_the_refused_grant(loopback_server):  # noqa: F811
    """The member is removed by another account while it holds the admin role
    (B hands it over and gets it back). That account's handover re-key replaces
    the folder's key, so the envelope is of a retired key; B, a device of the
    account that signed it, still withdraws it, with A away."""
    from sezam.vault.team_migration import hand_over_admin

    machine, member, folder, _entries = _team(loopback_server)
    try:
        second = next(reversed(machine.members))
        machine._member_sync(second)
        envelope = _lost_grant(machine, member, folder)
        dev = machine.devices["B"]
        hand_over_admin(dev.vault, dev.client, second, lambda _fp: True)
        machine._member_sync(second)
        desktop = machine.members[second].vault
        client = machine._new_client(desktop)
        revocation.revoke_member(desktop, client, member)
        machine.revoked.add(member)
        client = machine._new_client(desktop)
        client.pull()
        revocation.push_with_queued_revocations(desktop, client)
        hand_over_admin(desktop, client, machine._admin_user_id(), lambda _fp: True)
        assert [obj["id"] for obj in _envelopes_to(machine, member)] == [envelope["id"]], machine._trace()

        for _ in range(2):  # A stays away
            machine._pull("B")
            machine._push("B")
        state = teamlog.replay(machine._server_log())
        assert teamlog.is_admin(state, machine._admin_user_id()) and not state.members[member].active
        assert not [obj["id"] for obj in _envelopes_to(machine, member)], (
            "the removed member keeps a live envelope the admin's device refused\n" + machine._trace())
        assert not dev.vault.db.get_meta_json(WAITING), machine._trace()

        machine._pull("A")
        machine._push("A")
        _invariants(machine)
        machine._settle(lambda _obj: "server")
    finally:
        with contextlib.suppress(AssertionError):
            machine.teardown()
