"""Review f474fc4 R18-H3 (deep case 5): the new admin's sync stopped on a raw CryptoError.

After a handover the new admin held unsent work below a folder deleted
elsewhere whose key it cannot open (in the deep run an envelope the server
slipped in that no log vouches for). _revive_folders_of_unsent opened that
folder's key on every sync and raised out of it: nothing went out and the
removal of a member stayed RekeyPending for good. The folder now stays
deleted, 'status' names it, and the rest of the sync goes on.
"""

from __future__ import annotations

import pytest

from sezam import teamlog
from sezam.cli import main
from sezam.vault import outbox, pending_states, revocation
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _client, _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member


def test_the_new_admin_syncs_past_a_deleted_folder_it_cannot_open(team, server, tmp_path, monkeypatch):  # noqa: F811
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    carol = _carol(server[0], admin_client, tmp_path, monkeypatch)
    admin_client.append_team_log([("member.add", _member(carol))])
    bob_id, carol_id = bob.db.get_meta("user_id"), carol.db.get_meta("user_id")
    side = admin.create_node("Side")
    revocation.grant_member(admin, admin_client, carol_id, side, "read")
    in_side = admin.create_entry(side, "db", [{"key": "password", "value": "side-pw"}])
    assert admin_client.push()["conflicts"] == []
    carol.lock()
    bob_client.pull()
    live = dict(bob.db.fetchone("SELECT * FROM entries WHERE id = ?", (in_side,)))
    admin.delete_node(side)
    assert admin_client.push()["conflicts"] == []

    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
    bob_client.pull()
    # Bob holds unsent work below the deleted folder, whose key he cannot open.
    bob.db.execute(
        "UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, version = ?, is_deleted = 0 WHERE id = ?",
        (live["encrypted_meta"], live["encrypted_data"], live["version"], in_side),
    )
    outbox.queue_write(bob.db, in_side)
    old_key = teamlog.current_key(bob_client.team_state(), side)

    for _ in range(2):  # not once: on every sync
        revocation.push_with_queued_revocations(bob, bob_client)
        bob_client.pull()
    # The re-key waits for the question about that work (package 3.2: the pull
    # that ends a push asks it before the re-key; before, only an earlier pull).
    assert [c["id"] for c in bob_client.get_pull_conflicts()] == [in_side]
    assert bob.db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (side,))["is_deleted"] == 1
    states = {s.key: s for s in pending_states.pending_states(bob)}
    assert "work_in_unopened_deleted_folder" in states, states

    # Capability review 768: the way out it names works on this device. A
    # share or restore does not: neither admin holds the folder's key now.
    with pytest.raises(ValueError, match="no key of its own"):
        revocation.grant_member(bob, bob_client, bob_id, side, "read", lambda fingerprint: True)
    way_out = states["work_in_unopened_deleted_folder"].resolve
    assert "'sezam discard-unopened'" in way_out and "share" not in way_out, way_out
    assert "discard-unopened" in main.commands
    assert pending_states.discard_work_in_unopened_folders(bob.db) == 1
    for _ in range(2):
        revocation.push_with_queued_revocations(bob, bob_client)
        bob_client.pull()
    assert not outbox.has_write(bob.db, in_side)
    assert teamlog.current_key(bob_client.team_state(), side) != old_key  # the removal finished
    assert "work_in_unopened_deleted_folder" not in {s.key for s in pending_states.pending_states(bob)}

