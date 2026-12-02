"""Deep stateful run on 6d4aa8a, finding R16-Z SM18 (TeamLogMachine): a new
admin's re-key batch carried a folder deleted here over a server copy this
device refused.

The admin deleted a folder shared with Bob, Bob pulled the delete; the admin
restored it and handed the role to Bob. Bob's pull refused the restore (by the
log it holds now the former admin may not write there) and kept the
tombstone. Bob's handover re-key moved the tombstone to the new key on its old
base; the server holds the restore one version above, so the batch was
refused on every push ("Atomic re-key batch conflict"). The rebase that puts
a refused copy's batch object above it (SM5) skipped tombstones.

The tombstone goes one version above the refused copy, as a live object does.
Since R18 #516 a former admin's pulled copies count, deletes too, so the
refused restore here is by a member whose write access the admin took back
before Bob pulled it.
"""

from __future__ import annotations

from sezam.vault import pending_states, revocation, trash
from sezam.vault.sync_writers import REFUSED_COPIES_META
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member


def test_rekey_puts_a_tombstone_above_a_refused_server_copy(team, server, tmp_path, monkeypatch):  # noqa: F811
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    carol = _carol(server[0], admin_client, tmp_path, monkeypatch)
    admin_client.append_team_log([("member.add", _member(carol))])
    _confirm_founder(admin, carol)
    carol_client = _client(carol, server[0])
    bob_id, carol_id = bob.db.get_meta("user_id"), carol.db.get_meta("user_id")
    shared = admin.create_node("Shared")
    revocation.grant_member(admin, admin_client, bob_id, shared, "read")
    revocation.grant_member(admin, admin_client, carol_id, shared, "write")
    item = admin.create_entry(shared, "db", [{"key": "password", "value": "db-pw"}])
    assert admin_client.push()["conflicts"] == []
    carol_client.pull()
    old = carol.create_node("Old", parent_id=shared)
    assert old in {o["id"] for o in carol_client.push()["accepted"]}
    bob_client.pull()

    carol.delete_node(old)
    assert old in {o["id"] for o in carol_client.push()["accepted"]}
    bob_client.pull()
    kept = bob.db.fetchone("SELECT version FROM nodes WHERE id = ?", (old,))["version"]
    trash.restore_node(carol, old)
    carol.delete_node(old)
    assert old in {o["id"] for o in carol_client.push()["accepted"]}
    again = next(o for o in db._storage["vault_objects"] if o["id"] == old)
    assert again["is_deleted"] and again["version"] > kept
    revocation.grant_member(admin, admin_client, carol_id, shared, "read")  # Carol's write is taken back

    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
    bob_client.pull()  # Carol's second delete is refused here
    assert old in (bob.db.get_meta_json(REFUSED_COPIES_META) or {})
    assert bob.db.fetchone("SELECT version FROM nodes WHERE id = ?", (old,))["version"] == kept

    # Before: RuntimeError "Atomic re-key batch conflict; it stays pending ...".
    result = revocation.push_with_queued_revocations(bob, bob_client)
    assert result["conflicts"] == []
    assert not pending_states.rekey_batch(bob.db)
    assert bob_client.dirty_object_count() == 0
    bob_client.pull()
    assert bob.get_field_value(item, "password") == "db-pw"
    server_copy = next(o for o in db._storage["vault_objects"] if o["id"] == old)
    assert server_copy["is_deleted"] and server_copy["version"] > again["version"]
    carol.lock()
