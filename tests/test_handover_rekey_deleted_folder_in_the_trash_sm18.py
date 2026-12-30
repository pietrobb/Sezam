"""Deep stateful run on 6d4aa8a, finding R16-Z SM18 (TeamLogMachine): a new
admin's handover re-key stopped on a deleted folder.

Bob holds a sub-folder's key through a grant, not its parent's (the folder's
name is sealed with the parent's key). The admin deleted the sub-folder and
Bob pulled the delete. After the admin handed the role to Bob, Bob's re-key
moved the tombstone to the new key too, which had to seal the name again with
the parent's key: "cannot be opened on this device" on every push, and the
re-key never landed.

A tombstone moves only off a retired key; under its parent's key it stays as
sealed, as a delete leaves it, and the re-key lands. The first test meets such
a folder in the re-key, the second where Bob answers a conflict about one, the
third where his copy goes above one his pulls refused.
"""

from __future__ import annotations

from sezam import teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.rekey_trash import supersede_refused_folder_above
from sezam.vault.sync_writers import REFUSED_COPIES_META
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)


def test_handover_rekey_lands_past_a_deleted_folder_in_the_trash(team, server):  # noqa: F811
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    bob_id = bob.db.get_meta("user_id")
    parent = admin.create_node("Ops")
    shared = admin.create_node("Shared", parent_id=parent)
    gone = admin.create_node("Old", parent_id=parent)
    revocation.grant_member(admin, admin_client, bob_id, shared, "read")
    revocation.grant_member(admin, admin_client, bob_id, gone, "read")
    item = admin.create_entry(shared, "db", [{"key": "password", "value": "db-pw"}])
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()

    admin.delete_node(gone)
    assert admin_client.push()["conflicts"] == []
    assert [o["is_deleted"] for o in db._storage["vault_objects"] if o["id"] == gone] == [1]
    bob_client.pull()
    admin_client.pull()

    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
    bob_client.pull()
    old_key = teamlog.current_key(bob_client.team_state(), shared)

    # Before: RuntimeError "... cannot be opened on this device".
    result = revocation.push_with_queued_revocations(bob, bob_client)
    assert result["conflicts"] == []
    assert not pending_states.rekey_batch(bob.db)
    assert bob.db.fetchone("SELECT COUNT(*) AS n FROM outbox WHERE kind = 'write'")["n"] == 0
    bob_client.pull()
    assert teamlog.current_key(bob_client.team_state(), shared) != old_key
    assert bob.get_field_value(item, "password") == "db-pw"
    assert [o["is_deleted"] for o in db._storage["vault_objects"] if o["id"] == gone] == [1]


def _bob_deletes_what_anna_renames(team):  # noqa: F811
    """Bob, the new admin, holds the key of the sub-folder and not the one its
    name is sealed with. He deletes it with its item while Anna renames it."""
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    bob_id, anna_id = bob.db.get_meta("user_id"), admin.db.get_meta("user_id")
    gone = admin.create_node("Old", parent_id=admin.create_node("Ops"))
    item = admin.create_entry(gone, "db", [{"key": "password", "value": "db-pw"}])
    revocation.grant_member(admin, admin_client, bob_id, gone, "write")
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
    bob_client.pull()
    assert revocation.push_with_queued_revocations(bob, bob_client)["conflicts"] == []
    bob_client.pull()
    revocation.grant_member(bob, bob_client, anna_id, gone, "write", confirm_fingerprint=lambda _f: True)
    assert bob_client.push()["conflicts"] == []
    admin_client.pull()

    bob.delete_node(gone)
    admin.rename_node(gone, "Older")
    assert admin_client.push()["conflicts"] == []
    assert gone in {c["id"] for c in bob_client._push()["conflicts"]}  # without the pull that ends a push
    return gone, item


def test_a_new_admin_without_the_parents_key_keeps_a_delete(team, server):  # noqa: F811
    """"Keep mine" seals Bob's copy again, but the name is sealed with a key he
    does not hold: it said "cannot be opened on this device" each time, and his
    delete never went out."""
    gone, _item = _bob_deletes_what_anna_renames(team)
    db, admin, admin_client, _bob, bob_client = team
    bob_client.pull()
    bob_client.resolve_conflict(gone, "local")
    assert bob_client.push()["conflicts"] == []
    assert [o["is_deleted"] for o in db._storage["vault_objects"] if o["id"] == gone] == [1]
    admin_client.pull()
    assert admin.db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (gone,))["is_deleted"] == 1


def test_a_delete_above_a_refused_copy_stops_no_push(team, server):  # noqa: F811
    """Anna's copy of the deleted folder is one Bob's pulls refused (noted by
    hand: no test reaches it by itself). For a change in that folder a push
    puts Bob's own copy of the folder above the refused one. Opened for a new
    seal, the name he cannot read ended every push, with all he had to send."""
    gone, item = _bob_deletes_what_anna_renames(team)
    db, _admin, _admin_client, bob, bob_client = team
    [theirs] = [o for o in db._storage["vault_objects"] if o["id"] == gone]
    bob.db.set_meta_json(REFUSED_COPIES_META, {gone: [theirs["version"], theirs["payload_hash"]]})
    with bob.db.transaction():  # as the push does it (_send_push)
        assert supersede_refused_folder_above(bob_client, item, chosen=True)
    assert {gone, item} <= {o["id"] for o in bob_client.push()["accepted"]}
    assert [o["is_deleted"] for o in db._storage["vault_objects"] if o["id"] in (gone, item)] == [1, 1]
