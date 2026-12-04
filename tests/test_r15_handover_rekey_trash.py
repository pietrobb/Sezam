"""The new admin's re-key after a handover meets a deleted folder (R15, goal #441).

Found by the stateful run of the R14-M1 handover rule on 4ee7d65: the admin
deleted a folder nobody shared with it, then handed the role over. The new
admin's push re-keys that folder (the former admin holds it only as admin)
and re-sealed the items still in it, queued as writes. The server takes
nothing live below a deleted folder, so the push revived the folder for them,
which needs the parent's key the folder's name is sealed with: the new
admin, a member, holds no such key, and every push raised CryptoError.
Items of a deleted folder keep the old key now, as the rest of the trash does.

In the stateful run a server restored from a backup served the item live
below the deleted folder. Since R18 #516 the new admin applies the former
admin's deletes, so the item here stays live on its device as a delete it
refuses leaves it: one by a member whose write access the admin took back.
"""

from __future__ import annotations

from sezam import teamlog
from sezam.vault import revocation, trash
from sezam.vault.sync_writers import REFUSED_COPIES_META
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member


def test_the_new_admin_rekeys_past_a_deleted_folder(team, server, tmp_path, monkeypatch):  # noqa: F811
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    carol = _carol(server[0], admin_client, tmp_path, monkeypatch)
    admin_client.append_team_log([("member.add", _member(carol))])
    _confirm_founder(admin, carol)
    carol_client = _client(carol, server[0])
    bob_id, carol_id = bob.db.get_meta("user_id"), carol.db.get_meta("user_id")
    side = admin.create_node("Side")
    revocation.grant_member(admin, admin_client, carol_id, side, "write")
    assert admin_client.push()["conflicts"] == []
    carol_client.pull()
    in_side = carol.create_entry(side, "db", [{"key": "password", "value": "side-pw"}])
    assert in_side in {o["id"] for o in carol_client.push()["accepted"]}
    bob_client.pull()
    carol.delete_entry(in_side)
    assert in_side in {o["id"] for o in carol_client.push()["accepted"]}
    carol.lock()
    revocation.grant_member(admin, admin_client, carol_id, side, "read")  # Carol's write is taken back
    admin.delete_node(side)
    assert admin_client.push()["conflicts"] == []

    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
    bob_client.pull()
    # Carol's delete is refused here: Bob holds the item live below the deleted folder.
    assert in_side in (bob.db.get_meta_json(REFUSED_COPIES_META) or {})
    assert bob.db.fetchone("SELECT is_deleted FROM entries WHERE id = ?", (in_side,))["is_deleted"] == 0
    assert bob.db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (side,))["is_deleted"] == 1
    old_key = teamlog.current_key(bob_client.team_state(), side)
    result = revocation.push_with_queued_revocations(bob, bob_client)
    assert result["conflicts"] == []
    assert bob_client.push()["conflicts"] == []  # settles: nothing below the deleted folder waits
    assert teamlog.current_key(bob_client.team_state(), side) != old_key  # re-keyed all the same
    assert bob.db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (side,))["is_deleted"] == 1

    # The admin's account, back as admin, restores it and reads what was in it.
    hand_over_admin(bob, bob_client, admin.db.get_meta("user_id"), lambda fingerprint: True)
    admin_client.pull()
    revocation.push_with_queued_revocations(admin, admin_client)
    trash.restore_node(admin, side)
    assert admin_client.push()["conflicts"] == []
    assert admin.read_entry(in_side)["fields"][0]["value"] == "side-pw"
