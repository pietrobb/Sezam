"""A new admin's re-key over a server copy it refused (R16-Z SM4, deep stateful run on 736ade3).

TeamLogMachine counterexample: the admin's web tab deleted an item, then the
admin handed the role over. The new admin's pull refused that delete and kept
its copy, so no conflict shadow came. Its re-key batch then sent the item at
the version the server already had and was refused on every push ('Atomic
re-key batch conflict'), and the new admin could not hand the role back. The
batch builds on the refused copy now: the device's own copy goes one version
above it.

Since R18 #516 a former admin's pulled delete counts as its live copies do,
so the refused copy here is a delete by a member whose write access the
admin took back before the new admin pulled it.
"""

from __future__ import annotations

from sezam.vault import revocation
from sezam.vault.sync_writers import REFUSED_COPIES_META
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member


def test_the_new_admins_rekey_builds_on_a_refused_server_copy(team, server, tmp_path, monkeypatch):  # noqa: F811
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    carol = _carol(server[0], admin_client, tmp_path, monkeypatch)
    admin_client.append_team_log([("member.add", _member(carol))])
    _confirm_founder(admin, carol)
    carol_client = _client(carol, server[0])
    bob_id, carol_id = bob.db.get_meta("user_id"), carol.db.get_meta("user_id")
    folder = admin.create_node("Ops")
    by_admin = admin.create_entry(folder, "vpn", [{"key": "password", "value": "vpn-pw"}])
    revocation.grant_member(admin, admin_client, bob_id, folder, "read")
    revocation.grant_member(admin, admin_client, carol_id, folder, "write")
    assert admin_client.push()["conflicts"] == []
    carol_client.pull()
    item = carol.create_entry(folder, "db", [{"key": "password", "value": "ops-pw"}])
    assert item in {o["id"] for o in carol_client.push()["accepted"]}
    bob_client.pull()
    assert bob.read_entry(item)["fields"][0]["value"] == "ops-pw"

    carol.delete_entry(item)
    assert item in {o["id"] for o in carol_client.push()["accepted"]}
    revocation.grant_member(admin, admin_client, carol_id, folder, "read")  # Carol's write is taken back
    admin.delete_entry(by_admin)
    assert admin_client.push()["conflicts"] == []
    hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)

    bob_client.pull()  # Carol's delete is refused here, the former admin's is not
    assert item in (bob.db.get_meta_json(REFUSED_COPIES_META) or {})
    assert bob.db.fetchone("SELECT is_deleted FROM entries WHERE id = ?", (by_admin,))["is_deleted"] == 1
    result = revocation.push_with_queued_revocations(bob, bob_client)
    assert result["conflicts"] == []
    assert bob_client.push()["conflicts"] == []  # the re-key landed: nothing waits
    assert bob_client.dirty_object_count() == 0
    assert bob.read_entry(item)["fields"][0]["value"] == "ops-pw"
    stored = next(o for o in db._storage["vault_objects"] if o["id"] == item)
    assert not stored["is_deleted"] and stored["version"] == 3  # one above the refused delete
    carol.lock()
