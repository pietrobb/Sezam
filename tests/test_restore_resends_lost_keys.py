"""Plan WP4, critique C3: a restored copy sends again every key-bearing
object it sent that the server lost, not only folders and items.

A server restored from a backup lost what this account sent after the
backup. The device that saw it took the server's state (the full resync of
rule (b)) and saved its own copy; the user restored that copy, which then
syncs from scratch and queues again what it sent and the server lost
(R11-P0-4, ``sync_push._requeue_lost_by_restore``). That re-queue was built
from folders and items alone (and the key objects, SM87): the archive a
re-key left and the envelope of a grant stayed on the copy only, so what the
grant gave a member, or what the re-key retired, opened nowhere else.

Now the re-queue goes through key_resend.requeue_keys_lost_by_restore: this
account's key objects, its re-keys' archives and its envelopes the confirmed
log still allows go again - never an envelope for a member the log removed.
"""

from __future__ import annotations

import copy

from sezam import teamlog
from sezam.vault import revocation
from sezam.vault.crud import Vault
from sezam.vault.snapshots import install_staged, stage_file
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401


def _server_ids(db, object_type: str) -> set[str]:
    return {o["id"] for o in db._storage["vault_objects"]
            if o["object_type"] == object_type and not o.get("is_deleted")}


def _restore_server(db, backup) -> None:
    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))
    _forget_server_cache()


def _restore_the_saved_copy(vault, client, url, tmp_path) -> Vault:
    """The device sees the server went back, takes its state (rule (b)) and
    saves its copy; the user restores that copy."""
    assert client.pull().get("rollback_warning")
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()
    client.full_resync(confirmed=True, dirty_export_path=export)
    vault_dir = vault.db.path.parent
    vault.lock()
    install_staged(vault_dir, stage_file(vault_dir, export, "copy"))
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    return restored


def test_a_restored_copy_sends_again_the_envelope_of_a_grant_the_server_lost(team, server, tmp_path):  # noqa: F811
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    bob_id = bob.db.get_meta("user_id")
    folder = admin.create_node("Later")
    admin.create_entry(folder, "db", [{"key": "password", "value": "db-pw"}])
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    backup = copy.deepcopy(db._storage)

    revocation.grant_member(admin, admin_client, bob_id, folder, "read")
    admin_client.pull()
    envelope = admin.db.fetchone(
        "SELECT id, dek_id FROM access_envelopes WHERE user_id = ? AND created_by = ?",
        (bob_id, admin.db.get_meta("user_id")))
    assert envelope is not None and envelope["id"] in _server_ids(db, "envelope")

    _restore_server(db, backup)
    restored = _restore_the_saved_copy(admin, admin_client, url, tmp_path)
    try:
        client = _client(restored, url)
        client.pull()
        assert client.push()["conflicts"] == []
        client.pull()
        # The grant is back whole: its record and its envelope.
        team_state = client.team_state()
        assert team_state.access.get(folder, {}).get(bob_id) == "read"
        assert envelope["id"] in _server_ids(db, "envelope"), "the grant's envelope was not sent again"
        bob_client.pull()
        assert [e["name"] for e in bob.list_entries(folder)] == ["db"]
        assert bob.get_field_value(bob.list_entries(folder)[0]["id"], "password") == "db-pw"
    finally:
        restored.lock()


def test_a_restored_copy_sends_again_the_archive_of_its_re_key_and_no_envelope_for_a_removed_member(
        team, server, tmp_path):  # noqa: F811
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    bob_id = bob.db.get_meta("user_id")
    folder = admin.create_node("Shared")
    old = admin.create_entry(folder, "old", [{"key": "password", "value": "old-pw"}])
    revocation.grant_member(admin, admin_client, bob_id, folder, "read")
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    first_key = teamlog.current_key(admin_client.team_state(), folder)
    backup = copy.deepcopy(db._storage)

    # Bob is removed: the folder is re-keyed and its old key archived under
    # the new one, which the server took with the removal.
    assert revocation.revoke_member(admin, admin_client, bob_id) > 0
    admin_client.pull()
    new_key = teamlog.current_key(admin_client.team_state(), folder)
    assert new_key != first_key
    archives = {row["id"] for row in admin.db.fetchall(
        "SELECT id FROM dek_archive WHERE replaced_by = ?", (new_key,))}
    assert archives and archives <= _server_ids(db, "dek_archive")
    admin.delete_entry(old)  # the trash, sealed again under the new key by the next push
    assert admin_client.push()["conflicts"] == []

    _restore_server(db, backup)
    restored = _restore_the_saved_copy(admin, admin_client, url, tmp_path)
    try:
        client = _client(restored, url)
        client.pull()
        client.push()
        client.pull()
        assert not teamlog.may_hold_key(client.team_state(), bob_id, new_key)
        assert new_key in _server_ids(db, "dek")
        assert archives <= _server_ids(db, "dek_archive"), "the re-key's archive was not sent again"
        # Never an envelope for the member the log removed: none of the new
        # key, and no envelope the backup did not hold already.
        def bobs(storage) -> set[str]:
            return {o["id"] for o in storage["vault_objects"] if o["object_type"] == "envelope"
                    and not o.get("is_deleted") and o.get("target_user_id") == bob_id}

        assert bobs(db._storage) <= bobs(backup)
        assert not [o for o in db._storage["vault_objects"] if o["object_type"] == "envelope"
                    and o.get("target_user_id") == bob_id and o.get("parent_ref") == new_key]
        assert [u["status"] for u in db._storage["users"] if u["id"] == bob_id] == ["revoked"]
    finally:
        restored.lock()
