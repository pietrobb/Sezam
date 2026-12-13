"""Plan WP4 (R13 d11-saq2, sar2; the sibling dek-reseed's test, generalised):
a reseed sends every key a copy it sends is sealed with.

A member re-keyed the admin's folder while it was the admin (the handover's
re-key); back as admin, another device of the admin put the folder under the
account's own key again. The admin's first device had deleted an item in
between: its tombstone is sealed with the member's key, and a tombstone stays
on the key it was sealed with (R18-H3). The server lost its database and the
first device reseeded it: it sent the tombstone but not the member's key
(another account's key object), so only the devices that had opened that key
read the trash afterwards - a new device of the account never did (x1).

The reseed now sends every key the copies it sends are sealed with
(key_resend.send_keys_of_queued_writes): a replaced key of another account
goes as a key object of this account, under its KEK (the one wrap a key
object it signs may have), while the confirmed log lets it open the key;
with the archive under it. Nothing is sealed again, no envelope is made, and
the password change afterwards wraps it again with the rest.
"""

from __future__ import annotations

from sezam import cli, teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import revocation, trash
from sezam.vault.reseed import reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401

NEW_PASSWORD = "after-the-reseed-pw!"


def _sealed_with(blob) -> str:
    return bytes_to_ulid(parse_envelope(bytes(blob)).dek_id)


def _row(vault, entry_id: str):
    return vault.db.fetchone(
        "SELECT encrypted_meta, encrypted_data, version, is_deleted FROM entries WHERE id = ?", (entry_id,))


def _trash_names(vault) -> dict[str, str]:
    return {item["id"]: item["name"] for item in trash.list_trash(vault)}


def _served_keys(db) -> set[str]:
    return {o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "dek" and not o["is_deleted"]}


def _served_copies_keys(db) -> dict[str, str]:
    keys = {}
    for o in db._storage["vault_objects"]:
        if o["object_type"] not in ("node", "entry"):
            continue
        payload = bytes(o["payload"])
        meta = payload[4:4 + int.from_bytes(payload[:4], "big")] if o["object_type"] == "entry" else payload
        keys[o["id"]] = _sealed_with(meta)
    return keys


def test_a_reseed_sends_the_key_of_every_copy_it_sends(team, server, tmp_path):  # noqa: F811
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    admin_id, bob_id = admin.db.get_meta("user_id"), bob.db.get_meta("user_id")
    folder = admin.create_node("Shared")
    revocation.grant_member(admin, admin_client, bob_id, folder, "read")
    item = admin.create_entry(folder, "db", [{"key": "password", "value": "db-pw"}])
    earlier = admin.create_entry(folder, "old", [{"key": "password", "value": "old-pw"}])
    kept = admin.create_entry(folder, "kept", [{"key": "password", "value": "kept-pw"}])
    assert admin_client.push()["conflicts"] == []
    second = _vault(tmp_path / "admin2", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    fresh = None
    try:
        # Bob is the admin for a while and makes the re-key a handover owes.
        bob_client.pull()
        hand_over_admin(admin, admin_client, bob_id, lambda fingerprint: True)
        bob_client.pull()
        assert bob.rekey_after_handover(admin_id) > 0
        assert revocation.push_with_queued_revocations(bob, bob_client)["conflicts"] == []
        bob_client.pull()
        bobs_key = teamlog.current_key(bob_client.team_state(), folder)
        hand_over_admin(bob, bob_client, admin_id, lambda fingerprint: True)

        # The admin's first device deletes the item under Bob's key, unsent ...
        admin_client.pull()
        assert _sealed_with(_row(admin, item)["encrypted_meta"]) == bobs_key
        admin.delete_entry(item)
        admin.update_entry(kept, fields=[{"key": "password", "value": "kept-pw-2"}])
        # ... while the second one puts the folder back under the account's key.
        second_client = _client(second, url)
        second_client.pull()
        assert revocation.push_with_queued_revocations(second, second_client)["conflicts"] == []
        earlier_key = teamlog.current_key(second_client.team_state(), folder)
        admin_client.pull()
        assert _sealed_with(_row(admin, earlier)["encrypted_meta"]) == earlier_key
        admin.delete_entry(earlier)
        # Bob is removed (sar2): a re-key, and he has no account to rejoin with.
        assert revocation.revoke_member(second, second_client, bob_id) > 0
        own_key = teamlog.current_key(second_client.team_state(), folder)
        admin_client.pull()
        before = {i: _row(admin, i) for i in (item, earlier, kept)}
        assert before[item]["is_deleted"] and _sealed_with(before[item]["encrypted_meta"]) == bobs_key
        assert len({bobs_key, earlier_key, own_key}) == 3
        assert bobs_key in set(admin.db.get_meta_json("foreign_dek_ids") or [])
        assert _trash_names(admin) == {item: "db", earlier: "old"}

        _wipe(db)
        _forget_server_cache()
        assert reseed_server(admin, url, PASSWORD)["conflicts"] == []

        # The reseeded server serves the key of every copy it serves.
        served = _served_keys(db)
        unserved = {obj: key for obj, key in _served_copies_keys(db).items() if key not in served}
        assert not unserved, f"copies sealed with keys the server does not serve: {unserved}"
        assert bobs_key in served
        # Bob's key went as a key object of the account (its KEK's wrap): no
        # envelope was made, nothing of Bob's account was sent.
        assert not [o for o in db._storage["vault_objects"] if o["object_type"] == "envelope"
                    and o.get("target_user_id") == bob_id and not o["is_deleted"]]
        assert {o["owner_id"] for o in db._storage["vault_objects"]} == {admin_id}
        # The trash is not sealed again: the tombstones went as they were.
        after = {i: _row(admin, i) for i in (item, earlier, kept)}
        for untouched in (item, earlier, kept):
            assert bytes(after[untouched]["encrypted_meta"]) == bytes(before[untouched]["encrypted_meta"])
            assert after[untouched]["version"] == before[untouched]["version"]
        assert _trash_names(admin) == {item: "db", earlier: "old"}

        # A new device of the account reads the whole trash and restores it.
        fresh = _vault(tmp_path / "admin3", "admin")
        cli._server_connect_flow(url, fresh, PASSWORD)
        assert _trash_names(fresh) == {item: "db", earlier: "old"}  # before: 'db' unreadable there
        trash.restore_entry(fresh, item)
        assert fresh.get_field_value(item, "password") == "db-pw"
        assert fresh.get_field_value(kept, "password") == "kept-pw-2"
        assert _client(fresh, url).push()["conflicts"] == []

        # The account's other device takes the server's state, as the reseed asks.
        second_client = _client(second, url)
        second_client.full_resync(confirmed=True)
        assert second.get_field_value(item, "password") == "db-pw"
        assert _trash_names(second) == {earlier: "old"}

        # The key object sent is the account's: a password change wraps it
        # again with the rest (the server asks for every key object the
        # account owns), and the old password opens none of them.
        admin_client = _client(admin, url)
        admin_client.pull()
        admin.change_password(PASSWORD, NEW_PASSWORD)
        assert admin_client.push()["conflicts"] == []
        assert not admin_client.has_pending_key_change()
        admin.lock()
        admin.unlock(NEW_PASSWORD)
        assert admin.get_field_value(item, "password") == "db-pw"
    finally:
        second.lock()
        if fresh is not None:
            fresh.lock()
