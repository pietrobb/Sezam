"""Plan WP4 (R13 d11-saq2, sar2; the sibling dek-reseed's test, generalised):
a reseed sends every key a copy it sends is sealed with.

A member re-keyed the admin's folder while it was the admin (the handover's
re-key); back as admin, another device of the admin put the folder under the
account's own key again. The admin's first device had written and deleted an
item under the member's key and sent the delete, which that re-key missed
(its pull did not get through, as in capability review run 134): a delete
the server holds stays on the key it was sealed with (R18-H3; the reseal,
plan WP3, seals again only this device's own unsent delete, and a later
re-key leaves trash under an earlier key as it is). The server lost its
database and the first device reseeded it: it sent the tombstone but not the
member's key (another account's key object), so only the devices that had
opened that key read the trash afterwards - a new device of the account
never did (x1).

The reseed now sends every key the copies it sends are sealed with
(key_resend.send_keys_of_queued_writes): a replaced key of another account
goes as a key object of this account, under its KEK (the one wrap a key
object it signs may have), while the confirmed log lets it open the key;
with the archive under it. Nothing is sealed again, no envelope is made, and
the password change afterwards wraps it again with the rest.

The unsent deletes of the first device stay here under the key they were
deleted under, and reach the server with the copy it had last, on the folder's
current key (package 3.2): a removed member reads nothing in them. The sent
delete the re-key missed is what still reaches the reseed on the member's key. The reseed queues it again, so its push
seals it again on the folder's current key too (this device's unsent delete
now) whenever this device holds that key ('reseal-at-reseed': the member's
key is sent all the same). Only where it does not, the reseal's fallback
(plan section 5, R18-H3) sends the tombstone as it is, on the member's key
('reseal-falls-back', simulated as the missing target of a device without
the folder's current key): there the key this module sends is what keeps
the trash readable on a new device.
"""

from __future__ import annotations

import pytest

from sezam import cli, teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import revocation, trash
from sezam.vault.sync_client import SyncClient
from sezam.vault.reseed import reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.key_changes import change_keys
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


def _accepted(client) -> set:
    return {o["id"] for o in client.push()["accepted"] if not o.get("error")}


def _no_pull(*_a, **_k):
    raise RuntimeError("Network error: the pull did not get through")


def _without_targets_for(key: str):
    """SyncClient._successor_targets as on a device that does not hold the
    folder's current key to seal ``key``'s copies again on (its
    get_dek_for_node raises KeyError: no target, the copy goes as it is)."""
    original = SyncClient._successor_targets

    def targets(self, wanted):
        return original(self, [(dek_id, folder) for dek_id, folder in wanted if bytes_to_ulid(dek_id) != key])

    return targets


@pytest.mark.parametrize("current_key_held", [True, False], ids=["reseal-at-reseed", "reseal-falls-back"])
def test_a_reseed_sends_the_key_of_every_copy_it_sends(team, server, tmp_path, monkeypatch, current_key_held):  # noqa: F811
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

        second_client = _client(second, url)
        second_client.pull()
        # The admin's first device writes and deletes an item under Bob's
        # key, sent; and deletes another, unsent ...
        admin_client.pull()
        assert _sealed_with(_row(admin, item)["encrypted_meta"]) == bobs_key
        gone = admin.create_entry(folder, "gone", [{"key": "password", "value": "gone-pw"}])
        assert gone in _accepted(admin_client)
        admin.delete_entry(gone)
        assert gone in _accepted(admin_client)
        assert _served_copies_keys(db)[gone] == bobs_key
        admin.delete_entry(item)
        admin.update_entry(kept, fields=[{"key": "password", "value": "kept-pw-2"}])
        # ... while the second one, whose pull does not get through, puts the
        # folder back under the account's key: its re-key misses the delete.
        second_client.pull = _no_pull
        try:
            pushed = revocation.push_with_queued_revocations(second, second_client)
        finally:
            del second_client.pull
        assert pushed["conflicts"] == [] and pushed["handover_rekeyed"] == {bob_id: 1}
        earlier_key = teamlog.current_key(second_client.team_state(), folder)
        admin_client.pull()
        assert _sealed_with(_row(admin, earlier)["encrypted_meta"]) == earlier_key
        admin.delete_entry(earlier)
        # Bob is removed (sar2): a re-key, and he has no account to rejoin with.
        assert revocation.revoke_member(second, second_client, bob_id) > 0
        own_key = teamlog.current_key(second_client.team_state(), folder)
        admin_client.pull()
        before = {i: _row(admin, i) for i in (item, earlier, kept, gone)}
        # The sent delete stays on Bob's key (R18-H3), here and on the server;
        # so does the unsent one here (package 3.2: the pull seals nothing of it).
        assert before[gone]["is_deleted"] and _sealed_with(before[gone]["encrypted_meta"]) == bobs_key
        assert _served_copies_keys(db)[gone] == bobs_key
        assert before[item]["is_deleted"] and _sealed_with(before[item]["encrypted_meta"]) == bobs_key
        assert len({bobs_key, earlier_key, own_key}) == 3
        assert bobs_key in set(admin.db.get_meta_json("foreign_dek_ids") or [])
        assert _trash_names(admin) == {item: "db", earlier: "old", gone: "gone"}

        _wipe(db)
        _forget_server_cache()
        if not current_key_held:
            # The reseal's fallback (plan section 5, R18-H3): a tombstone
            # whose folder's current key this device does not hold to seal it
            # on stays on its key, here through the reseed's push.
            monkeypatch.setattr(SyncClient, "_successor_targets", _without_targets_for(bobs_key))
        assert reseed_server(admin, url, PASSWORD)["conflicts"] == []
        monkeypatch.undo()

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
        # The unsent deletes went with the copies the server had last, on the
        # folder's current key, whatever the rows here lie under; the unsent
        # edit got that key when it was sent (package 3.2). Only the delete the
        # reseed queued again on a replaced key was sealed again by the reseal
        # before the push (mutant RL9), unless the fallback kept it.
        after = {i: _row(admin, i) for i in (item, earlier, kept, gone)}
        for deleted in (item, earlier):
            assert _sealed_with(after[deleted]["encrypted_meta"]) == _sealed_with(before[deleted]["encrypted_meta"])
            assert after[deleted]["is_deleted"] and _served_copies_keys(db)[deleted] == own_key
        assert _served_copies_keys(db)[kept] == _sealed_with(after[kept]["encrypted_meta"]) == own_key
        if not current_key_held:
            assert bytes(after[gone]["encrypted_meta"]) == bytes(before[gone]["encrypted_meta"])
            assert after[gone]["version"] == before[gone]["version"]
        else:
            assert after[gone]["is_deleted"] and after[gone]["version"] == before[gone]["version"] + 1
            assert _sealed_with(after[gone]["encrypted_meta"]) == own_key
        assert _served_copies_keys(db)[gone] == (own_key if current_key_held else bobs_key)
        assert _trash_names(admin) == {item: "db", earlier: "old", gone: "gone"}

        # A new device of the account reads the whole trash and restores it.
        fresh = _vault(tmp_path / "admin3", "admin")
        cli._server_connect_flow(url, fresh, PASSWORD)
        # before: 'gone' unreadable there
        assert _trash_names(fresh) == {item: "db", earlier: "old", gone: "gone"}
        trash.restore_entry(fresh, gone)
        trash.restore_entry(fresh, item)
        assert fresh.get_field_value(gone, "password") == "gone-pw"
        assert fresh.get_field_value(item, "password") == "db-pw"
        assert fresh.get_field_value(kept, "password") == "kept-pw-2"
        assert _client(fresh, url).push()["conflicts"] == []

        # The account's other device takes the server's state, as the reseed asks.
        second_client = _client(second, url)
        second_client.full_resync(confirmed=True)
        assert second.get_field_value(gone, "password") == "gone-pw"
        assert second.get_field_value(item, "password") == "db-pw"
        assert _trash_names(second) == {earlier: "old"}

        # The key object sent is the account's: a password change wraps it
        # again with the rest (the server asks for every key object the
        # account owns), and the old password opens none of them.
        admin_client = _client(admin, url)
        admin_client.pull()
        change_keys(admin, PASSWORD, NEW_PASSWORD)
        assert admin_client.push()["conflicts"] == []
        admin.lock()
        admin.unlock(NEW_PASSWORD)
        assert admin.get_field_value(gone, "password") == "gone-pw"
        assert admin.get_field_value(item, "password") == "db-pw"
    finally:
        second.lock()
        if fresh is not None:
            fresh.lock()
