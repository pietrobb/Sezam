"""R1 on the phone (plan 3.7 / WP10, review C11; operator hard rule: no x1
may stay open).

Bob's phone reads the team folder Ops through the admin's access envelope.
The server then loses the envelope (a restore or a reseed without it) while
the confirmed log still lets Bob hold the key. The phone's full resync
deleted every row of its mirror (DatabaseService.replaceSnapshotAndCommit-
Checkpoint) and rebuilt its keys from what was left: Ops could not be read
on the phone any more, for good. The key is now kept in an append-only store
before anything prunes what opens it, and a password change re-wraps it (D2).
Runs mobile/test/r13_phone_key_store_test.dart against the real server.
"""

from __future__ import annotations

from sezam import teamlog
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.crypto.envelope_crypto import compute_fingerprint
from sezam.models import ulid_to_bytes
from sezam.vault import revocation
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import NEW_PASSWORD, PASSWORD
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops

PHONE_TEST = "test/r13_phone_key_store_test.dart"


def test_the_phone_keeps_a_team_key_through_a_full_resync_and_a_password_change(
    team, server, tmp_path,  # noqa: F811
):
    url, db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    ops = _ops(admin)
    admin.create_entry(ops, "anchor-secret", [{"key": "password", "value": "must-stay-sealed"}])
    assert client.push()["conflicts"] == []
    bob_id = bob.db.get_meta("user_id")
    revocation.grant_member(admin, client, bob_id, ops, "read")
    key = teamlog.current_key(client.team_state(), ops)
    # Bob reads the root's name too (the phone needs a root folder), as in
    # test_r11_phone_export_keys.
    root_key, raw_key = admin.dek_mgr.get_dek_for_node(admin.db.get_meta("root_node_id"))
    root_row = next(o for o in db._storage["vault_objects"] if o["id"] == root_key)
    payload = encrypt_dek_wrap(raw_key, bob.dek_mgr._kek, ulid_to_bytes(bob.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = client._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))
    bob.lock()

    def lost():
        rows = db._storage["vault_objects"]
        gone = [o for o in rows if o["object_type"] == "envelope" and o["target_user_id"] == bob_id]
        assert [o["parent_ref"] for o in gone] == [key]
        for row in gone:
            rows.remove(row)

    def withdrawn():
        client.append_team_log([("access.set", {"folder": ops, "user_id": bob_id, "level": None})])

    out = _phone(url, tmp_path, {
        "username": "bob", "password": PASSWORD, "new_password": NEW_PASSWORD, "key": key, "ops": ops,
        "fingerprint": compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk),
    }, {"lost": lost, "withdrawn": withdrawn}, PHONE_TEST)
    assert "All tests passed!" in out, out


def test_the_phone_key_store_rules(tmp_path):
    """mobile/test/key_store_test.dart (no server): append-only, C7, the
    core's decision with the shared vectors (INV-9), D2's re-wrap, a full
    resync without the key rows."""
    _phone("http://127.0.0.1:9", tmp_path, {}, {}, "test/key_store_test.dart")
