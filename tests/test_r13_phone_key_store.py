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

import pytest

from sezam import teamlog
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.crypto.envelope_crypto import compute_fingerprint
from sezam.models import ulid_to_bytes
from sezam.vault import revocation
from tests.key_changes import change_keys
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import NEW_PASSWORD, PASSWORD, _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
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


def test_the_phone_key_store_guards(team, server, tmp_path):  # noqa: F811
    """Review 1 of the phone package (B1): the guards of the phone's store.
    Bob's phone opens Ops through the envelope and an own-KEK copy alike (kept
    as 'envelope', bound to the log's record), and Dev through an own-KEK copy
    of the admin's key only (C5a: kept unbound, inert under the log). The
    server loses the copies and the envelope: Ops still reads from the store,
    Dev does not. A contested Ops (the own-KEK copy holds another key) is
    not read from the store either. While the log is refused (a damaged
    copy) the store gives nothing, not even Dev's unbound row whose mirror
    rows are gone (INV-7). Runs mobile/test/r13_phone_key_store_guards_test.dart."""
    url, db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    bob_id = bob.db.get_meta("user_id")
    ops = _ops(admin)
    admin.create_entry(ops, "anchor-secret", [{"key": "password", "value": "must-stay-sealed"}])
    assert client.push()["conflicts"] == []
    revocation.grant_member(admin, client, bob_id, ops, "read")
    dev = admin.create_node("Dev")
    revocation.grant_member(admin, client, bob_id, dev, "read")
    admin.create_entry(dev, "dev-secret", [{"key": "password", "value": "dev-pw"}])
    assert client.push()["conflicts"] == []
    key = teamlog.current_key(client.team_state(), ops)
    dev_key = teamlog.current_key(client.team_state(), dev)
    rows = db._storage["vault_objects"]
    originals = {}
    bob_kek, bob_kek_id = bytes(bob.dek_mgr._kek), ulid_to_bytes(bob.dek_mgr.kek_dek_id)

    def under_bob(dek_id, raw):
        """The server's key row of ``dek_id`` now holds ``raw`` under Bob's KEK."""
        row = next(o for o in rows if o["id"] == dek_id)
        originals.setdefault(dek_id, {f: row[f] for f in ("payload", "payload_hash", "client_signature")})
        payload = encrypt_dek_wrap(raw, bob_kek, bob_kek_id, ulid_to_bytes(dek_id), version=row["version"])
        signed = client._make_sync_object(dek_id, "dek", payload, parent_ref=row.get("parent_ref"),
                                          version=row["version"])
        row.update(payload=payload, payload_hash=signed["payload_hash"],
                   client_signature=bytes.fromhex(signed["signature"]))

    def restored(dek_id):
        next(o for o in rows if o["id"] == dek_id).update(originals[dek_id])

    def envelopes(dek_id):
        return [o for o in rows if o["object_type"] == "envelope" and o["target_user_id"] == bob_id
                and o["parent_ref"] == dek_id]

    # Bob reads the root's name too (the phone needs a root folder).
    under_bob(*admin.dek_mgr.get_dek_for_node(admin.db.get_meta("root_node_id")))
    # Ops: the envelope and an own-KEK copy give the same key.
    assert admin.dek_mgr.get_dek_for_node(ops)[0] == key
    under_bob(key, admin.dek_mgr.get_dek_for_node(ops)[1])
    # Dev: only an own-KEK copy of the admin's key, no envelope.
    assert admin.dek_mgr.get_dek_for_node(dev)[0] == dev_key
    under_bob(dev_key, admin.dek_mgr.get_dek_for_node(dev)[1])
    for row in envelopes(dev_key):
        rows.remove(row)
    ops_envelope = envelopes(key)
    assert len(ops_envelope) == 1
    bob.lock()

    def lost():
        rows.remove(ops_envelope[0])
        restored(key)
        restored(dev_key)

    def contested():
        under_bob(key, bytes(range(32)))
        rows.append(ops_envelope[0])

    def uncontested():
        restored(key)

    def dev_gone():
        rows.remove(next(o for o in rows if o["id"] == dev_key))

    out = _phone(url, tmp_path, {
        "username": "bob", "password": PASSWORD, "key": key, "dev_key": dev_key, "ops": ops,
        "admin_id": admin.db.get_meta("user_id"),
        "fingerprint": compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk),
    }, {"lost": lost, "contested": contested, "uncontested": uncontested, "dev_gone": dev_gone},
        "test/r13_phone_key_store_guards_test.dart")
    assert "All tests passed!" in out, out


@pytest.mark.parametrize("mode", ["locked", "unlocked"])
def test_the_phone_takes_over_a_password_changed_elsewhere_with_its_kept_keys(
    team, server, tmp_path, mode,  # noqa: F811
):
    """D2 (review 1 of the phone package, N1): Bob changes the password on his
    desktop; his phone takes it over, locked (unlockWithPassword with the new
    and the previous password) or unlocked (adoptPasswordChangedElsewhere).
    Every kept row moves under the new KEK; the old one opens none. Before,
    the locked takeover moved only when an own key row did not open, and a
    phone without one kept its store under the old KEK. Runs
    mobile/test/r13_phone_key_store_takeover_test.dart."""
    url, db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    ops = _ops(admin)
    admin.create_entry(ops, "anchor-secret", [{"key": "password", "value": "must-stay-sealed"}])
    assert client.push()["conflicts"] == []
    bob_id = bob.db.get_meta("user_id")
    revocation.grant_member(admin, client, bob_id, ops, "read")
    key = teamlog.current_key(client.team_state(), ops)
    root_key, raw_key = admin.dek_mgr.get_dek_for_node(admin.db.get_meta("root_node_id"))
    root_row = next(o for o in db._storage["vault_objects"] if o["id"] == root_key)
    payload = encrypt_dek_wrap(raw_key, bob.dek_mgr._kek, ulid_to_bytes(bob.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = client._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))

    rows = db._storage["vault_objects"]

    def changed():
        _confirm_founder(admin, bob)
        rows.remove(root_row)  # the phone's alone: no key row of his own, his desktop never held it
        change_keys(bob, PASSWORD, NEW_PASSWORD)
        bob.unlock(NEW_PASSWORD)
        _client(bob, url).push()
        rows.append(root_row)
        bob.lock()

    def lost():
        gone = [o for o in rows if o["object_type"] == "envelope" and o["target_user_id"] == bob_id]
        assert [o["parent_ref"] for o in gone] == [key]
        for row in gone:
            rows.remove(row)

    out = _phone(url, tmp_path, {
        "username": "bob", "password": PASSWORD, "new_password": NEW_PASSWORD, "key": key, "mode": mode,
        "fingerprint": compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk),
    }, {"changed": changed, "lost": lost}, "test/r13_phone_key_store_takeover_test.dart")
    assert "All tests passed!" in out, out


@pytest.mark.parametrize("mode", ["import", "behind"])
def test_the_phone_moves_its_kept_keys_with_every_kek_move(team, server, tmp_path, mode):  # noqa: F811
    """D2 (review 2 of the phone package, B1). ``import``: Bob's phone holds
    no own key row in its mirror (Bob never pushed one; a phone whose server
    lost them in a restore is the same after its full resync). Bob imports a
    .sezam-key of his keypair under another salt. Every kept row moves under
    the backup's KEK; the old one opens none, nothing is quarantined, and after the server
    loses the envelope Ops still reads. Before, _moveVaultToBackupKek moved
    nothing when no own key row needed it: the store stayed under the old
    KEK and its next keep quarantined the very keys it held (x1).
    ``behind``: a store under a KEK neither password derives does not make a
    plain unlock ask for the previous password (no lockout). Runs
    mobile/test/r13_phone_key_store_import_test.dart."""
    url, db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    ops = _ops(admin)
    admin.create_entry(ops, "anchor-secret", [{"key": "password", "value": "must-stay-sealed"}])
    assert client.push()["conflicts"] == []
    bob_id = bob.db.get_meta("user_id")
    revocation.grant_member(admin, client, bob_id, ops, "read")
    key = teamlog.current_key(client.team_state(), ops)
    rows = db._storage["vault_objects"]
    root_key, raw_key = admin.dek_mgr.get_dek_for_node(admin.db.get_meta("root_node_id"))
    root_row = next(o for o in rows if o["id"] == root_key)
    payload = encrypt_dek_wrap(raw_key, bob.dek_mgr._kek, ulid_to_bytes(bob.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = client._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))
    bob.lock()

    def lost():
        gone = [o for o in rows if o["object_type"] == "envelope" and o["target_user_id"] == bob_id]
        assert [o["parent_ref"] for o in gone] == [key]
        for row in gone:
            rows.remove(row)

    out = _phone(url, tmp_path, {
        "username": "bob", "password": PASSWORD, "key": key, "mode": mode,
        "fingerprint": compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk),
    }, {"lost": lost} if mode == "import" else {},
        "test/r13_phone_key_store_import_test.dart")
    assert "All tests passed!" in out, out
