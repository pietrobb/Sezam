"""R11-P0-3 (review 11 of de4a8891), phone: a full resync's file could not be read after the next sync.

Bob's phone holds a new item in the team folder Ops, not yet sent, sealed
with the key the admin's re-key made, which Bob holds through the admin's
access envelope. The server is restored from a backup taken before the
re-key: the key's row and the envelope are gone. The full resync kept the
key for the unsent row, the next sync dropped it (no unsent row needed it any
more) and the file held no key: its import said the item cannot be read.
With a password change between the sync and the import the kept key was
under the old KEK as well (mobile/test/r11_phone_export_keys_test.dart).
"""

from __future__ import annotations

import copy

import pytest

from sezam.crypto.aead import encrypt_dek_wrap
from sezam.crypto.envelope_crypto import compute_fingerprint
from sezam.models import ulid_to_bytes
from sezam.vault import revocation
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import NEW_PASSWORD, PASSWORD
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_rollback_commit_token_sm7 import _restore
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _carol, _member, _ops

PHONE_TEST = "test/r11_phone_export_keys_test.dart"


@pytest.mark.parametrize(("password_change", "saved_elsewhere"), [(False, False), (True, False), (True, True)])
def test_a_full_resync_file_still_reads_after_the_next_sync(
    team, server, tmp_path, monkeypatch, password_change, saved_elsewhere,  # noqa: F811
):
    """R12-N7 (review 12 of d70aba5): a copy saved outside the app before the
    password change is not re-wrapped by it; its import opens it all the same."""
    url, db = server
    _, admin, admin_client, bob, _bob_client = team
    carol = _carol(url, admin_client, tmp_path, monkeypatch)
    carol_id = carol.db.get_meta("user_id")
    _found_with_bob(admin_client, bob)
    admin_client.append_team_log([("member.add", _member(carol))])
    carol.lock()
    ops = _ops(admin)
    revocation.grant_member(admin, admin_client, bob.db.get_meta("user_id"), ops, "write")
    revocation.grant_member(admin, admin_client, carol_id, ops, "read")
    # Bob reads the root's name too (resolveWriteDekId walks up to it), as in
    # test_review13_phone_member_unsent_rekey.
    root_key, raw_key = admin.dek_mgr.get_dek_for_node(admin.db.get_meta("root_node_id"))
    root_row = next(o for o in db._storage["vault_objects"] if o["id"] == root_key)
    payload = encrypt_dek_wrap(raw_key, bob.dek_mgr._kek, ulid_to_bytes(bob.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = admin_client._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))
    bob.lock()
    backup: dict = {}

    def rekeyed():
        backup.update(copy.deepcopy(db._storage))
        assert revocation.revoke_member(admin, admin_client, carol_id) == 1

    out = _phone(url, tmp_path, {
        "username": "bob", "password": PASSWORD, "new_password": NEW_PASSWORD, "ops": ops,
        "password_change": password_change, "saved_elsewhere": saved_elsewhere,
        "fingerprint": compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk),
    }, {"rekeyed": rekeyed, "restored": lambda: _restore(db, backup)}, PHONE_TEST)
    assert "All tests passed!" in out, out

    added = (tmp_path / "phone" / "added.txt").read_text(encoding="utf-8")
    [row] = [o for o in db._storage["vault_objects"] if o["id"] == added]
    assert row["parent_ref"] == ops and not row["is_deleted"]
