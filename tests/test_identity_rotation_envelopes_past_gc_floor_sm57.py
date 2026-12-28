"""Stateful test finding SM57: SM54 with a folder shared with a member.

The phone was away while the laptop shared another folder with Bob and the
server collected a tombstone past the phone's checkpoint. New own keys leave
every envelope of the account behind: the change must seal again all of them,
also the one the laptop made, or Bob loses that folder.
"""

from __future__ import annotations

from sezam import cli
from sezam.crypto.envelope_crypto import open_envelope
from sezam.vault import revocation
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_tombstone_gc_orphans_r5k1 import _gc


def test_identity_rotation_with_shared_folder_goes_out_after_the_server_compacted(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    doomed = laptop.create_entry(folder, "old", [{"key": "k", "value": "v"}])
    laptop_client.push()

    invitation = laptop_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    bob = _vault(tmp_path / "bob", "bob")
    cli._server_register_and_upload(
        url, bob, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash")
    )
    bob_id = bob.db.get_meta("user_id")
    bob_sk = bytes(bob.keypair.encryption_sk)
    bob.lock()
    laptop_client.approve_user(bob_id)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()

    other = laptop.create_node("G", parent_id=laptop.db.get_meta("root_node_id"))
    entry = laptop.create_entry(other, "vpn", [{"key": "password", "value": "g-pw", "sensitive": True}])
    laptop.delete_entry(doomed)
    laptop_client.push()
    revocation.grant_member(laptop, laptop_client, bob_id, other, confirm_fingerprint=lambda _fp: True)
    _gc(db)

    # R11-P0-4: the 410 is no rollback; the pull takes the server's state
    # from 0 and the change goes out without a full resync.
    change_keys(phone, PASSWORD, "phone-pw-sm57!", rotate_identity=True)
    new_encryption_pk = bytes(phone._keypair.encryption_pk)
    assert "g-pw" in str(phone.read_entry(entry))
    envelopes = [
        o for o in db._storage["vault_objects"]
        if o["object_type"] == "envelope" and not o.get("is_deleted")
        and o.get("target_user_id") == bob_id
    ]
    assert len(envelopes) == 2  # both folders, the one the laptop shared meanwhile too
    for envelope in envelopes:
        open_envelope(bytes(envelope["payload"]), bob_sk, new_encryption_pk)
    laptop.lock()
    phone.lock()
