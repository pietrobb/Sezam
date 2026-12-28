"""Stateful test finding SM54: new own keys on a device the server compacted past.

Like SM40, but the phone's change also replaced its identity keys: it has to
carry the laptop's new folder DEK, and the pull for that one was a 410.
"""

from __future__ import annotations

from sezam.vault.sync_client import KeyEpochStale
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_tombstone_gc_orphans_r5k1 import _gc

import pytest


def test_identity_rotation_goes_out_after_the_server_compacted_past_the_device(
    server, tmp_path  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    doomed = laptop.create_entry(folder, "old", [{"key": "k", "value": "v"}])
    laptop_client.push()
    phone_client.pull()

    new_folder = laptop.create_node("G", parent_id=folder)
    entry = laptop.create_entry(new_folder, "vpn", [{"key": "password", "value": "g-pw", "sensitive": True}])
    laptop.delete_entry(doomed)
    laptop_client.push()
    _gc(db)

    # R11-P0-4: the 410 is no rollback; the pull takes the server's state
    # from 0 and the change goes out without a full resync.
    change_keys(phone, PASSWORD, "phone-pw-sm54!", rotate_identity=True)
    new_signing_pk = phone._keypair.signing_pk.hex()
    phone_client = _client(phone, url)
    assert "g-pw" in str(phone.read_entry(entry))
    user_id = phone._db.get_meta("user_id")
    keys = phone_client._request("GET", f"/api/users/{user_id}/keys", auth=True)
    assert keys["signing_pk"] == new_signing_pk

    with pytest.raises(KeyEpochStale):
        laptop_client.pull()
    laptop_client.adopt_rotated_key_material(laptop, "phone-pw-sm54!")
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    assert "g-pw" in str(laptop.read_entry(entry))
    laptop.lock()
    phone.lock()
