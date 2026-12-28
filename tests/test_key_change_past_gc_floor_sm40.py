"""Stateful test finding SM40: a key change on a device the server compacted past.

The phone was away while the laptop made a folder (a new DEK) and deleted an
entry, and the server collected that tombstone past the phone's checkpoint.
The phone's change must carry every active DEK, but the pull for the new one
was a 410 (full resync required). Changed first and sent later, the change
could never go out and the phone never synced again. The change now pulls
first; that pull takes the server's state from 0.
"""

from __future__ import annotations

from sezam.vault import org_recovery_server
from sezam.vault.sync_client import KeyEpochStale
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_tombstone_gc_orphans_r5k1 import _gc

import pytest


def test_password_change_goes_out_after_the_server_compacted_past_the_device(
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
    change_keys(phone, PASSWORD, "phone-pw-sm40!")
    assert "g-pw" in str(phone.read_entry(entry))

    with pytest.raises(KeyEpochStale):
        laptop_client.pull()
    laptop_client.adopt_rotated_key_material(laptop, "phone-pw-sm40!")
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    assert "g-pw" in str(laptop.read_entry(entry))
    laptop.lock()
    phone.lock()


def test_org_recovery_takes_in_a_folder_key_made_elsewhere(server, tmp_path):  # noqa: F811
    """It was refused for the new folder's DEK, and the user forgot the
    password every other way out needs."""
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    shares = org_recovery_server.setup_and_register(phone, PASSWORD, 2, 3).shares
    new_folder = laptop.create_node("G", parent_id=_folder(laptop))
    entry = laptop.create_entry(new_folder, "vpn", [{"key": "password", "value": "g-pw", "sensitive": True}])
    laptop_client.push()

    phone.lock()
    phone.org_recovery(shares[:2], "phone-rec-sm40!")
    phone_client = _client(phone, url)
    phone_client.push()
    assert "g-pw" in str(phone.read_entry(entry))
    with pytest.raises(KeyEpochStale):
        laptop_client.pull()
    laptop_client.adopt_rotated_key_material(laptop, "phone-rec-sm40!")
    _client(laptop, url).pull()
    assert "g-pw" in str(laptop.read_entry(entry))
    laptop.lock()
    phone.lock()


def test_org_recovery_goes_out_after_the_server_compacted_past_the_device(
    server, tmp_path  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    doomed = laptop.create_entry(folder, "old", [{"key": "k", "value": "v"}])
    laptop_client.push()
    phone_client.pull()
    shares = org_recovery_server.setup_and_register(phone, PASSWORD, 2, 3).shares

    new_folder = laptop.create_node("G", parent_id=folder)
    entry = laptop.create_entry(new_folder, "vpn", [{"key": "password", "value": "g-pw", "sensitive": True}])
    laptop.delete_entry(doomed)
    laptop_client.push()
    _gc(db)

    phone.lock()
    phone.org_recovery(shares[:2], "phone-rec-sm40!")
    assert "g-pw" in str(phone.read_entry(entry))
    phone.lock()
    phone.unlock("phone-rec-sm40!")
    assert "g-pw" in str(phone.read_entry(entry))
    laptop.lock()
    phone.lock()
