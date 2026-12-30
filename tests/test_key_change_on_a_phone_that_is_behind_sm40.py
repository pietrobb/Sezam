"""Stateful test finding SM40: a key change on a device that is behind.

The phone was away while the laptop made a folder (a new DEK) and deleted an
entry. The phone's change must carry every active DEK, also the one it does
not know yet. Changed first and sent later, the change could never go out and
the phone never synced again. The change now pulls first.
"""

from __future__ import annotations

from sezam.vault import org_recovery_server
from sezam.vault.sync_client import KeyEpochStale
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices

import pytest


def test_a_password_changed_on_a_phone_that_is_behind_goes_out(
    server, tmp_path  # noqa: F811
):
    url, _db = server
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
    assert "g-pw" in str(phone.read_entry(entry))
    phone.lock()
    phone.unlock("phone-rec-sm40!")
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
