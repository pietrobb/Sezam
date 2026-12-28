"""Stateful test finding SM43: a reset with shares on top of new keys that landed.

The phone changed its identity keys; the server took them, but the reply never
came. The phone's password was then forgotten and reset with the shares. The
server refused that change on every push: 'An identity rotation needs new
keys'. The lost reply is now found out by the change itself, and the shares
still open this device afterwards.
"""

from __future__ import annotations

from sezam.vault import org_recovery_server
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_key_change_cut_everywhere import wire  # noqa: F401  (fixture)
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices

RECOVERED = "phone-rec-sm43!"


def test_org_recovery_goes_out_after_a_rotation_whose_reply_was_lost(
    server, tmp_path, wire  # noqa: F811
):
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    laptop_client.push()
    phone_client.pull()
    shares = org_recovery_server.setup_and_register(phone, PASSWORD, 2, 3).shares

    wire.lose_reply = True
    change_keys(phone, PASSWORD, PASSWORD, rotate_identity=True)
    wire.heal()

    phone.lock()
    phone.org_recovery(shares[:2], RECOVERED)
    phone_client = _client(phone, url)
    phone_client.push()
    phone_client.pull()
    phone.lock()
    phone.unlock(RECOVERED)
    assert "ops-pw" in str(phone.read_entry(entry))
    phone.lock()
    laptop.lock()
