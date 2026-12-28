"""Review f474fc4 (R18) L8, replay case 6: an identity rotation on one device
while another device of the account writes a new version of an object the old
key signs (TeamLogMachine: C's org_recovery_setup audit record went out again
at version 2).

The rotation vouches only for a version this device holds (R17-N1): the
phone held version 1, so its lists left version 2 out and the server refused
it with a raw 409 key_vouchers_incomplete on every push. The change pulls
before it is built, and once more when the server says that it moved on.
"""

from __future__ import annotations

import pytest

from sezam.vault import key_change
from tests.key_changes import change_keys, server_has_the_keys_of
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


@pytest.mark.parametrize("when", ["before the change", "while it is sent"])
def test_a_rotation_lands_after_a_sibling_wrote_a_new_version(server, tmp_path, monkeypatch, when):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    entry_id = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    laptop_client.push()
    _client(phone, url).pull()
    held = phone.keypair.signing_pk

    def sibling_writes():
        """The laptop, still on the old key, writes version 2 of the entry."""
        laptop.update_entry(entry_id, fields=[{"key": "password", "value": "v2", "sensitive": True}])
        assert laptop_client.push()["conflicts"] == []

    sent = []
    if when == "before the change":
        sibling_writes()
    real = key_change._deliver

    def deliver(client, new, body):
        sent.append(body)
        if when == "while it is sent" and len(sent) == 1:
            sibling_writes()
        return real(client, new, body)

    monkeypatch.setattr(key_change, "_deliver", deliver)
    change_keys(phone, PASSWORD, PASSWORD, rotate_identity=True)
    assert len(sent) == (1 if when == "before the change" else 2)
    assert phone.keypair.signing_pk != held and server_has_the_keys_of(db, phone)
    phone_client = _client(phone, url)
    phone_client.pull()
    assert phone_client.dirty_object_count() == 0
    assert phone.get_field_value(entry_id, "password") == "v2"
    laptop.lock()
    phone.lock()
