"""Stateful test finding SM31: a re-key pulled around a failed password change.

The laptop shared a folder with Bob; the phone removed him and changed the
password, but that request failed. A key made since, wrapped under the KEK the
server still has, was unreadable on the phone, which had already replaced that
KEK, and its change, which must carry every active DEK, was refused on every
push. Since step 3.1 a change the server did not take changes nothing here: the
key reads, and the change made again carries it.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from sezam.vault.key_change import NotConfirmed
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


def test_a_rekey_pulled_after_a_failed_password_change_is_readable_and_goes_with_the_next(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    laptop_client.push()
    phone_client.pull()
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)

    assert revocation.revoke_member(phone, phone_client, bob_id) == 1  # S6: it pulls the grant first
    real = SyncClient._request

    def fails(self, method, path, data=None, **kwargs):
        if path == "/api/sync" and (data or {}).get("key_rotation"):
            raise OSError("network down")
        return real(self, method, path, data, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(SyncClient, "_request", fails)
        with pytest.raises(NotConfirmed):
            change_keys(phone, PASSWORD, "phone-pw-sm31!")
    phone_client = _client(phone, url)

    result = revocation.push_with_queued_revocations(laptop, laptop_client)
    assert not result["rekeyed"].get(bob_id), result  # the phone re-keyed it (S6)
    phone_client.pull()
    assert "ops-pw" in str(phone.read_entry(entry))

    # The change made again carries the re-key's DEK, and the laptop takes it over.
    change_keys(phone, PASSWORD, "phone-pw-sm31!")
    with pytest.raises(KeyEpochStale):
        laptop_client.pull()
    laptop_client.adopt_rotated_key_material(laptop, "phone-pw-sm31!")
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    assert "ops-pw" in str(laptop.read_entry(entry))
    laptop.lock()
    phone.lock()
