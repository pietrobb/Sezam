"""R18 #513 (manual stateful-deep run 46488037634, second_admin): a device behind a rotation after a reseed.

The laptop rotated the account's identity key; the phone had not synced yet.
The server then lost its database and the laptop reseeded it. A reseed sends
the account's current keys but not the archived identity key with its
rotation certificate (user_key_archives), so the phone's login, signed with
the old key, is neither the account's key nor a certified archived one: the
server answers a plain 401 "Authentication failed" instead of "Identity key
rotated", and the phone never learns it should take the new keypair over with
the password. Every full resync and push stays on that 401.
"""

from __future__ import annotations

import pytest

from sezam.vault.reseed import reseed_server
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_key_bound_after_restore_sm18 import _rotate
from tests.test_rollback_commit_token_sm7 import _add, _names, _two_devices


@pytest.mark.xfail(
    strict=True,
    reason="R18 #513 open: a reseed does not restore the archived identity key, "
    "so a device behind the rotation gets 401 instead of IDENTITY_KEY_ROTATED",
)
def test_a_device_behind_a_rotation_takes_the_new_key_over_after_a_reseed(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    _add(laptop, "written before the rotation")
    assert _client(laptop, url).push()["accepted"]
    _rotate(laptop, url)

    _wipe(db)
    assert not reseed_server(laptop, url, PASSWORD)["conflicts"]

    user_id = phone.db.get_meta("user_id")
    phone_client = SyncClient(phone.db, url, phone.keypair, user_id)
    phone_client.set_dek_manager(phone.dek_mgr)
    with pytest.raises(KeyEpochStale):
        phone_client.authenticate()
    phone_client.adopt_rotated_key_material(phone, PASSWORD)
    phone_client.full_resync(confirmed=True)
    assert "written before the rotation" in _names(phone)
    phone.lock()
    laptop.lock()
