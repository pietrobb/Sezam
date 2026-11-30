"""Review f474fc4 (R18) L8, replay case 6: an identity rotation queued on one
device while another device of the account wrote a new version of an object
the old key signs (TeamLogMachine: C's org_recovery_setup audit record went
out again at version 2).

The rotation vouches only for a version this device holds (R17-N1): the
phone held version 1, so its lists left version 2 out and the server refused
the push with a raw 409 key_vouchers_incomplete on every push, until the user
happened to pull. As for a key change missing folder keys made elsewhere
(SM40), the push pulls the new version and sends the rotation once more.
"""

from __future__ import annotations

from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_sync_state_machine import _fail_once, _injected


def test_a_queued_rotation_lands_after_a_sibling_wrote_a_new_version(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    entry_id = entry if isinstance(entry, str) else entry["id"]
    laptop_client.push()
    _client(phone, url).pull()

    # The phone rotates its identity; the push does not go through.
    phone_client = _client(phone, url)
    phone_client.prepare_key_change()
    phone.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    phone_client = _client(phone, url)
    undo = _fail_once(phone_client, "POST", "/api/sync", "before")
    try:
        phone_client.push()
    except Exception as exc:  # noqa: BLE001
        assert _injected(exc), exc
    finally:
        undo()

    # The laptop, still on the old key, writes version 2 of the entry.
    laptop.update_entry(entry_id, fields=[{"key": "password", "value": "v2", "sensitive": True}])
    laptop_client.push()

    # The phone pushes without pulling first.
    _client(phone, url).push()
    phone_client = _client(phone, url)
    phone_client.pull()
    assert not phone_client.has_pending_key_change()
    assert phone_client.dirty_object_count() == 0
    laptop.lock()
    phone.lock()
