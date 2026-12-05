"""Stateful test (second admin, bg238): a key change the restored server lost, met by a pending re-key.

The laptop changed the password and the server took it; the server was then
restored from a backup made before. The laptop removed Bob and the re-key
failed to go out. Its push met the restore, ran the full-resync read that
resends what the server lost (SM39) and sent the re-key again without the
rollback check, at the key epoch the server no longer had: the server refused
it on every push ("Key epoch advance must include every active DEK"), since
this device counted the epoch as sent. Since R11-P0-4 that push is blocked
like the pull: the device takes over the server's key material with the
password the server has (SM12), drops the re-key, takes the full resync, and
the member is re-keyed again.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import pending_states
from sezam.vault import revocation
from sezam.vault.rekey_abandon import abandon_pending_rekey
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _restore, _two_devices
from tests.test_sync_state_machine import _fail_once


def test_rekey_push_after_a_restore_lost_the_key_change_takes_over_the_server_keys(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    laptop_client.push()
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    backup = copy.deepcopy(db._storage)

    laptop.change_password(PASSWORD, "new-pw-r6-bg238!")
    laptop_client.push()
    assert not laptop_client.has_pending_key_change()
    _restore(db, backup)
    undo = _fail_once(laptop_client, "POST", "/api/sync", "before")
    try:
        revocation.revoke_member(laptop, laptop_client, bob_id)
    except RuntimeError:
        pass
    finally:
        undo()
    assert (pending_states.rekey_batch(laptop.db) or None)

    # R11-P0-4: the server went back, so the push is blocked like the pull.
    assert laptop_client.push()["rollback_warning"]
    with pytest.raises(RuntimeError, match="abandon-rekey"):
        laptop_client.full_resync(confirmed=True)

    # The way out (SM12): the key material the server has, with its password;
    # the re-key is dropped, the full resync taken, and the member re-keyed.
    laptop_client.adopt_rotated_key_material(laptop, PASSWORD)
    assert abandon_pending_rekey(laptop_client)["requeued"]
    laptop_client.full_resync(confirmed=True)
    laptop_client.push()
    assert revocation.finish_queued_revocations(laptop, laptop_client) == {bob_id: 1}
    assert not (pending_states.rekey_batch(laptop.db) or None)
    laptop.lock()
    laptop.unlock(PASSWORD)
    laptop.lock()
    phone.lock()
