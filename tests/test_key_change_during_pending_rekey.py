"""Review 526419e V4: a password change made while a member re-key was pending.

The next push sent both in one batch and the server refused it with 409 on
every sync; dropping the new password was the only way out, and after a Shamir
recovery that needs the forgotten one: locked out for good. The password
change waits for the re-key; a reset with the printed shares sends it first,
or drops it and queues the member.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from sezam.vault.crud import Vault
from sezam.vault.org_recovery_server import setup_and_register
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    server,
)
from tests.test_rekey_rebase_review8 import _assert_member_cut_off, _folder_shared_with_member

NEW = "a-new-password-1!"


def test_password_change_waits_for_the_pending_rekey(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone, folder, _entry, old_dek, member_id = _folder_shared_with_member(url, tmp_path, db)
    assert laptop.rekey_after_revocation(member_id) == 1

    with pytest.raises(ValueError, match="abandon-rekey"):
        change_keys(laptop, PASSWORD, NEW)

    client = _client(laptop, url)
    assert client.push()["conflicts"] == []
    _assert_member_cut_off(db, laptop, folder, old_dek, member_id)
    change_keys(laptop, PASSWORD, NEW)
    assert client.push()["conflicts"] == []
    assert laptop.db.get_meta("last_pushed_key_epoch") == laptop.db.get_meta("key_epoch")
    laptop.lock()
    phone.lock()


def test_shamir_recovery_with_a_pending_rekey_still_syncs(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone, folder, _entry, old_dek, member_id = _folder_shared_with_member(url, tmp_path, db)
    shares = setup_and_register(laptop, PASSWORD, 2, 3).shares
    assert laptop.rekey_after_revocation(member_id) == 1
    laptop.lock()

    recovered = Vault(tmp_path / "laptop")
    recovered.org_recovery(shares[:2], NEW)
    recovered.lock()
    recovered.unlock(NEW)
    try:
        client = _client(recovered, url)
        assert client.push()["conflicts"] == []
        assert revocation.queued_revocations(recovered) == []
        _assert_member_cut_off(db, recovered, folder, old_dek, member_id)
    finally:
        recovered.lock()
        phone.lock()
