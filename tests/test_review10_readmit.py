"""Review 8595ec1 (low, R10-F step 6): a restore from before a member's identity
rotation cut off a member who has since lost the device with the rotated key.

The restored server knows only the key the log retired (K1); the log names K2,
which nobody holds any more. K1 may only read the log (capability run 300), and
member.keys needs K2's signature, so nothing let the member back in. Now an
admin's key-reset grant lets the K1 account send an identity rotation to fresh
keys (with the account password, as every rotation), and 'sezam team-log
readmit' (member.remove + member.add in one append, after the admin compared
the new fingerprint) re-keys the member's folders and grants them again.
"""

from __future__ import annotations


import pytest

from sezam.vault import team_migration
from tests.keys_changed_elsewhere import _confirming, _fingerprint, _lost_rotated_device, _pull_confirming
from tests.test_integration_client_server import _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review9_team_identity import _rotate
from tests.test_team_log_desktop import (  # noqa: F401
    _confirm_founder,
    _forget_server_cache,
    _found_with_bob,
    team,
)


def test_a_member_who_lost_the_rotated_device_is_readmitted(team, server, tmp_path):  # noqa: F811
    url, _ = server
    db, admin, _, bob, _ = team
    bob_id = bob.db.get_meta("user_id")
    admin_client, laptop, ops, item, own = _lost_rotated_device(team, url, tmp_path)

    admin_client.allow_key_reset(bob_id)  # the admin knows the member lost the device
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    _rotate(laptop, laptop_client, url).push()  # fresh keys K3, with the password
    fresh = _fingerprint(laptop)
    _confirming(lambda: admin_client.full_resync(confirmed=True), admin_client)  # 'the server went back'

    with pytest.raises(ValueError, match="not confirmed"):
        team_migration.readmit_member(admin, admin_client, bob_id, confirm_fingerprint=lambda fp: False)
    team_migration.readmit_member(admin, admin_client, bob_id, confirm_fingerprint=lambda fp: fp == fresh)

    state = admin_client.team_state()
    member = state.members[bob_id]
    assert member.active and member.signing_pk == bytes(laptop.keypair.signing_pk).hex()
    assert state.access[ops][bob_id] == "write"
    laptop_client = _client(laptop, url)
    _pull_confirming(laptop_client)
    assert laptop.get_field_value(item, "password") == "ops-pw"
    assert laptop.get_field_value(own, "password") == "own"
    written = laptop.create_entry(ops, "back-in", [{"key": "password", "value": "k3"}])
    result = laptop_client.push()
    assert written in [a["id"] for a in result["accepted"]], result  # (a member's audit rows stay 'admin only')
    _pull_confirming(admin_client)
    assert admin.get_field_value(written, "password") == "k3"


def test_the_retired_key_alone_still_cannot_rotate(team, server, tmp_path):  # noqa: F811
    """Without an admin's grant the K1 holder (maybe the thief the rotation was
    for) still only reads the log: no rotation to keys of its own."""
    url, _ = server
    admin_client, laptop, *_ = _lost_rotated_device(team, url, tmp_path)
    laptop_client = _client(laptop, url)
    with pytest.raises(RuntimeError, match="identity_key_retired|retired"):
        laptop_client.pull()
    with pytest.raises(RuntimeError, match="identity_key_retired|retired"):
        _rotate(laptop, laptop_client, url).push()
