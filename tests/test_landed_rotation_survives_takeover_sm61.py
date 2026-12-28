"""Stateful test finding SM61: landed new keys survive the next key change.

The laptop changed its keys, which seals Bob's envelope again as a new one;
the server took it, but no reply ever came. The phone took the keys over and
changed the password. Taking that change over, the laptop once dropped its
own change as one that never reached the server, with the new envelope; no
pull brought it again, so Bob's grant was on no device and revoking Bob left
it on the server. The laptop now learns all of it from the server.
"""

from __future__ import annotations

import pytest

from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_key_change_cut_everywhere import wire  # noqa: F401  (fixture)
from sezam.vault import revocation
from sezam.vault.key_change import NotConfirmed
from sezam.vault.sync_client import KeyEpochStale

NEW_PASSWORD = "pw-11-Sezam!"


def _bob_envelopes_local(vault, bob_id) -> set[str]:
    return {r["id"] for r in vault.db.fetchall(
        "SELECT id FROM access_envelopes WHERE user_id = ?", (bob_id,))}


def test_landed_rotation_is_kept_when_the_next_key_change_is_taken_over(
    server, tmp_path, monkeypatch, wire  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop_client.push()
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)

    wire.dead_after = True
    with pytest.raises(NotConfirmed):
        change_keys(laptop, PASSWORD, PASSWORD, rotate_identity=True)
    wire.heal()
    resealed = {o["id"] for o in _bob_envelopes_live(db, bob_id)}
    assert resealed and not resealed & _bob_envelopes_local(laptop, bob_id)

    try:
        phone_client.pull()
    except KeyEpochStale:
        pass
    phone_client.adopt_rotated_key_material(phone, PASSWORD)
    phone_client = _client(phone, url)
    change_keys(phone, PASSWORD, NEW_PASSWORD)
    phone_client = _client(phone, url)
    phone_client.push()
    assert {o["id"] for o in _bob_envelopes_live(db, bob_id)} == resealed

    laptop_client.adopt_rotated_key_material(laptop, NEW_PASSWORD)
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    laptop_client.push()
    assert _bob_envelopes_local(laptop, bob_id) == resealed
    assert {o["id"] for o in _bob_envelopes_live(db, bob_id)} == resealed
    laptop.lock()
    phone.lock()
