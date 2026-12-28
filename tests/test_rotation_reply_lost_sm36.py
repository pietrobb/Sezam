"""Stateful test finding SM36: an identity rotation that landed with its reply lost.

The laptop shared a folder with Bob and rotated its identity. The rotation
re-seals Bob's envelope as a new one and goes out as one atomic batch; the
server took it, but the reply never came. The next pull brought the re-sealed
envelope back, so it counted as held by the server and was no longer
collected, while the pending batch still required it: 'Atomic re-key batch is
missing 1 local object(s)' on every sync. Now the device asks the server which
keys it has and is done: Bob's envelopes went out once.
"""

from __future__ import annotations

from sezam.vault import revocation
from sezam.vault.sync_client import SyncClient
from tests.key_changes import change_keys, server_has_the_keys_of
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


def test_rotation_whose_reply_was_lost_closes_after_a_pull(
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
    before = {o["id"] for o in _bob_envelopes_live(db, bob_id)}

    real, lost = SyncClient._request, []

    def request(self, method, path, body=None, *args, **kwargs):
        answer = real(self, method, path, body, *args, **kwargs)
        if path == "/api/sync" and (body or {}).get("key_rotation"):
            lost.append(path)
            raise OSError("connection reset")
        return answer

    with monkeypatch.context() as m:
        m.setattr(SyncClient, "_request", request)
        change_keys(laptop, PASSWORD, PASSWORD, rotate_identity=True)
    assert len(lost) == 1 and server_has_the_keys_of(db, laptop)
    resealed = {o["id"] for o in _bob_envelopes_live(db, bob_id)}
    assert resealed and not resealed & before  # the new keys are on the server

    laptop_client = _client(laptop, url)
    laptop_client.pull()
    assert laptop_client.push()["conflicts"] == []
    assert {o["id"] for o in _bob_envelopes_live(db, bob_id)} == resealed
    laptop.lock()
    phone.lock()
