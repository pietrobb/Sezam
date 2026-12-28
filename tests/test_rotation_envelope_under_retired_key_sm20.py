"""Stateful test finding R16-Z SM20 (gate 16, SecondAdminMachine): new own keys
carried a grant under a folder key a re-key had since replaced.

Device A of the admin account removed the member, and its re-key replaced the
folder's key, while device B's new own keys were on their way with the member's
envelope under the old key. The server takes no live envelope under a key that
names no folder, so the change waited on every push. Now nothing waits: B
pulls, builds the change again from what the server has and sends that; the
removed member gets nothing.
"""

from __future__ import annotations

from sezam.vault import pending_states, revocation
from sezam.vault.sync_client import SyncClient
from tests.key_changes import change_keys, server_has_the_keys_of
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_member_review8 import _bob_envelopes_live
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


def test_new_keys_overtaken_by_a_rekey_are_built_again(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    laptop_client.push()
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()
    retired = phone.db.fetchone("SELECT id FROM deks WHERE node_id = ? AND scope = 'folder'", (folder,))["id"]

    # Between the phone's build of the change and its request the laptop removes Bob.
    sent, real = [], SyncClient._request

    def request(self, method, path, body=None, *args, **kwargs):
        if path == "/api/sync" and (body or {}).get("key_rotation"):
            sent.append({o["parent_ref"] for o in body["objects"]
                         if o["object_type"] == "envelope" and o.get("target_user_id") == bob_id})
            if len(sent) == 1:
                revocation.revoke_member(laptop, laptop_client, bob_id)
                assert not (pending_states.rekey_batch(laptop.db) or None)
        return real(self, method, path, body, *args, **kwargs)

    monkeypatch.setattr(SyncClient, "_request", request)
    change_keys(phone, PASSWORD, PASSWORD, rotate_identity=True)
    assert len(sent) == 2 and retired in sent[0] and not sent[1]
    assert server_has_the_keys_of(db, phone)
    assert not _bob_envelopes_live(db, bob_id)

    phone_client = _client(phone, url)
    assert phone_client.push()["conflicts"] == []
    assert phone_client.dirty_object_count() == 0
    assert {e["name"] for e in phone.list_entries(folder)} == {"vpn"}
    laptop.lock()
    phone.lock()
