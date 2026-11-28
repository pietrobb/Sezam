"""Review 9 E3 / R17-R9c (desktop): one item waiting for a key failed every sync.

Before a push, an unsent item sealed with a retired folder key is sealed again
with the folder's current key (SM26). When the shared core answers 'wait' (the
folder has a key this device does not hold yet), that item raised and the
error failed the whole push and every pull: nothing else went out. Now it
waits alone, is named in the push result, and the rest is sent.

Red on 5812cfb: python -m pytest -q tests/test_r17_r9c_desktop_reseal_wait.py
"""

from __future__ import annotations

from sezam.vault import revocation, sync_rekey
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


def _queued(vault, object_id: str) -> bool:
    return vault.db.fetchone(
        "SELECT 1 FROM outbox WHERE kind = 'write' AND object_id = ?", (object_id,)
    ) is not None


def _on_server(db, object_id: str) -> bool:
    return any(o["id"] == object_id for o in db._storage["vault_objects"])


def test_an_item_waiting_for_its_folders_key_does_not_hold_back_the_push(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop_client.push()
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()

    waiting = laptop.create_entry(folder, "new", [{"key": "password", "value": "after", "sensitive": True}])
    other = laptop.create_node("Other")
    unrelated = laptop.create_entry(other, "mine", [{"key": "password", "value": "x", "sensitive": True}])
    assert revocation.revoke_member(phone, phone_client, bob_id) == 1

    real_call = sync_rekey.sync_core.call

    def core_says_wait(op, **kw):
        answers = real_call(op, **kw)
        if op == "reseal_targets":
            return [{**a, "send": "wait"} for a in answers]
        return answers

    monkeypatch.setattr(sync_rekey.sync_core, "call", core_says_wait)
    laptop_client.pull()  # the pull reseals too (SM26): it waits there as well
    result = laptop_client.push()

    assert _on_server(db, unrelated) and _on_server(db, other)
    assert not _queued(laptop, unrelated)
    assert _queued(laptop, waiting) and not _on_server(db, waiting)
    assert waiting in result["reseal_waits"]
    assert "does not hold yet" in result["reseal_waits"][waiting]
    assert any("wait for their folder's new key" in line
               for _w, line in revocation.push_report(laptop, result))

    # The key arrives (the core answers as it really does): it goes out.
    monkeypatch.setattr(sync_rekey.sync_core, "call", real_call)
    result = laptop_client.push()
    assert not result.get("reseal_waits")
    assert _on_server(db, waiting) and not _queued(laptop, waiting)
    laptop.lock()
    phone.lock()
