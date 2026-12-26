"""R13 d14-sa (deep run on 8ae294a, SecondAdminMachine): an item below a folder a full resync takes to seal again.

A device that missed a re-key of folder F reseeded the server: it sent its
copy of the subfolder Sub, whose name is sealed with F's key from before the
re-key, and an item in Sub that it had changed. Every client refuses Sub's
copy ('sealed with an old key generation'); the full resync of another
device of the account took it as it is, to seal it again on F's current key
(R16-N21, _writes_to_reseal_on_retired_keys). The item, sealed with Sub's own
current key, was refused only for being below a refused folder, and stayed
refused: the full resync kept this device's own older copy of it (R16-N8,
kept_sent) and queued it on the server's newer copy. Its push then either
superseded the other device's change with the older copy, or, once the next
pull let the server's copy in, was a version conflict on every push: one
local change for good, 'sezam push' named as the way out and never sending
it.

Now what is below a folder taken there is judged again on its own, with that
folder taken, as the next pull judges a write held below a folder that is no
longer refused: the server's copy of the item comes in, and nothing is
queued. A copy that is refused on its own stays refused (second test).
"""

from __future__ import annotations

import copy

from sezam.vault import outbox, revocation
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401
from tests.test_unsent_under_rekeyed_folder_sm26 import _sealed_with


def _row(db, object_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == object_id)


def _serve(db, copies: dict) -> None:
    """The server holds these copies again (a reseed by a device that held them)."""
    for object_id, stale in copies.items():
        row = _row(db, object_id)
        row.clear()
        row.update(copy.deepcopy(stale))


def _value(vault, entry: str) -> str:
    return vault.read_entry(entry)["fields"][0]["value"]


def test_the_item_below_a_folder_taken_to_seal_again_is_the_servers(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    sub = laptop.create_node("Sub", parent_id=folder)
    entry = laptop.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    bob_id = invite_bob(url, laptop_client, tmp_path, monkeypatch)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()
    before_the_rekey = copy.deepcopy(_row(db, sub))
    old_key = _sealed_with(db, sub)

    assert revocation.revoke_member(phone, phone_client, bob_id) == 1
    new_key = _sealed_with(db, sub)
    assert new_key != old_key
    laptop_client.pull()
    phone.update_entry(entry, fields=[{"key": "password", "value": "phone-edit", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    server_copy = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    assert server_copy[0] == 2

    # The server holds Sub as a device that missed the re-key sent it.
    _serve(db, {sub: before_the_rekey})
    assert _sealed_with(db, sub) == old_key
    laptop_client.full_resync(confirmed=True)

    # The server's copy of the item, not the laptop's older one queued on it.
    assert _value(laptop, entry) == "phone-edit"
    assert not outbox.has_write(laptop.db, entry)
    for _ in range(2):
        assert laptop_client.push()["conflicts"] == []
        laptop_client.pull()
    assert not outbox.has_write(laptop.db, entry)
    assert (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == server_copy
    assert _sealed_with(db, sub) == new_key  # the folder taken was sealed again
    phone_client.pull()
    assert _value(phone, entry) == "phone-edit"
    assert _value(laptop, entry) == "phone-edit"
    laptop.lock()
    phone.lock()


def test_a_copy_below_a_taken_folder_refused_on_its_own_stays_refused(team, server):  # noqa: F811
    """What the fix relies on: the copies below the folder taken are judged
    again, not taken with it. Bob wrote an item while the log let him; the
    admin changed it and removed Bob, which re-keyed the folder and its parent.
    A reseed brings back Sub and Bob's copy of the item, both sealed with the
    keys before the re-key. Bob's copy is refused on its own (a removed
    member's write on a retired key): the admin's own copy stays and goes
    back. Taken along with its folder, Bob's copy replaced the admin's change
    and the removed member's write was sealed again as the admin's."""
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    folder = admin.create_node("F")
    sub = admin.create_node("Sub", parent_id=folder)
    assert admin_client.push()["conflicts"] == []
    bob_id, admin_id = bob.db.get_meta("user_id"), admin.db.get_meta("user_id")
    for node in (folder, sub):
        revocation.grant_member(admin, admin_client, bob_id, node, "write")
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    item = bob.create_entry(sub, "bobs", [{"key": "password", "value": "bob"}])
    assert [c for c in bob_client.push()["conflicts"] if c["error"] != "admin only"] == []
    admin_client.pull()
    assert _value(admin, item) == "bob"
    stale = {object_id: copy.deepcopy(_row(db, object_id)) for object_id in (sub, item)}
    assert stale[item]["signature_user_id"] == bob_id
    stale_key = _sealed_with(db, item)

    admin.update_entry(item, fields=[{"key": "password", "value": "admin-edit"}])
    assert admin_client.push()["conflicts"] == []
    assert revocation.revoke_member(admin, admin_client, bob_id) == 2
    assert admin_client.push()["conflicts"] == []
    admin_client.pull()

    _serve(db, stale)
    admin_client.full_resync(confirmed=True)
    assert _value(admin, item) == "admin-edit"
    for _ in range(2):
        assert admin_client.push()["conflicts"] == []
        admin_client.pull()
    assert _row(db, item)["signature_user_id"] == admin_id
    assert _sealed_with(db, item) != stale_key  # on the key after the removal
    admin.dek_mgr._dek_cache.clear()
    assert _value(admin, item) == "admin-edit"
    assert not outbox.has_write(admin.db, item)
