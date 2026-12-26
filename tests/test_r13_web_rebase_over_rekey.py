"""N4 (sadk2 reviews 1 and 2): a queued web edit rebased over a re-key that changed nothing.

The page queued an edit of an item in a shared folder (the network was down).
An admin then removed a member, which re-keys the folder and seals its items
again one version up: the same content under the new key. The page met that
version above its edit's base and called it a sync conflict ("modified on the
server"): Retry could never succeed, there was no "keep mine", and "Use the
server's version" exported the edit and dropped it (re-imported, the same
conflict came back). The desktop and the phone let the user keep the change.

Now the page opens the newer server copy and the copy its edit was made on
(the base it kept), and when both hold the same content (alive, parent and
every decrypted field) it seals the edit again on top of the server's version,
under the folder's current key the shared core names, and sends it with the
server's version check. The comparison is of the plaintexts the page opens
itself, never of anything the server says about the copy. A real change on
the server stays a conflict, as before.
"""

from __future__ import annotations

import copy
import json

import pytest

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}


def _shared(url, tmp_path):
    """Ops with vpn, shared with Alice (stays) and Bob (removed later); the
    admin's page signed in and holding the server's copy of vpn."""
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Ops")
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id = _logged_member(url, tmp_path, laptop, "bob")
    _share_with_logged_member(url, laptop, alice_id, folder)
    _share_with_logged_member(url, laptop, bob_id, folder)
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    tab = WebTab(url, tmp_path / "tab.log")
    assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
    return laptop, alice, alice_id, bob_id, folder, entry, old_dek, tab


def _queue_edit(tab, entry, value):
    saved = tab.do("save_object", mode="entry", id=entry,
                   fields=[{"key": "password", "value": value}], fail=OFFLINE)
    assert saved["view"]["dirty"] == [entry], saved


def _remove_bob(laptop, url, folder, old_dek, bob_id):
    desk = _client(laptop, url)
    desk.pull()
    assert revocation.revoke_member(laptop, desk, bob_id) == 1
    new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    assert new_dek != old_dek
    return desk, new_dek


def _real_edit(laptop, url, entry):
    """Another device's real change of vpn (the admin's desktop here; another
    writer's is the same to the page: a newer signed copy it opens)."""
    desk = _client(laptop, url)
    desk.pull()
    laptop.update_entry(entry, fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    assert desk.push()["conflicts"] == []


def _bob_gets_nothing(db, bob_id, new_dek):
    for obj in db._storage["vault_objects"]:
        if obj["object_type"] == "envelope" and obj.get("target_user_id") == bob_id:
            assert obj["is_deleted"] or obj.get("parent_ref") != new_dek, obj


def test_a_queued_edit_goes_out_over_a_revocation_re_key(server, tmp_path):  # noqa: F811
    """Red on the parent: the re-key's copy is a conflict, Retry fails on it for good."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        rekeyed_at = _server_object(db, entry)["version"]
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert _server_object(db, entry)["version"] > rekeyed_at  # the re-key sealed vpn again
        assert _server_entry_dek(db, entry) == new_dek

        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        assert not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    # Sealed under the folder's current key: Bob's old key opens nothing new.
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == "web-edit"  # the folder's name is sealed above her
    laptop.lock()
    alice.lock()


def test_retry_alone_rebases_over_the_re_key(server, tmp_path):  # noqa: F811
    """The same without a refresh first: Retry meets the re-key itself."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    laptop.lock()
    alice.lock()


def test_another_devices_edit_stays_a_conflict(server, tmp_path):  # noqa: F811
    """Attack: the newer server copy holds a real change (another edit). The
    page does not overwrite it: a conflict, as before; nothing is sent."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        held = _server_object(db, entry)["version"]
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        retried = tab.do("retry")
        assert retried["error"] and "modified on the server" in retried["error"], retried
        assert retried["view"]["conflicts"] == [entry], retried
        assert _server_object(db, entry)["version"] == held
    finally:
        tab.kill()
    _client(laptop, url).pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "desk-edit"
    laptop.lock()
    alice.lock()


def test_a_re_key_of_another_devices_edit_stays_a_conflict(server, tmp_path):  # noqa: F811
    """Attack: another device's real edit, then the re-key sealed it again. The newest
    copy only re-keyed the one before it, but that one is not what the page's
    edit was made on: the page compares with its own base, so it stays a
    conflict and that edit is not overwritten."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        assert tab.do("refresh")["view"]["conflicts"] == [entry]  # the page holds the edited copy
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        held = _server_object(db, entry)["version"]
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [entry], retried
        assert _server_object(db, entry)["version"] == held
    finally:
        tab.kill()
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "desk-edit"
    laptop.lock()
    alice.lock()


def test_keep_mine_over_another_devices_edit_and_a_re_key(server, tmp_path):  # noqa: F811
    """The web's "Keep my changes" (the user's explicit choice, as the desktop's
    'keep local' and the phone's): a real edit elsewhere and a re-key on top;
    the page's edit goes on top of the server's version, under the folder's
    current key, and the removed member gets nothing."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        assert refreshed["keep_offered"], "the conflict banner offers no way to keep the change"
        # Review 1 B2 (A9): the banner asks first (Keep replaces another
        # member's edit, nothing is exported); declined, nothing changes.
        held = _server_object(db, entry)
        declined = tab.do("keep_mine", confirm=False)
        assert declined["error"] is None and len(declined["confirms"]) == 1, declined
        assert declined["view"]["conflicts"] == [entry] and declined["view"]["dirty"] == [entry], declined
        assert _server_object(db, entry) == held
        kept = tab.do("keep_mine", confirm=True)
        assert len(kept["confirms"]) == 1, kept
        assert kept["error"] is None, kept
        assert not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == "web-edit"
    laptop.lock()
    alice.lock()


def test_a_server_rolled_back_to_the_re_keys_copy_stays_a_conflict(server, tmp_path):  # noqa: F811
    """Attack (review 1 B1): the page saw another device's real edit above the
    re-key (a conflict), then the server serves the id rolled back to the
    re-key's copy, which holds the page's base content. That copy is older
    than the one the page has seen: no rebase onto it, after a refresh nor
    after Retry (whose refused push names only the server's version), nor
    when the server serves it again later (the page's held copy of a queued
    id has followed the server back by then); the conflict stays, nothing is
    pushed and the real edit is not overwritten."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        _remove_bob(laptop, url, folder, old_dek, bob_id)
        rekey_copy = copy.deepcopy(_server_object(db, entry))
        _real_edit(laptop, url, entry)
        assert _server_object(db, entry)["version"] == rekey_copy["version"] + 1
        assert tab.do("refresh")["view"]["conflicts"] == [entry]  # the page holds the real edit
        # The server rolls the row back to the re-key's copy, as a new change.
        row = _server_object(db, entry)
        top = max(obj.get("commit_seq") or 0 for obj in db._storage["vault_objects"])
        row.clear()
        row.update(rekey_copy, commit_seq=top + 1)
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        retried = tab.do("retry")
        assert retried["error"] and "modified on the server" in retried["error"], retried
        assert retried["view"]["conflicts"] == [entry] and retried["view"]["dirty"] == [entry], retried
        # The server serves the rolled-back copy again, after the page's held
        # copy followed it back and Retry's refused push named only its version:
        # what the page has seen stays with the conflict.
        row["commit_seq"] = top + 2
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        retried = tab.do("retry")
        assert retried["error"] and "modified on the server" in retried["error"], retried
        assert retried["view"]["conflicts"] == [entry] and retried["view"]["dirty"] == [entry], retried
        assert _server_object(db, entry) == {**rekey_copy, "commit_seq": top + 2}  # nothing pushed
    finally:
        tab.kill()


def test_a_refused_retry_keeps_the_changes_base_after_a_pull_moved_on(server, tmp_path):  # noqa: F811
    """Review 6 (C7, review 4 A14): a conflict Retry meets after a pull has
    moved the held copy past the change's base keeps that base (the prior
    conflict's), so a later re-key that changed nothing is still rebased over.
    Here a reply named a version above the re-key's once (the page waits for
    it, no rebase onto an older copy), a pull then brought the re-key's copy
    and Retry was refused on it; the second re-key (Alice removed) arrives at
    the version named and the edit goes out over it."""
    url, db = server
    laptop, alice, alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        desk, _new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        row = _server_object(db, entry)
        rekeyed = row["version"]
        row["version"] = rekeyed + 1  # one reply names the next version
        named = tab.do("retry")
        row["version"] = rekeyed
        assert named["view"]["conflicts"] == [entry], named
        refreshed = tab.do("refresh")  # the page now holds the re-key's copy
        assert refreshed["view"]["conflicts"] == [entry], refreshed
        retried = tab.do("retry")  # refused on it: the held copy is past the base
        assert retried["view"]["conflicts"] == [entry] and retried["view"]["dirty"] == [entry], retried
        desk.pull()
        assert revocation.revoke_member(laptop, desk, alice_id) == 1
        assert _server_object(db, entry)["version"] == rekeyed + 1
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    newest = _server_entry_dek(db, entry)
    _bob_gets_nothing(db, bob_id, newest)
    _bob_gets_nothing(db, alice_id, newest)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    laptop.lock()
    alice.lock()


def _plaintexts(vault, obj, dek_id):
    """The bytes the entry copy `obj` holds, opened with `dek_id` (meta, data)."""
    from sezam.crypto.aead import BlobKind
    from sezam.vault.sealed import open_sealed

    dek = vault.dek_mgr.unlock_dek(dek_id)
    payload = bytes(obj["payload"])
    meta_len = int.from_bytes(payload[:4], "big")
    meta = open_sealed(payload[4:4 + meta_len], dek, obj["id"], obj["version"], BlobKind.ENTRY_META,
                       deleted=False)[0]
    data = open_sealed(payload[4 + meta_len:], dek, obj["id"], obj["version"], BlobKind.ENTRY_DATA,
                       deleted=False)[0]
    return bytes(meta), bytes(data)


def test_an_item_the_web_wrote_rebases_over_a_desktop_re_key(server, tmp_path):  # noqa: F811
    """Review 2 B1: the normal case for a web user - the page itself wrote the
    copy its queued edit builds on (fields without sort_order). The desktop's
    re-key used to read the item into its own model and write it out again
    (sort_order 0 on every field), so the page saw a content change and the
    edit stayed a conflict for good. The re-key now seals the bytes it opened
    again, unchanged, and the page rebases the edit."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        online = tab.do("save_object", mode="entry", id=entry, fields=[{"key": "password", "value": "web-online"}])
        assert online["error"] is None and not online["view"]["dirty"], online
        assert not tab.do("refresh")["view"]["conflicts"]
        web_copy = copy.deepcopy(_server_object(db, entry))
        _queue_edit(tab, entry, "web-offline")
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        rekeyed = _server_object(db, entry)
        assert rekeyed["version"] == web_copy["version"] + 1 and _server_entry_dek(db, entry) == new_dek
        # The re-key changed no byte of what the web wrote.
        assert _plaintexts(laptop, rekeyed, new_dek) == _plaintexts(laptop, web_copy, old_dek)
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-offline"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == "web-offline"
    laptop.lock()
    alice.lock()


def _phone_notes(laptop, url, entry, dek_id):
    """vpn as the phone writes it: the data envelope carries the item's notes
    next to its fields ({fields, notes}, mobile crypto_service). Sealed here
    with the folder's key and sent from the admin's desktop."""
    import json

    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    desk = _client(laptop, url)
    desk.pull()
    laptop.update_entry(entry, fields=[{"key": "password", "value": "v2", "sensitive": True}])
    version = laptop.db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))[0]
    data = json.dumps({"fields": [{"key": "password", "value": "v2", "sensitive": True}],
                       "notes": "from the phone"}).encode()
    sealed = encrypt(plaintext=data, dek=laptop.dek_mgr.unlock_dek(dek_id), dek_id=ulid_to_bytes(dek_id),
                     object_id=ulid_to_bytes(entry), version=version, blob_kind=BlobKind.ENTRY_DATA)
    laptop.db.execute("UPDATE entries SET encrypted_data = ? WHERE id = ?", (sealed, entry))
    assert desk.push()["conflicts"] == []
    return data


@pytest.mark.parametrize("by", ["desktop", "web"])
def test_a_re_key_keeps_every_key_of_the_items_data(server, tmp_path, by):  # noqa: F811
    """Review 2 B1 (and its note on the phone's notes): a re-key seals what it
    opened again and changes nothing in it. The desktop's re-key read the
    data into its model (the phone's notes were lost, sort_order 0 added);
    the page's re-key kept only the fields of the data. Both kept the item
    readable, and lost user data on every removal."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        data = _phone_notes(laptop, url, entry, old_dek)
        if by == "desktop":
            desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        else:
            assert tab.do("refresh")["error"] is None
            revoked = tab.do("revoke", user_id=bob_id)
            assert revoked["error"] is None, revoked
            desk = _client(laptop, url)
            desk.pull()
            new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
            assert new_dek != old_dek
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    import json
    assert json.loads(_plaintexts(laptop, _server_object(db, entry), new_dek)[1]) == json.loads(data)
    laptop.lock()
    alice.lock()


@pytest.mark.parametrize("archive", ["served", "withheld"])
def test_the_rebase_takes_the_team_logs_key(server, tmp_path, archive):  # noqa: F811
    """Review 2 B3: Ops is a team-log folder (its keys are folder.key records).
    Bob's removal re-keys it while the page holds a queued edit; the edit is
    rebased under the key the log names for the folder now, Alice reads it and
    Bob gets nothing. With the archive withheld (a server need not serve it;
    nor is there one the page can prove when another admin re-keyed), only the
    log names the new key: the page must take the key from the log (the
    core's reseal_targets with the team), not from the archives alone."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        assert [key for key, _ in _client(laptop, url).team_state().folders[folder]] == [old_dek]
        _queue_edit(tab, entry, "web-edit")
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert [key for key, _ in desk.team_state().folders[folder]][-1] == new_dek  # the log's key now
        if archive == "withheld":
            assert any(obj["object_type"] == "dek_archive" for obj in db._storage["vault_objects"])
            db._storage["vault_objects"][:] = [
                obj for obj in db._storage["vault_objects"] if obj["object_type"] != "dek_archive"]
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == "web-edit"
    laptop.lock()
    alice.lock()


def test_a_queued_edit_rebases_after_a_reload(server, tmp_path):  # noqa: F811
    """Review 3 B1: the usual offline case. The user edits offline and closes
    the tab; a member is removed elsewhere (the folder is re-keyed); the user
    opens the page again (the same browser profile) and signs in. The new
    tab has no copies of this session: the change's base comes from the
    checkpoint the last tab saved (the full pull's held copies). Without it
    the re-key stayed a conflict at sign-in, at every refresh and at Retry."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _queue_edit(tab, entry, "web-edit")
        idb = tab.close()
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert _server_entry_dek(db, entry) == new_dek
        tab = WebTab(url, tmp_path / "tab2.log", idb=idb)
        logged = tab.do("login", username="admin", password=PASSWORD)
        assert logged["error"] is None and logged["view"]["dirty"] == [entry], logged
        assert not logged["view"]["conflicts"], logged
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "web-edit"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == "web-edit"
    laptop.lock()
    alice.lock()


def test_an_item_the_web_created_rebases_over_a_desktop_re_key(server, tmp_path):  # noqa: F811
    """Review 3 B2: the page's create form writes the item's meta without
    created_at/modified_at. The desktop's re-key used to read the meta into
    its model and write it out again (both timestamps set to now): every item
    the web created met a content change at the re-key, and a queued edit of
    it stayed a conflict for good. The re-key seals the meta it opened again,
    unchanged, and the page rebases the edit."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        made = tab.do("save_object", mode="entry", name="webitem", parent=folder,
                      fields=[{"key": "password", "value": "w1"}])
        assert made["error"] is None and not made["view"]["dirty"], made
        [item] = [obj["id"] for obj in db._storage["vault_objects"]
                  if obj["object_type"] == "entry" and obj["id"] != entry and obj.get("parent_ref") == folder]
        assert not tab.do("refresh")["view"]["conflicts"]
        web_copy = copy.deepcopy(_server_object(db, item))
        meta, _data = _plaintexts(laptop, web_copy, old_dek)
        assert "created_at" not in json.loads(meta) and "modified_at" not in json.loads(meta), meta
        _queue_edit(tab, item, "w2-offline")
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        rekeyed = _server_object(db, item)
        assert rekeyed["version"] == web_copy["version"] + 1 and _server_entry_dek(db, item) == new_dek
        # The re-key changed no byte of what the web wrote, the meta included.
        assert _plaintexts(laptop, rekeyed, new_dek) == _plaintexts(laptop, web_copy, old_dek)
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and not refreshed["view"]["conflicts"], refreshed
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    assert _server_entry_dek(db, item) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "webitem", "password") == "w2-offline"
    _client(alice, url).pull()
    assert alice.get_field_value(item, "password") == "w2-offline"
    laptop.lock()
    alice.lock()


def _meta_with_unknown_key(laptop, url, entry, dek_id):
    """vpn's meta with a key the desktop's model does not know, sealed here
    with the folder's key and sent from the admin's desktop."""
    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    desk = _client(laptop, url)
    desk.pull()
    laptop.update_entry(entry, fields=[{"key": "password", "value": "v2", "sensitive": True}])
    version = laptop.db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))[0]
    meta = json.dumps({"name": "vpn", "tags": [], "zzz": 1}).encode()
    sealed = encrypt(plaintext=meta, dek=laptop.dek_mgr.unlock_dek(dek_id), dek_id=ulid_to_bytes(dek_id),
                     object_id=ulid_to_bytes(entry), version=version, blob_kind=BlobKind.ENTRY_META)
    laptop.db.execute("UPDATE entries SET encrypted_meta = ? WHERE id = ?", (sealed, entry))
    assert desk.push()["conflicts"] == []
    return meta


@pytest.mark.parametrize("by", ["desktop", "web"])
def test_a_re_key_keeps_every_key_of_the_items_meta(server, tmp_path, by):  # noqa: F811
    """Review 3 B2 (optional half): the meta too is sealed again as it was
    opened - a key no model knows stays, no timestamp is added."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        meta = _meta_with_unknown_key(laptop, url, entry, old_dek)
        if by == "desktop":
            desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        else:
            assert tab.do("refresh")["error"] is None
            revoked = tab.do("revoke", user_id=bob_id)
            assert revoked["error"] is None, revoked
            desk = _client(laptop, url)
            desk.pull()
            new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
            assert new_dek != old_dek
    finally:
        tab.kill()
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    assert json.loads(_plaintexts(laptop, _server_object(db, entry), new_dek)[0]) == json.loads(meta)
    laptop.lock()
    alice.lock()


def _forge_base_copy(db, signer, signer_id, entry, base_row, dek, dek_id, version):
    """A malicious server's newer copy of `entry`: the base row's exact
    plaintexts sealed again at `version` under `dek_id` and signed by
    `signer` (an account the page knows), served as the current row."""
    import hashlib

    from sezam import key_vouchers
    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes
    from sezam.vault.sealed import open_sealed

    payload = bytes(base_row["payload"])
    meta_len = int.from_bytes(payload[:4], "big")
    opened = [(open_sealed(blob, dek, entry, base_row["version"], kind, deleted=False)[0], kind)
              for blob, kind in ((payload[4:4 + meta_len], BlobKind.ENTRY_META),
                                 (payload[4 + meta_len:], BlobKind.ENTRY_DATA))]
    meta, data = (encrypt(plaintext=bytes(plain), dek=dek, dek_id=ulid_to_bytes(dek_id),
                          object_id=ulid_to_bytes(entry), version=version, blob_kind=kind)
                  for plain, kind in opened)
    forged = len(meta).to_bytes(4, "big") + meta + data
    digest = hashlib.sha256(forged).hexdigest()
    message = key_vouchers.signed_message(entry, "entry", base_row.get("parent_ref"), None, 0, version, digest)
    signature = signer.keypair.to_nacl_signing_key().sign(message).signature
    row = _server_object(db, entry)
    top = max(obj.get("commit_seq") or 0 for obj in db._storage["vault_objects"])
    row.update(payload=forged, payload_hash=digest, version=version, is_deleted=0,
               parent_ref=base_row.get("parent_ref"), signature_user_id=signer_id, commit_seq=top + 1,
               client_signature=(signature if isinstance(row["client_signature"], (bytes, bytearray))
                                 else signature.hex()))


def _forged_base_is_not_built_on(tab, db, laptop, url, entry, seen_version):
    """The page met the forged copy (a refresh) and Retry: the conflict stays,
    nothing is pushed over it, and the real edit is what the desktop reads."""
    refreshed = tab.do("refresh")
    assert refreshed["view"]["conflicts"] == [entry] and refreshed["view"]["dirty"] == [entry], refreshed
    retried = tab.do("retry")
    assert retried["error"] and "modified on the server" in retried["error"], retried
    assert retried["view"]["conflicts"] == [entry] and retried["view"]["dirty"] == [entry], retried
    assert _server_object(db, entry)["version"] == seen_version + 1  # the forged copy, nothing above it
    desk = _client(laptop, url)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == "desk-edit"


def test_a_forged_newer_copy_by_a_read_only_member_stays_a_conflict(server, tmp_path):  # noqa: F811
    """Attack (review 4 B1): the page has seen another writer's real edit (a
    conflict). The server then serves a newer copy holding the base's exact
    plaintext, under the folder's key, signed by Bob, a read-only member (his
    signature verifies, the team log refuses his write). Built on, the page
    signed one version above it and overwrote the real edit with no
    equivocation anywhere. The core's authority rule refuses that writer:
    the conflict stays and the real edit stays."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Ops")
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, _alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    _share_with_logged_member(url, laptop, alice_id, folder)
    _share_with_logged_member(url, laptop, bob_id, folder)
    dek_id = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    dek = laptop.dek_mgr.unlock_dek(dek_id)  # Bob, a read member, holds it too
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        base_row = copy.deepcopy(_server_object(db, entry))
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        real = _server_object(db, entry)["version"]
        assert tab.do("refresh")["view"]["conflicts"] == [entry]  # the page has seen the real edit
        _forge_base_copy(db, bob, bob_id, entry, base_row, dek, dek_id, real + 1)
        _forged_base_is_not_built_on(tab, db, laptop, url, entry, real)
    finally:
        tab.kill()


def test_a_forged_copy_by_the_removed_member_under_the_old_key_stays_a_conflict(server, tmp_path):  # noqa: F811
    """Attack (review 4 B1), N4's own setting: the page has seen another
    writer's real edit and the admin then removes Bob (the re-key seals that
    edit under the new key). The server serves a newer copy holding the
    base's plaintext, sealed under the OLD key Bob kept and signed by Bob.
    The page opens it (a replaced key it kept, D3), but the core's authority
    rule refuses its writer: the conflict stays and the real edit stays."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Ops")
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, _alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    _share_with_logged_member(url, laptop, alice_id, folder)
    _share_with_logged_member(url, laptop, bob_id, folder)
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    old_key = bytes(laptop.dek_mgr.unlock_dek(old_dek))  # what Bob keeps
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        base_row = copy.deepcopy(_server_object(db, entry))
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        assert tab.do("refresh")["view"]["conflicts"] == [entry]
        _remove_bob(laptop, url, folder, old_dek, bob_id)
        rekeyed = _server_object(db, entry)["version"]
        assert tab.do("refresh")["view"]["conflicts"] == [entry]  # the re-key of the real edit
        _forge_base_copy(db, bob, bob_id, entry, base_row, old_key, old_dek, rekeyed + 1)
        _forged_base_is_not_built_on(tab, db, laptop, url, entry, rekeyed)
    finally:
        tab.kill()


# N4 review 5 B1: N4's typical user is a member, not the admin who removed
# Bob. The re-key's copy of the member's item is then signed by another
# account (the admin), and only the core's authority rule accepting that
# signer (a write member's item, re-keyed by an admin the team log names)
# lets the rebase run. Every case above rebases over a copy of the page's own
# account; these pin the accepting side, so a rebase that built only on this
# account's own copies, or judged writers without the team log, fails here.


def _member_page_with_a_queued_edit(url, db, tmp_path):
    """Ops shared with Alice (write) and Bob (read). Alice's page creates an
    item in Ops (signed by Alice) and queues an edit of it offline."""
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Ops")
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id = _logged_member(url, tmp_path, laptop, "bob")
    _share_with_logged_member(url, laptop, alice_id, folder, "write")
    _share_with_logged_member(url, laptop, bob_id, folder)
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    alice.lock()
    tab = WebTab(url, tmp_path / "alice_tab.log")
    assert tab.do("login", username="alice", password=PASSWORD)["error"] is None
    made = tab.do("save_object", mode="entry", name="aitem", parent=folder,
                  fields=[{"key": "password", "value": "a1"}])
    assert made["error"] is None and not made["view"]["dirty"], made
    [item] = [o["id"] for o in db._storage["vault_objects"]
              if o["object_type"] == "entry" and o["id"] != entry and o.get("parent_ref") == folder]
    assert _server_object(db, item)["signature_user_id"] == alice_id
    assert not tab.do("refresh")["view"]["conflicts"]
    saved = tab.do("save_object", mode="entry", id=item, fields=[{"key": "password", "value": "a2-offline"}],
                   fail=OFFLINE)
    assert saved["view"]["dirty"] == [item], saved
    return laptop, alice_id, bob_id, folder, item, old_dek, tab


def _member_edit_goes_out(tab, db, item, before, alice_id):
    """The re-key's copy (signed by the admin, not by the page's account) is
    no conflict: Refresh rebases, Retry sends the edit."""
    rekeyed = _server_object(db, item)
    assert rekeyed["version"] > before and rekeyed["signature_user_id"] != alice_id, rekeyed["version"]
    refreshed = tab.do("refresh")
    assert refreshed["error"] is None, refreshed
    assert not refreshed["view"]["conflicts"], refreshed
    retried = tab.do("retry")
    assert retried["error"] is None, retried
    assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    assert _server_object(db, item)["signature_user_id"] == alice_id  # the member's rebased write


def test_a_members_queued_edit_goes_out_over_the_admins_desktop_re_key(server, tmp_path):  # noqa: F811
    """N4 for a member (review 5 B1): the admin's desktop removes Bob; the
    member's page rebases over the admin's re-key and sends its edit, under
    the new key, which Bob does not get and the desktop reads."""
    url, db = server
    laptop, alice_id, bob_id, folder, item, old_dek, tab = _member_page_with_a_queued_edit(url, db, tmp_path)
    try:
        before = _server_object(db, item)["version"]
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert _server_entry_dek(db, item) == new_dek
        _member_edit_goes_out(tab, db, item, before, alice_id)
    finally:
        tab.kill()
    assert _server_entry_dek(db, item) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "aitem", "password") == "a2-offline"
    laptop.lock()


def test_a_members_queued_edit_goes_out_over_the_admins_web_re_key(server, tmp_path):  # noqa: F811
    """The same with the re-key made by the admin's web page (its revocation)."""
    url, db = server
    laptop, alice_id, bob_id, folder, item, old_dek, tab = _member_page_with_a_queued_edit(url, db, tmp_path)
    admin_tab = None
    try:
        before = _server_object(db, item)["version"]
        admin_tab = WebTab(url, tmp_path / "admin_tab.log")
        assert admin_tab.do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = admin_tab.do("revoke", user_id=bob_id, confirm=True)
        assert revoked["error"] is None, revoked
        new_dek = _server_entry_dek(db, item)
        assert new_dek != old_dek
        _member_edit_goes_out(tab, db, item, before, alice_id)
    finally:
        tab.kill()
        if admin_tab:
            admin_tab.kill()
    assert _server_entry_dek(db, item) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk = _client(laptop, url)
    desk.pull()
    assert _entry_value(laptop, "Ops", "aitem", "password") == "a2-offline"
    laptop.lock()
