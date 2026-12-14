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
