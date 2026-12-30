"""N4 review 7 B1: a queued web edit over a folder move into another key tree (real server).

Ops (shared with Alice and Bob) holds Sub, a folder with no key of its own,
and Sub holds item x. The admin's page queues an edit of x (the network is
down). The admin's desktop then moves Sub into Fin (shared with Alice only),
or into the vault's root (the admin's own tree): move_node seals x again one
version up, the same content and parent, under the target tree's key, which
is no successor of Ops's key.

The automatic rebase took that copy for a re-key and sealed the edit under
the target of the change's own key (Ops's key, as_is), and "Keep my changes"
did the same over a real edit plus the move. The core's write rule refused
that write ("sealed with another folder's team key") on every Retry, refresh
and reload; the conflict was gone, so "Use the server's version" had nothing
to drop and the edit stayed queued for good (INV-7). On a32f7f5 the same
steps leave a conflict whose "Use the server's version" empties the queue.

Review 8 B1: a pull settles a re-key only (both keys for the same readers),
never a move: the page stores a folder move even when its pull refused it (a
forged move, see tests/test_r13_web_rebase_over_a_forged_move.py), so a move
stays a conflict the user resolves. Package 3.2: "Keep my changes" makes the
change mine over the server's copy and seals nothing, so it gives the text to
no new reader. What was typed for Ops's readers has no place in Fin: it stays
here, named, and nothing of it leaves, until the user moves it into a folder
(Alice reads it when that is Fin, Bob gets nothing) or takes the server's
version, which empties the queue and leaves the move's copy.
"""

from __future__ import annotations

import pytest

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}


def _key_of(vault, node):
    return vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node,))[0]


def _moved_under_a_queued_edit(url, db, tmp_path, target):
    laptop = _vault(tmp_path / "laptop", "admin")
    ops = laptop.create_node("Ops")
    fin = laptop.create_node("Fin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    _share_with_logged_member(url, laptop, alice_id, ops)
    _share_with_logged_member(url, laptop, bob_id, ops)
    _share_with_logged_member(url, laptop, alice_id, fin)
    sub = laptop.create_node("Sub", parent_id=ops)
    x = laptop.create_entry(sub, "x", [{"key": "password", "value": "v1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    k_ops = _key_of(laptop, ops)
    assert _server_entry_dek(db, x) == k_ops
    tab = WebTab(url, tmp_path / "tab.log")
    assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
    saved = tab.do("save_object", mode="entry", id=x,
                   fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
    assert saved["view"]["dirty"] == [x], saved
    desk = _client(laptop, url)
    desk.pull()
    if target == "fin_edit":
        laptop.update_entry(x, fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    dest = fin if target.startswith("fin") else laptop.db.get_meta("root_node_id")
    laptop.move_node(sub, dest)
    assert desk.push()["conflicts"] == []
    moved_key = _server_entry_dek(db, x)
    assert moved_key != k_ops  # the move sealed x again under the target tree's key
    return laptop, alice, bob, bob_id, desk, x, dest, moved_key, tab


def _kept_and_moved(tab, db, x, folder):
    """Keep: the edit stays, readable and named, nothing of it leaves. A move the user makes sends it."""
    held = [dict(o) for o in db._storage["vault_objects"] if o["id"] == x]
    kept = tab.do("keep_mine", confirm=True)
    said = " ".join([kept["error"] or "", *map(str, kept["alerts"])])
    assert x in said and kept["view"]["dirty"] == [x] and kept["retry_offered"], kept
    assert not [call for call in kept["calls"] if call["method"] == "POST" and call["path"] == "/api/sync"], kept
    assert [o for o in db._storage["vault_objects"] if o["id"] == x] == held
    [text] = [e["password"] for e in kept["view"]["entries"] if e["id"] == x]
    assert text in ("web-edit", "new"), kept
    moved = tab.do("save_object", mode="entry", id=x, parent=folder, fields=[{"key": "password", "value": text}])
    assert moved["error"] is None and not moved["view"]["dirty"] and not moved["view"]["conflicts"], moved


def _bob_gets_nothing(db, bob, bob_id, x, moved_key):
    for obj in db._storage["vault_objects"]:
        if obj["object_type"] == "envelope" and obj.get("target_user_id") == bob_id:
            assert obj["is_deleted"] or obj.get("parent_ref") != moved_key, obj
    try:
        seen = bob.get_field_value(x, "password")
    except Exception:  # noqa: BLE001  (no key of Bob's opens x, or x is not his to see)
        seen = None
    assert seen != "web-edit", seen


@pytest.mark.parametrize("way", ["keep", "use_server"])
@pytest.mark.parametrize("target", ["fin", "root"])
def test_a_queued_edit_over_a_folder_move_is_a_conflict_with_both_ways_out(server, tmp_path, target, way):  # noqa: F811
    """Red on 27dc50a: no conflict, and every Retry, refresh and reload is
    refused ("sealed with another folder's team key") with x queued for good.
    Red on d43642d: the automatic rebase sent the edit under the move's key
    with no conflict (review 8 B1: the same path sends it under a forged
    move's key)."""
    url, db = server
    laptop, alice, bob, bob_id, desk, x, dest, moved_key, tab = _moved_under_a_queued_edit(
        url, db, tmp_path, target)
    moved = dict(_server_object(db, x))
    try:
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        # A move is no re-key: a conflict, with both ways out offered.
        assert refreshed["view"]["conflicts"] == [x] and refreshed["view"]["dirty"] == [x], refreshed
        assert refreshed["retry_offered"] and refreshed["keep_offered"], refreshed
        # Retry sends the edit as queued (under Ops's key): the core's rule
        # refuses it, and the conflict stays with its ways out (INV-7).
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [x] and retried["keep_offered"], retried
        assert _server_object(db, x)["payload_hash"] == moved["payload_hash"]  # nothing sent
        if way == "use_server":
            used = tab.do("use_server")
            assert used["error"] is None and not used["view"]["dirty"], used
            assert not used["view"]["conflicts"], used
        else:
            _kept_and_moved(tab, db, x, dest)
        # ... and the queue stays empty after a reload.
        idb = tab.close()
        tab = WebTab(url, tmp_path / "tab2.log", idb=idb)
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        reloaded = tab.do("retry")
        assert reloaded["error"] is None and not reloaded["view"]["dirty"], reloaded
    finally:
        tab.kill()
    # Never under the old tree's key (Bob's): the move's key either way.
    assert _server_entry_dek(db, x) == moved_key
    desk.pull()
    _client(alice, url).pull()
    if way == "use_server":
        assert _server_object(db, x)["payload_hash"] == moved["payload_hash"]
        assert laptop.get_field_value(x, "password") == "v1"
    else:
        assert _server_object(db, x)["version"] >= 3
        assert laptop.get_field_value(x, "password") == "web-edit"
        if target == "fin":
            assert alice.get_field_value(x, "password") == "web-edit"
    _client(bob, url).pull()
    _bob_gets_nothing(db, bob, bob_id, x, moved_key)
    for vault in (laptop, alice, bob):
        vault.lock()


def test_keep_mine_over_an_edit_and_a_folder_move(server, tmp_path):  # noqa: F811
    """Red on 27dc50a: Keep sealed the change under Ops's key; Retry was
    refused for good with no conflict, Use server dropped nothing."""
    url, db = server
    laptop, alice, bob, bob_id, desk, x, fin, moved_key, tab = _moved_under_a_queued_edit(
        url, db, tmp_path, "fin_edit")
    try:
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [x], refreshed  # a real edit: a conflict
        _kept_and_moved(tab, db, x, fin)
    finally:
        tab.kill()
    assert _server_entry_dek(db, x) == moved_key
    desk.pull()
    assert laptop.get_field_value(x, "password") == "web-edit"
    _client(alice, url).pull()
    assert alice.get_field_value(x, "password") == "web-edit"
    _client(bob, url).pull()
    _bob_gets_nothing(db, bob, bob_id, x, moved_key)
    for vault in (laptop, alice, bob):
        vault.lock()
