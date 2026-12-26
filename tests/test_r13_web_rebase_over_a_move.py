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

Now Keep seals under the key a write into the item's folder takes now
(resolveWriteDekId, the phone's _writeDekId): Fin's key, or the root's, and
neither Keep nor the rebase drops a conflict for a write the core's rule
refuses. Review 8 B1: the automatic rebase follows a re-key only (it seals
only under the core's successor of the change's own key), never a move: the
page stores a folder move even when its pull refused it (a forged move, see
tests/test_r13_web_rebase_over_a_forged_move.py), so a move stays a conflict
the user resolves. Each case ends with a conflict that offers Keep and Use
server: Keep sends the edit under the new tree's key (Alice reads it when it
is in Fin, Bob gets nothing), "Use the server's version" empties the queue
and leaves the move's copy; never a refusal and no conflict.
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
REFUSED = "sealed with another folder's team key"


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
    return laptop, alice, bob, bob_id, desk, x, k_ops, moved_key, tab


def _no_refusal_for_good(step):
    assert REFUSED not in str(step["error"] or ""), step
    assert not any(REFUSED in str(alert) for alert in step["alerts"]), step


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
    laptop, alice, bob, bob_id, desk, x, k_ops, moved_key, tab = _moved_under_a_queued_edit(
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
            kept = tab.do("keep_mine", confirm=True)
            _no_refusal_for_good(kept)
            assert kept["error"] is None, kept
            again = tab.do("retry")
            assert again["error"] is None and not again["view"]["dirty"], again
            assert not again["view"]["conflicts"], again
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
    laptop, alice, bob, bob_id, desk, x, k_ops, moved_key, tab = _moved_under_a_queued_edit(
        url, db, tmp_path, "fin_edit")
    try:
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [x], refreshed  # a real edit: a conflict
        kept = tab.do("keep_mine", confirm=True)
        _no_refusal_for_good(kept)
        retried = tab.do("retry")
        _no_refusal_for_good(retried)
        if retried["view"]["dirty"]:
            assert retried["view"]["conflicts"] == [x], retried
            used = tab.do("use_server")
            assert used["error"] is None and not used["view"]["dirty"], used
            pytest.fail("Keep should put the change on top under Fin's key")
        assert not retried["view"]["conflicts"], retried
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
