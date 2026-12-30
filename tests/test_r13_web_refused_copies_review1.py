"""web-p7 review 1 (real server): the ways out the first package left
stuck or open, for the team of tests/test_r13_web_refused_copies_apart.py.

The admin shares Fin with Alice (write) and Carol (read), and Ops with Carol
(write) and Bob (read); Fin/Sub (no key of its own) holds item x. Carol, with
the server, forges Sub's move into Ops (and x under Ops's key).

* B1: the server rolls back to a state holding the forged move and the user
  takes it at the ROLLBACK question (the takeover, SM71's way out, which a
  lying server can force). The takeover's full pull judged the server's state
  with no history (previous = null) and took the move: the admin's next edit
  of x went out under Ops's key, and Alice lost x. It is judged against the
  copies the page set aside (state.serverTakeover.held), as the desktop's
  full resync judges against its rows.
* B2: a new item queued in Sub, then the admin's desktop moves Sub into Ops
  for real (an honest server): the write rule refused the item on every Retry
  ('sealed with another folder's team key') with no conflict and nothing
  offered. It is a conflict now: Keep my changes seals it again under the key
  a write into Sub takes in the tree the page took (Ops's), "Use the server's
  version" drops it.
* B3: a new item in Sub after Carol's forged move: the server refused it and
  Keep was offered but did nothing (no server copy to build on); every Retry
  refused it again. Keep now seals it again under Fin's key and puts Sub back
  where the page took it: the item ends saved in Fin, Bob never reads it.
"""

from __future__ import annotations

import copy

import pytest

from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    server,
)
from tests.test_r13_web_rebase_over_a_forged_move import OFFLINE, _key_of, _reads
from tests.test_r13_web_rebase_over_a_move import _kept_and_moved
from tests.test_r13_web_refused_copies_apart import (
    _assert_saved_in_fin, _forge_move, _never_under_ops, _parent_shown, _team,
)
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


@pytest.mark.parametrize("where", ["tab", "reload"])
def test_a_restore_taken_with_a_forged_move_takes_no_move(server, tmp_path, where):  # noqa: F811
    """B1. Red on d353ee1: after the takeover the page showed Sub in Ops and
    the admin's edit of x went out as x v3 under Ops's key (Alice read v1)."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        backup = copy.deepcopy(db._storage)
        # The page sees a commit the restored server will not hold.
        lost = tab.do("save_object", mode="entry", name="lost", parent=t["fin"],
                      fields=[{"key": "password", "value": "l"}])
        assert lost["error"] is None, lost
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        _forge_move(db, t)
        if where == "reload":  # the takeover of a full pull (the checkpoint's held copies)
            idb = tab.close()
            tab = WebTab(url, tmp_path / "tab2.log", idb=idb)
            taken = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        else:  # the takeover of a delta pull (the copies the page holds)
            taken = tab.do("refresh", confirm=True)
        assert any("ROLLBACK" in c for c in taken["confirms"]), taken
        view = tab.do("view")["view"]
        assert _parent_shown(view, t["sub"]) == t["fin"], view["nodes"]
        saved = tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        _never_under_ops(db, t)
        assert saved["view"]["conflicts"] == [t["x"]], saved
        kept = tab.do("keep_mine", confirm=True)
        _never_under_ops(db, t)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


@pytest.mark.parametrize("way_out", ["keep", "use_server"])
def test_a_queued_new_item_below_a_folder_moved_elsewhere_gets_a_way_out(server, tmp_path, way_out):  # noqa: F811
    """B2, an honest server. Red on d353ee1: every Retry refused the item
    ('sealed with another folder's team key'), no conflict, no Keep. Package
    3.2: what was typed for Fin's readers waits, named, for a move of the user's own."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        queued = tab.do("save_object", mode="entry", name="n", parent=t["sub"],
                        fields=[{"key": "password", "value": "new"}], fail=OFFLINE)
        [new] = queued["view"]["dirty"]
        desk = _client(laptop, url)
        desk.pull()
        laptop.move_node(t["sub"], t["ops"])  # the admin's desktop, for real
        assert desk.push()["conflicts"] == []
        assert tab.do("refresh")["error"] is None
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [new] and retried["keep_offered"], retried
        if way_out == "keep":
            _kept_and_moved(tab, db, new, t["ops"])
        else:
            done = tab.do("use_server")
            assert done["error"] is None and not done["view"]["dirty"] and not done["view"]["conflicts"], done
        again = tab.do("retry")
        assert again["error"] is None and not again["view"]["dirty"], again
    finally:
        tab.kill()
    rows = [o for o in db._storage["vault_objects"] if o["id"] == new]
    if way_out == "keep":
        assert rows and rows[0]["signature_user_id"] == admin_id, rows
        assert _server_entry_dek(db, new) == _key_of(laptop, t["ops"])
        assert _reads(t["bob"], url, new) == "new"
    else:
        assert not rows, rows


@pytest.mark.parametrize("queued", [False, True])
def test_a_new_item_below_a_forged_folder_move_is_saved_in_fin(server, tmp_path, queued):  # noqa: F811
    """B3 (and B2 with a lying server). Carol forges Sub's move alone; the
    admin's new item in Sub (made online after it, or queued offline before
    it) is sealed under Fin's key, the server refuses it in its forged tree.
    Red on d353ee1: Keep did nothing and every Retry refused it again (only
    discarding it ended it), or (queued) no conflict at all."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        if queued:
            made = tab.do("save_object", mode="entry", name="n", parent=t["sub"],
                          fields=[{"key": "password", "value": "new"}], fail=OFFLINE)
            _forge_move(db, t, only_sub=True)
            assert tab.do("refresh")["error"] is None
        else:
            _forge_move(db, t, only_sub=True)
            assert tab.do("refresh")["error"] is None
            made = tab.do("save_object", mode="entry", name="n", parent=t["sub"],
                          fields=[{"key": "password", "value": "new"}])
        [new] = made["view"]["dirty"]
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [new] and retried["keep_offered"], retried
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
        assert _parent_shown(kept["view"], t["sub"]) == t["fin"]
    finally:
        tab.kill()
    row = _server_object(db, new)
    assert row["signature_user_id"] == admin_id and row["parent_ref"] == t["sub"], row
    assert _server_entry_dek(db, new) == _key_of(laptop, t["fin"])
    sub = _server_object(db, t["sub"])
    assert sub["parent_ref"] == t["fin"] and sub["signature_user_id"] == admin_id, sub
    assert _reads(t["alice"], url, new) == "new"
    assert _reads(t["bob"], url, new) != "new"


def test_a_queued_edit_is_shown_as_queued_over_refused_copies(server, tmp_path):  # noqa: F811
    """Review 1 B5: the pull keeps the refused copies of x and Sub out of the
    view, but not the change queued here: the page shows the admin's queued
    edit of x, not the copy taken before it, and not none."""
    url, db = server
    t = _team(url, tmp_path)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [t["x"]], saved
        _forge_move(db, t)
        views = [tab.do("refresh")["view"]]
        tab = WebTab(url, tmp_path / "again.log", tab.close())  # and where nothing is shown yet
        views.append(tab.do("login", username="admin", password=PASSWORD, fail=OFFLINE)["view"])
        for view in views:
            assert _parent_shown(view, t["sub"]) == t["fin"], view["nodes"]
            shown = [e for e in view["entries"] if e["id"] == t["x"]]
            assert [(e["password"], e["parent_ref"], e["undecryptable"]) for e in shown] == [
                ("web-edit", t["sub"], False)], shown
    finally:
        tab.kill()
