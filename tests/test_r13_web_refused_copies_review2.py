"""web-p7 review 2 B2 (real server): the page's guards that no test killed.

The team and forgeries of tests/test_r13_web_refused_copies_apart.py.

* RY11: Keep puts a refused folder back above the change only where no
  change of that folder is queued here: an offline rename of Sub stays (it
  goes out on Carol's refused copy itself); before the guard was tested,
  dropping it lost the rename (Sub went back to the copy taken).
* RY7: a queued edit the write rule refuses before Retry's pull, and that
  pull ends (the move was undone for real), goes out: no conflict, no
  "Use the server's version" that would discard it.
* RY2: a forged move of Sub into its own sub-folder N (a cycle of folders the
  log refuses): the cycle is refused as a whole; the page keeps Sub in Fin and
  never stores the forged copy.
* RY4 and RY5: a copy an earlier pull refused that a later one takes (the
  admin gave Carol write in Fin) is shown, unless a change of it is queued
  here (the queued change is shown); a tombstone taken so hides the item.
"""

from __future__ import annotations

import copy
import hashlib

from sezam import key_vouchers
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _share_with_logged_member,
    server,
)
from tests.test_r13_web_rebase_over_a_forged_move import OFFLINE, _forge, _key_of, _reads
from tests.test_r13_web_refused_copies_apart import (
    _assert_saved_in_fin,
    _forge_edit,
    _forge_move,
    _parent_shown,
    _rollback,
    _team,
)
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _name_read_by(member, url, node):
    _client(member, url).pull()
    return member.read_node(node)["name"]


def _login(url, tmp_path):
    tab = WebTab(url, tmp_path / "tab.log")
    assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
    return tab


def test_keep_leaves_a_folder_change_queued_here(server, tmp_path):  # noqa: F811
    """RY11: the admin renames Sub and edits x offline; Carol forges the move
    of Sub and x into Ops. Keep sends both: the rename on Carol's Sub (in Fin),
    the edit on Carol's x (under Fin's key)."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = _login(url, tmp_path)
    try:
        renamed = tab.do("save_object", mode="folder", id=t["sub"], name="Sub renamed", fail=OFFLINE)
        assert renamed["view"]["dirty"] == [t["sub"]], renamed
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert sorted(saved["view"]["dirty"]) == sorted([t["sub"], t["x"]]), saved
        _forge_move(db, t)
        refreshed = tab.do("refresh")
        assert sorted(refreshed["view"]["conflicts"]) == sorted([t["sub"], t["x"]]), refreshed
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)
    assert _name_read_by(t["alice"], url, t["sub"]) == "Sub renamed"


def _commits_go_on(db):
    """The server's next commit comes after the copy _rollback put back."""
    counter = db._storage["commit_counter"][0]
    counter["next_seq"] = max(counter["next_seq"],
                              1 + max(obj.get("commit_seq") or 0 for obj in db._storage["vault_objects"]))


def test_a_refusal_retrys_pull_ends_is_sent_not_a_conflict(server, tmp_path):  # noqa: F811
    """RY7: P5 (the admin's desktop moves Sub into Ops, the server holds x's
    re-seal back), then the desktop moves Sub back into Fin before the page's
    Retry. The page still shows Sub in Ops and its rule refuses the queued
    edit under Fin's key; Retry's pull ends that, and the edit goes out."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    tab = _login(url, tmp_path)
    try:
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [t["x"]], saved
        x_v1 = copy.deepcopy(_server_object(db, t["x"]))
        desk = _client(laptop, url)
        desk.pull()
        laptop.move_node(t["sub"], t["ops"])
        assert desk.push()["conflicts"] == []
        _rollback(db, [x_v1])
        _commits_go_on(db)
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None and _parent_shown(refreshed["view"], t["sub"]) == t["ops"], refreshed
        desk.pull()
        laptop.move_node(t["sub"], t["fin"])
        desk.push()  # Sub back in Fin (x's re-seal conflicts with the x the server kept)
        assert _server_object(db, t["sub"])["parent_ref"] == t["fin"]
        _rollback(db, [x_v1])
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        assert not retried["view"]["dirty"] and not retried["view"]["conflicts"], retried
    finally:
        tab.kill()
    row = _server_object(db, t["x"])
    assert row["signature_user_id"] == admin_id and row["version"] > x_v1["version"], row
    assert _server_entry_dek(db, t["x"]) == _key_of(laptop, t["fin"])
    assert _reads(t["alice"], url, t["x"]) == "web-edit"


def test_a_forged_move_into_its_own_sub_folder_is_refused_whole(server, tmp_path):  # noqa: F811
    """RY2: Carol forges Sub one version up with parent N, Sub's own sub-folder
    (a cycle, sealed under Fin's key she reads). The page keeps Sub in Fin, and
    the admin's edit of x ends saved in Fin."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    n = laptop.create_node("N", parent_id=t["sub"])
    assert _client(laptop, url).push()["conflicts"] == []
    tab = _login(url, tmp_path)
    try:
        fin_dek = _key_of(laptop, t["fin"])
        fin_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek))
        _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["sub"])), fin_key, fin_key,
               fin_dek, n)
        for _ in range(2):
            refreshed = tab.do("refresh")
            assert refreshed["error"] is None, refreshed
            assert _parent_shown(refreshed["view"], t["sub"]) == t["fin"], refreshed["view"]["nodes"]
            assert _parent_shown(refreshed["view"], n) == t["sub"], refreshed["view"]["nodes"]
        tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        if tab.do("view")["view"]["conflicts"]:
            kept = tab.do("keep_mine", confirm=True)
            assert kept["error"] is None and not kept["view"]["conflicts"], kept
        done = tab.do("retry")
        assert done["error"] is None and not done["view"]["dirty"], done
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def _fin_key(t):
    laptop = t["laptop"]
    fin_dek = _key_of(laptop, t["fin"])
    return fin_dek, bytes(laptop.dek_mgr.unlock_dek(fin_dek))


def test_a_copy_let_in_later_is_not_shown_over_a_change_queued_here(server, tmp_path):  # noqa: F811
    """RY4: Carol edits x in place (refused), the admin edits x offline, then
    gives Carol write in Fin: the next pull takes Carol's copy, and the page
    shows the admin's queued edit, not Carol's copy."""
    url, db = server
    t = _team(url, tmp_path)
    fin_dek, fin_key = _fin_key(t)
    tab = _login(url, tmp_path)
    try:
        _forge_edit(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["x"])), fin_key, fin_dek,
                    "carol")
        assert tab.do("refresh")["error"] is None
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [t["x"]], saved
        _share_with_logged_member(url, t["laptop"], t["carol_id"], t["fin"], "write")
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        shown = next(e for e in refreshed["view"]["entries"] if e["id"] == t["x"])
        assert shown["password"] == "web-edit", shown
    finally:
        tab.kill()


def _forge_delete(db, signer, signer_id, row):
    """`row`'s server copy one version up as a tombstone, signed by `signer`."""
    oid, version = row["id"], row["version"] + 1
    digest = hashlib.sha256(bytes(row["payload"])).hexdigest()
    message = key_vouchers.signed_message(oid, row["object_type"], row["parent_ref"], None, 1, version, digest)
    signature = signer.keypair.to_nacl_signing_key().sign(message).signature
    counter = db._storage["commit_counter"][0]
    seq = counter["next_seq"]
    counter["next_seq"] += 1
    cur = _server_object(db, oid)
    cur.update(payload_hash=digest, version=version, is_deleted=1, signature_user_id=signer_id, commit_seq=seq,
               client_signature=(signature if isinstance(cur["client_signature"], (bytes, bytearray))
                                 else signature.hex()))


def test_a_tombstone_let_in_later_hides_the_item(server, tmp_path):  # noqa: F811
    """RY5: Carol (read in Fin) deletes x (refused: the page keeps showing x);
    the admin gives her write in Fin: the next pull takes the tombstone and
    the page no longer shows x."""
    url, db = server
    t = _team(url, tmp_path)
    tab = _login(url, tmp_path)
    try:
        _forge_delete(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["x"])))
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        assert [e["id"] for e in refreshed["view"]["entries"] if e["id"] == t["x"]] == [t["x"]]
        _share_with_logged_member(url, t["laptop"], t["carol_id"], t["fin"], "write")
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        assert [e["id"] for e in refreshed["view"]["entries"] if e["id"] == t["x"]] == [], refreshed["view"]
    finally:
        tab.kill()
