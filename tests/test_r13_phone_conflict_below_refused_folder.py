"""web-p7 review 2 B1 (OPERATOR RULE, real server): the phone under P7.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read);
Fin/Sub (no key of its own) holds x. Carol, with the server, forges Sub's
move into Ops (and, but for `only_sub`, x under Ops's key).

The phone (the unmodified app services, tests/phone_device.py) pulls before
the attack. Its next pull refuses the forged copies and keeps Sub in Fin (no
leak); its edit of x goes out under Fin's key, and the server, judging in
its forged tree, refuses it on every push. Before, nothing named it:
getSyncConflicts() was empty, so neither 'Keep mine' nor 'Use the server's
version' acted, and only a full resync (the edit into a file) ended it. Now
it is a conflict the user resolves, as on the desktop and the web:

* Keep mine: Sub goes out again as the phone took it (in Fin, one version
  above Carol's copy), the edit behind it (on Carol's x when forged): x ends
  saved under Fin's key, Alice reads it, Bob never does;
* Use the server's version: a new item is dropped. An edit is refused, and
  the refusal names Keep my changes: the server's x is Carol's refused copy
  or below her refused Sub, and the phone holds no copy the edit was made on
  (a queued row keeps only its base's version and hash).
"""

from __future__ import annotations

import os

import pytest

from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _forge_move, _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object

def _phone(url, tmp_path, db, t, only_sub):
    """The phone in step, then Carol's forgery (not pulled yet)."""
    if flutter() is None:  # as tests/test_cross_client_password_change.py
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    phone = PhoneDevice(url, tmp_path / "phone")
    assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
    assert phone.do("pull")["error"] is None
    _forge_move(db, t, only_sub=only_sub)
    return phone


def _parent(view, node):
    return next((n["parent"] for n in view["nodes"] if n["id"] == node), None)


def _value(view, entry):
    return next((e["value"] for e in view["entries"] if e["id"] == entry), None)


def _conflicts_on_every_push(phone, object_id, sub, fin):
    """The push conflicts on every Sync; the phone's pull refuses the forged
    copies (Sub stays in Fin) and, from the push after it, names the change
    a conflict (the dialog's choice is the caller's). Before, getSyncConflicts()
    stayed empty."""
    shown = []
    for _ in range(3):
        r = phone.do("push")  # a conflict, or "sealed with another folder's team key"
        assert r["error"] and r["error"].startswith(f"push: {object_id}: "), r
        r = phone.do("pull")
        assert r["error"] is None, r
        assert _parent(r["view"], sub) == fin, r["view"]["nodes"]
        assert r["view"]["dirty"] == [object_id], r["view"]
        shown.append(r["pulled_conflicts"])
    assert r["view"]["conflicts"] == [object_id], r["view"]
    assert [object_id] in shown, shown  # what the app's conflict dialog is given
    return r


def _synced(phone):
    """The Sync button with Keep my changes: its first push still conflicts,
    the choice then sends the folders put back and the change behind them;
    then a Sync with nothing left."""
    r = phone.do("sync", keep="mine")
    assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r
    r = phone.do("sync", keep="mine")
    assert r["error"] is None, r
    assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
    return r


def _saved_in_fin(db, t, url, object_id, value):
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    row, sub_row = _server_object(db, object_id), _server_object(db, t["sub"])
    assert row["signature_user_id"] == admin_id and row["parent_ref"] == t["sub"], row
    assert _server_entry_dek(db, object_id) == _key_of(laptop, t["fin"]), "the edit went out under another key"
    assert sub_row["parent_ref"] == t["fin"] and sub_row["signature_user_id"] == admin_id, sub_row
    assert _reads(t["alice"], url, object_id) == value
    assert _reads(t["bob"], url, object_id) != value


@pytest.mark.parametrize("only_sub", [False, True])
def test_keep_mine_puts_the_folder_back_and_the_edit_ends_saved_in_fin(server, tmp_path, only_sub):  # noqa: F811
    """Red on the parent: no conflict was named, the edit conflicted on
    every push and x stayed Carol's (or v1) on the server."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub)
    try:
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        _conflicts_on_every_push(phone, t["x"], t["sub"], t["fin"])
        r = _synced(phone)
        assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "phone-edit"
    finally:
        phone.close()
    _saved_in_fin(db, t, url, t["x"], "phone-edit")


def test_use_server_takes_no_refused_copy_and_drops_the_change(server, tmp_path):  # noqa: F811
    """x forged too: the server's x is Carol's copy the log refused. The phone
    takes nothing of it (it would follow Carol's tree). Review 7 B1, B3: the
    change is dropped (exported first) and x goes back to the copy the phone
    held when the edit was queued; before, the refusal named Keep, which the
    server refuses for good to a member who may not write where it holds x."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub=False)
    try:
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        _conflicts_on_every_push(phone, t["x"], t["sub"], t["fin"])
        carols = dict(_server_object(db, t["x"]))
        r = phone.do("sync", keep="server")
        assert t["x"] in r["resolved"], r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        assert _value(r["view"], t["x"]) == "v1" and _parent(r["view"], t["sub"]) == t["fin"]
        assert list(tmp_path.rglob("sezam_unsent_*.json")), "the change was not exported"
        r = phone.do("sync")
        assert r["error"] is None and r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r
    finally:
        phone.close()
    assert _server_object(db, t["x"])["payload_hash"] == carols["payload_hash"]


@pytest.mark.parametrize("keep", ["mine", "server"])
def test_a_new_item_below_a_forged_folder_move(server, tmp_path, keep):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub=True)
    try:
        r = phone.do("create_entry", parent=t["sub"], name="n", value="new")
        assert r["error"] is None, r
        [new] = r["view"]["dirty"]
        _conflicts_on_every_push(phone, new, t["sub"], t["fin"])
        r = phone.do("sync", keep=keep)
        assert r["view"]["conflicts"] == [], r
        r = _synced(phone)
        assert (_value(r["view"], new) == "new") == (keep == "mine"), r["view"]["entries"]
    finally:
        phone.close()
    rows = [o for o in db._storage["vault_objects"] if o["id"] == new]
    if keep == "mine":
        _saved_in_fin(db, t, url, new, "new")
    else:
        assert not rows, rows
        assert _server_object(db, t["sub"])["signature_user_id"] == t["carol_id"]


def test_keep_mine_of_a_delete_below_the_forged_move(server, tmp_path):  # noqa: F811
    """The phone deletes x (Carol's x forged too; the pull refuses her copy,
    judged in the tree this phone took, review 3 B4): Keep puts Sub back and
    the delete goes on top of Carol's x; nothing is left queued."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub=False)
    try:
        assert phone.do("delete_entry", id=t["x"])["error"] is None
        _conflicts_on_every_push(phone, t["x"], t["sub"], t["fin"])
        r = _synced(phone)
        assert _value(r["view"], t["x"]) is None and _parent(r["view"], t["sub"]) == t["fin"]
    finally:
        phone.close()
    admin_id = t["laptop"].db.get_meta("user_id")
    row, sub_row = _server_object(db, t["x"]), _server_object(db, t["sub"])
    assert row["is_deleted"] and row["signature_user_id"] == admin_id, row
    assert sub_row["parent_ref"] == t["fin"] and sub_row["signature_user_id"] == admin_id, sub_row


def test_the_phone_below_refused_rules(tmp_path):
    """mobile/test/below_refused_rules_test.dart (no server): each guard of
    services/below_refused.dart with its case."""
    from tests.test_cross_client_password_change import _phone as flutter_test

    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/below_refused_rules_test.dart")
