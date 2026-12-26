"""web-p7 review 2 B2 (real server): the desktop's guards of review 1 B4.

The team and forgery of tests/test_r13_desktop_conflict_below_refused_folder.py.

* RZ2: a new item two levels below the refused folder (Sub/N/y, N already on
  the server) finds the refused folder through N: named, and --keep local
  ends it saved in Fin. With the walk stopped at the direct parent nothing was
  named: the stuck state of review 1 B4 again for deeper items.
* RZ4: once the folder is no longer refused (an admin put Sub back in Fin),
  the change is no conflict any more and goes out on its own.
"""

from __future__ import annotations

import copy

from sezam.vault import outbox
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_conflict_below_refused_folder import _named, _sync
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _forge_move, _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object

assert PASSWORD


def test_a_new_item_in_a_sub_folder_of_the_refused_folder_is_named(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    desk = _client(laptop, url)
    n = laptop.create_node("N", parent_id=t["sub"])
    assert desk.push()["conflicts"] == []
    desk.pull()  # N is in step here (its copy is not served again)
    _forge_move(db, t, only_sub=True)
    desk.pull()
    y = laptop.create_entry(n, "y", [{"key": "password", "value": "deep", "sensitive": True}])
    for _ in range(2):
        assert [c["id"] for c in desk.push()["conflicts"]] == [y]
        assert _named(desk, y, t["sub"]) == [(True, True)]
        desk.pull()
    desk.resolve_conflict(y, "local")
    _sync(desk)
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, y)
    row = _server_object(db, y)
    assert row["signature_user_id"] == admin_id and row["parent_ref"] == n, row
    assert _server_entry_dek(db, y) == _key_of(laptop, t["fin"])
    assert _server_object(db, t["sub"])["parent_ref"] == t["fin"]
    assert _reads(t["alice"], url, y) == "deep"
    assert _reads(t["bob"], url, y) != "deep"


def test_no_conflict_once_the_folder_is_no_longer_refused(server, tmp_path):  # noqa: F811
    """The admin (another device of hers) puts Sub back in Fin: the pull takes
    it, the change below it is no conflict any more and goes out."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    _forge_move(db, t, only_sub=True)
    desk = _client(laptop, url)
    desk.pull()
    laptop.update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    assert [c["id"] for c in desk.push()["conflicts"]] == [t["x"]]
    desk.pull()
    assert _named(desk, t["x"], t["sub"]) == [(True, True)]
    fin_dek, ops_dek = _key_of(laptop, t["fin"]), _key_of(laptop, t["ops"])
    fin_key, ops_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek)), bytes(laptop.dek_mgr.unlock_dek(ops_dek))
    _forge(db, laptop, admin_id, copy.deepcopy(_server_object(db, t["sub"])), ops_key, fin_key, fin_dek, t["fin"])
    desk.pull()
    assert desk.get_pull_conflicts() == [] and outbox.has_write(laptop.db, t["x"])
    _sync(desk)
    assert not outbox.has_write(laptop.db, t["x"])
    assert _server_object(db, t["x"])["signature_user_id"] == admin_id
    assert _server_entry_dek(db, t["x"]) == _key_of(laptop, t["fin"])
    assert _reads(t["alice"], url, t["x"]) == "desk-edit"
    assert _reads(t["bob"], url, t["x"]) != "desk-edit"
