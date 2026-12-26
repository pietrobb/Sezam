"""R13 int10-d: restore-2 and edit-vs-move together (D4 (1), (2)).

restore-2: what an admin's device had taken of a writer who is out by now goes
back over the server's refused copy. edit-vs-move: the newest contents the
devices know of go along when another device moves the folder an item is in.
"""

from __future__ import annotations

import copy
import json

import pytest

from sezam.vault import revocation, sync_push
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_edit_vs_move import NAME, case  # noqa: F401  (fixture)
from tests.test_r13_r2_launder import _new_desktop, _page
from tests.test_r13_r2_launder_review1 import _pw, _sealed, _serve
from tests.test_r13_restore_requeued_rekey import _restored
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


@pytest.mark.parametrize("comes", ["page", "laptop"])
def test_an_older_copy_stays_below_an_edit_that_is_to_come_home(case, monkeypatch, comes):  # noqa: F811
    """Alice took y from Fin/A into Hers and edited it; the second desktop,
    which never held y, moved Hers into Ops and removes her. The re-key landed
    and the way home of y was cut (bring_home). Another device of the admin
    holds "old": what a writer who is out left on a replaced key went back over
    her edit there, and "new" was on no device any more."""
    c = case()
    a = c.alice.create_node("A", parent_id=c.t["fin"])
    c.alice.move_entry(c.y, a)
    c.members.push()
    c.client.pull()
    tab = _page(c.url, c.tmp_path)
    try:
        c.alice.move_entry(c.y, c.hers)
        c.alice_edits()
        c.moves("second")
        with monkeypatch.context() as cut:
            cut.setattr(sync_push, "bring_home", lambda _client: set())
            revocation.revoke_member(c.second, c.second_client, c.t["alice_id"])
        edit = _server_object(c.db, c.y)
        assert edit["signature_user_id"] == c.t["alice_id"]
        if comes == "page":
            assert tab.do("refresh")["error"] is None
        else:
            c.client.full_resync(confirmed=True)
            assert c.client.push()["conflicts"] == []
        assert _server_object(c.db, c.y)["version"] == edit["version"]
        c.second_client.pull()
        c.second_client.push()
        assert tab.do("refresh")["error"] is None
    finally:
        tab.kill()
    c.syncs()
    assert c.read() == ["new", "new"] and _reads(c.second, c.url, c.y) == "new"


@pytest.mark.parametrize("held_in", ["fin", "ops"])
def test_over_a_lost_key_no_edit_of_the_removed_member_goes_along(case, held_in):  # noqa: F811
    """A page removed Alice (Fin: K1 to K2), the server went back to a backup
    from before and Carol's device put the log back. Alice, with the server,
    puts a newer y under K1 below Hers, which is in Ops: no device takes it.
    The page that makes K3 seals the copy it had taken, in Fin/A; one it held
    in Hers itself (held_in) goes nowhere."""
    c = case()
    first = _key_of(c.lap, c.t["fin"])
    if held_in == "fin":
        c.alice.move_entry(c.y, c.alice.create_node("A", parent_id=c.t["fin"]))
        c.members.push()
    old_page, page = _page(c.url, c.tmp_path, "old_page"), _page(c.url, c.tmp_path)
    c.moves("second")
    try:
        assert old_page.do("refresh")["view"]["entries"]
        backup = copy.deepcopy(c.db._storage)
        assert page.do("revoke", user_id=c.t["alice_id"])["error"] is None
        carol = _client(c.t["carol"], c.url)
        carol.pull()
        _restored(c, backup)
        carol.full_resync(confirmed=True)
        _serve(c.db, c.t, c.y, "alice", c.hers, 9, _sealed(
            c.t, c.y, first, 9, NAME, json.dumps({"fields": _pw("planted")}).encode()))
        assert old_page.do("refresh", confirm=True)["error"] is None
    finally:
        old_page.kill()
        page.kill()
    new = _new_desktop(c.url, c.tmp_path, "next")[0]
    assert _key_of(new, c.t["fin"]) != first
    if held_in == "fin":
        assert _reads(new, c.url, c.y) == "old"
    else:
        assert new.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (c.y,)) is None
