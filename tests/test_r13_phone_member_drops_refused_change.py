"""web-p7 review 7 B1, B3 (OPERATOR RULE, real server): the phone of a
member who may not write the tree a forged move put her folder in.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read).
Alice makes S2 in Fin and x2 in it. Carol, with the server, forges S2's move
into Ops (and, but for `only_s2`, x2 under Ops's key). Alice's phone refuses
both and keeps S2 in Fin; her edit of x2 is refused by the server on every
push, and so is S2 put back by 'Keep my changes' (leaving Ops needs write
access there).

Before (HEAD of review 7): after Keep, 'Use the server's version' gave
'2 conflict(s) not resolved' and the full resync kept S2 queued and in
conflict for good; without Keep (x2 forged) it raised KeepMineRequired, and
the full resync kept x2 queued in the same conflict; a member demoted while
her change waited was left with 'N conflict(s) not resolved' for good.

Now 'Use the server's version' of such a change drops it (the user's choice),
exported first, with the folders Keep put back for it: each goes back to the
copy the phone held when it was queued (queued_base.dart). The full resync
goes back the same way and keeps no refused copy queued. Every path ends
with nothing dirty, no conflict and clean syncs; S2 stays in Fin, x2 the copy
Alice took ('a1'); nothing of Alice's reaches the server, Bob reads nothing.
"""

from __future__ import annotations

import pytest

from sezam.vault.revocation import grant_member
from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_member_drops_refused_change import _forge_all
from tests.test_r13_phone_conflict_below_refused_folder import _parent, _value
from tests.test_r13_phone_keep_below_refused_review3 import _alice_folder, _root_key_for
from tests.test_r13_web_rebase_over_a_forged_move import _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object


def _refused_edit(url, db, t, tmp_path, only_s2):
    s2, x2 = _alice_folder(t, url)
    _root_key_for(db, t, url, t["alice"])
    phone = PhoneDevice(url, tmp_path / "phone")
    assert phone.do("connect", username="alice", password=PASSWORD)["error"] is None
    assert phone.do("pull")["error"] is None
    _forge_all(db, t, s2, x2, only_s2)
    r = phone.do("pull")
    assert r["error"] is None and _parent(r["view"], s2) == t["fin"], r
    assert phone.do("edit_entry", id=x2, name="x2", value="alice-phone")["error"] is None
    assert phone.do("push")["error"]
    r = phone.do("pull")
    assert r["error"] is None and x2 in r["view"]["conflicts"], r
    before = {i: dict(_server_object(db, i)) for i in (s2, x2)}
    return phone, s2, x2, before


def _ends_synced(phone, db, t, url, tmp_path, s2, x2, before, r):
    # The Sync that drops it pushed first (the app's order: push, pull, the
    # dialog): that push was refused once more.
    assert r["error"] is None or r["error"].startswith("push:"), r
    for _ in range(2):
        r = phone.do("sync", keep="server")
        assert r["error"] is None, r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
    assert _parent(r["view"], s2) == t["fin"], r["view"]["nodes"]
    assert _value(r["view"], x2) == "a1", r["view"]["entries"]
    for i in (s2, x2):  # nothing of Alice's reached the server
        now = _server_object(db, i)
        assert (now["version"], now["payload_hash"]) == (before[i]["version"], before[i]["payload_hash"]), i
    assert _server_object(db, s2)["parent_ref"] == t["ops"]
    assert _reads(t["bob"], url, x2) != "alice-phone"
    assert list(tmp_path.rglob("sezam_unsent_*.json")), "the change was not exported"


@pytest.mark.parametrize("only_s2", [False, True], ids=["x2_forged", "only_s2"])
@pytest.mark.parametrize("keep_first", [False, True], ids=["server", "keep_then_server"])
def test_use_server_drops_the_change_and_ends_synced(server, tmp_path, only_s2, keep_first):  # noqa: F811
    """Red on the parent: after Keep, 'refused: 2 conflict(s) not resolved'
    for good; without Keep, KeepMineRequired (x2 forged) or nothing taken."""
    url, db = server
    t = _team(url, tmp_path)
    phone, s2, x2, before = _refused_edit(url, db, t, tmp_path, only_s2)
    try:
        if keep_first:
            for _ in range(2):  # Keep queues S2 put back; the server refuses it
                r = phone.do("sync", keep="mine")
                assert r["error"], r
            assert s2 in r["view"]["dirty"] and x2 in r["view"]["conflicts"], r["view"]
        r = phone.do("sync", keep="server")
        assert x2 in r["resolved"], r
        _ends_synced(phone, db, t, url, tmp_path, s2, x2, before, r)
    finally:
        phone.close()


@pytest.mark.parametrize("only_s2", [False, True], ids=["x2_forged", "only_s2"])
@pytest.mark.parametrize("keep_first", [False, True], ids=["resync", "keep_then_resync"])
def test_the_full_resync_keeps_no_refused_change_queued(server, tmp_path, only_s2, keep_first):  # noqa: F811
    """Red on the parent: the resync kept S2 (after Keep) or x2 (x2 forged)
    queued and in conflict, and every later Sync failed."""
    url, db = server
    t = _team(url, tmp_path)
    phone, s2, x2, before = _refused_edit(url, db, t, tmp_path, only_s2)
    try:
        if keep_first:
            phone.do("sync", keep="mine")
            phone.do("sync", keep="mine")
        r = phone.do("full_resync")
        _ends_synced(phone, db, t, url, tmp_path, s2, x2, before, r)
    finally:
        phone.close()


def test_a_member_demoted_while_her_change_waits_drops_it(server, tmp_path):  # noqa: F811
    """Review 7 B3 (2): Alice is let only read Fin while her edit waits. Keep
    is refused by the log (nothing queued); 'Use the server's version' gave
    'refused: 1 conflict(s) not resolved' for good. It drops the change."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    phone, s2, x2, before = _refused_edit(url, db, t, tmp_path, only_s2=False)
    try:
        grant_member(laptop, _client(laptop, url), t["alice"].db.get_meta("user_id"), t["fin"], "read",
                     confirm_fingerprint=lambda fp: True)
        r = phone.do("sync", keep="mine")
        assert r["error"] and "TeamLogRefused" in r["error"], r
        assert r["view"]["dirty"] == [x2], r["view"]
        r = phone.do("sync", keep="server")
        assert x2 in r["resolved"] and (r["error"] is None or r["error"].startswith("push:")), r
        for _ in range(2):
            r = phone.do("sync", keep="server")
            assert r["error"] is None, r
            assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        for i in (s2, x2):
            now = _server_object(db, i)
            assert (now["version"], now["payload_hash"]) == (before[i]["version"], before[i]["payload_hash"]), i
        assert list(tmp_path.rglob("sezam_unsent_*.json"))
    finally:
        phone.close()



def test_use_server_of_the_change_first_drops_the_folder_put_back_too(server, tmp_path):  # noqa: F811
    """After Keep both S2 and x2 are listed. The dialog resolves them in its
    order: x2 first drops S2 put back with it, and S2, next, is resolved
    already (not 'not resolved', which would send the user to a full
    resync)."""
    url, db = server
    t = _team(url, tmp_path)
    phone, s2, x2, before = _refused_edit(url, db, t, tmp_path, only_s2=False)
    try:
        phone.do("sync", keep="mine")
        r = phone.do("sync", keep="mine")
        assert sorted(r["view"]["conflicts"]) == sorted([s2, x2]), r["view"]
        r = phone.do("use_server", id=x2)
        assert r["error"] is None, r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        r = phone.do("use_server", id=s2)
        assert r["error"] is None, r
        r = phone.do("sync", keep="server")
        _ends_synced(phone, db, t, url, tmp_path, s2, x2, before, r)
    finally:
        phone.close()

def _forget_copy_held(tmp_path, object_id):
    """As a change queued by an older Sezam: no copy held (queued_base.dart)."""
    import sqlite3

    (path,) = list(tmp_path.rglob("sezam_vault.db"))
    with sqlite3.connect(path) as conn:
        assert conn.execute("DELETE FROM settings WHERE key = ?", ("queued_base_copy:" + object_id,)).rowcount == 1


@pytest.mark.parametrize("which", ["folder", "item"])
@pytest.mark.parametrize("way", ["server", "resync"])
def test_a_change_with_no_copy_held(server, tmp_path, which, way):  # noqa: F811
    """x2 forged, Keep first, and no copy held of S2 (`folder`) or of x2
    (`item`), as for a change queued by an older Sezam. 'Use the server's
    version' changes nothing then (unresolved: the app offers the full
    resync). The full resync keeps the folder as it is here, not queued; the
    item leaves this phone (its edit is in the export file) until a pull
    brings a copy it takes. It ends synced and nothing is sent."""
    url, db = server
    t = _team(url, tmp_path)
    phone, s2, x2, before = _refused_edit(url, db, t, tmp_path, only_s2=False)
    try:
        phone.do("sync", keep="mine")
        r = phone.do("sync", keep="mine")
        assert s2 in r["view"]["dirty"], r["view"]
        _forget_copy_held(tmp_path, s2 if which == "folder" else x2)
        if way == "server":
            r = phone.do("sync", keep="server")
            # (S2 alone, with its copy held, may go back; x2 waits.)
            assert r["error"] and r["error"].endswith("conflict(s) not resolved"), r
            assert x2 in r["view"]["dirty"], r["view"]
        r = phone.do("full_resync")
        assert r["error"] is None, r
        for _ in range(2):
            r = phone.do("sync", keep="server")
            assert r["error"] is None, r
            assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        assert _parent(r["view"], s2) == t["fin"], r["view"]["nodes"]
        assert _value(r["view"], x2) == ("a1" if which == "folder" else None), r["view"]["entries"]
        for i in (s2, x2):
            now = _server_object(db, i)
            assert (now["version"], now["payload_hash"]) == (before[i]["version"], before[i]["payload_hash"]), i
    finally:
        phone.close()
