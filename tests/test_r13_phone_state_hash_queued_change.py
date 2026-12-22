"""web-p7 review 3 B2 (OPERATOR RULE, real server): the phone's state hash and
a pull at the same seq after an edit.

The phone's checkpoint keeps the hash of the state it took at a seq. Its
_computeStateHash counted a queued change of a row the server had confirmed
(the row keeps its commit_seq) with its new payload, so the state at an
unchanged seq changed here, not on the server: a pull at the same seq after
an edit said 'STATE MISMATCH at seq N: ciphertext state changed', with no
forgery at all. The app pushes first, so it came after every push the
server refused: under P7 (Carol, with the server, forges Fin/Sub's move into
Ops) pulled before the edit, every Sync failed so, the conflict dialog was
never reached ('Sync failed' only, no full resync dialog), and the full
resync did not end it either. Now a queued change of a confirmed row counts
as the copy it builds on (its base version and hash), and one 'Keep my
changes' built on a copy the pulls refused counts as before it (the copy
this phone's checkpoint holds).

The team is that of tests/test_r13_web_refused_copies_apart.py; the phone is
the unmodified app services (tests/phone_device.py).
"""

from __future__ import annotations

import os

import pytest

from server.app.routers import sync as sync_router
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_phone_conflict_below_refused_folder import _parent, _phone, _saved_in_fin, _value
from tests.test_r13_web_rebase_over_a_forged_move import _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object

MISMATCH = "STATE MISMATCH"


def _honest(url, tmp_path):
    """The phone in step, nothing forged."""
    if flutter() is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    phone = PhoneDevice(url, tmp_path / "phone")
    assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
    assert phone.do("pull")["error"] is None
    return phone


class _Refusing:
    """A lying server that refuses every pushed object (nothing forged, its
    seq unchanged) while `on`."""

    def __init__(self, monkeypatch):
        self.on = False
        real = sync_router._check_objects

        def check(objects, pks):
            out = real(objects, pks)
            if self.on:
                for obj in objects:
                    out[id(obj)] = sync_router._CheckedObject(error="refused by this server")
            return out

        monkeypatch.setattr(sync_router, "_check_objects", check)


@pytest.mark.parametrize("only_sub", [False, True], ids=["x_forged", "only_sub"])
def test_the_usual_order_forgery_pulled_before_the_edit_ends_saved_in_fin(server, tmp_path, only_sub):  # noqa: F811
    """Red on the parent: every Sync said STATE MISMATCH (the push conflict
    at the same seq, then the pull); the conflict was never offered."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub)  # in step, then Carol forges
    try:
        r = phone.do("pull")  # refuses the forged copies: Sub stays in Fin
        assert r["error"] is None, r
        assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "v1"
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        r = phone.do("sync", keep="mine")  # the push conflicts, the pull names it, Keep
        assert MISMATCH not in str(r["error"]), r
        assert r["pulled_conflicts"] == [t["x"]], r  # what the app's dialog is given
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        r = phone.do("sync", keep="mine")
        assert r["error"] is None, r
        assert r["view"]["dirty"] == [] and _value(r["view"], t["x"]) == "phone-edit"
        assert _parent(r["view"], t["sub"]) == t["fin"]
    finally:
        phone.close()
    _saved_in_fin(db, t, url, t["x"], "phone-edit")


def test_a_pull_after_an_edit_at_the_same_seq_passes(server, tmp_path):  # noqa: F811
    """No forgery at all. Red on the parent: STATE MISMATCH."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _honest(url, tmp_path)
    try:
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        for _ in range(2):
            r = phone.do("pull")
            assert r["error"] is None, r
            assert r["view"]["dirty"] == [t["x"]] and _value(r["view"], t["x"]) == "phone-edit"
        r = phone.do("sync")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    assert _server_object(db, t["x"])["version"] == 2
    assert _reads(t["alice"], url, t["x"]) == "phone-edit"


def test_a_push_the_server_refuses_at_the_same_seq_then_the_pull_passes(server, tmp_path, monkeypatch):  # noqa: F811
    """No forgery: the server refuses the push (its seq unchanged), the pull
    at the same seq must pass; once the server takes it, it is saved. Red on
    the parent: STATE MISMATCH on every Sync while refused."""
    url, db = server
    t = _team(url, tmp_path)
    refusing = _Refusing(monkeypatch)
    phone = _honest(url, tmp_path)
    try:
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        refusing.on = True
        for _ in range(2):
            r = phone.do("sync")
            assert r["error"] == f"push: {t['x']}: refused by this server", r
            assert r["view"]["dirty"] == [t["x"]], r["view"]
        refusing.on = False
        r = phone.do("sync")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    assert _reads(t["alice"], url, t["x"]) == "phone-edit"


@pytest.mark.parametrize("way", ["keep", "drop"])
def test_keep_then_a_push_refused_at_the_same_seq_then_the_pull_passes(server, tmp_path, monkeypatch, way):  # noqa: F811
    """P7 (x forged), the usual order; the server refuses the push after
    Keep (its seq unchanged). Keep built Sub and x on the copies the pulls
    refused, which this phone's checkpoint does not hold: counted as those,
    the pull at the same seq said STATE MISMATCH. It passes, and once the
    server takes the push, x ends saved in Fin. Review 7 B1 (`drop`): 'Use
    the server's version' then drops x and Sub put back, each back to the
    copy held, and the pulls at the same seq pass; nothing is sent."""
    url, db = server
    t = _team(url, tmp_path)
    refusing = _Refusing(monkeypatch)
    phone = _phone(url, tmp_path, db, t, only_sub=False)
    try:
        assert phone.do("pull")["error"] is None
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        refusing.on = True
        r = phone.do("sync", keep="mine")  # refused, named, kept, refused again
        assert MISMATCH not in str(r["error"]), r
        assert sorted(r["view"]["dirty"]) == sorted([t["sub"], t["x"]]), r["view"]
        for _ in range(2):
            r = phone.do("pull")
            assert r["error"] is None, r
            assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "phone-edit"
        # Named again (the change and the folder put back).
        assert sorted(r["view"]["conflicts"]) == sorted([t["sub"], t["x"]]), r["view"]
        if way == "drop":
            carols = dict(_server_object(db, t["x"]))
            r = phone.do("sync", keep="server")
            assert MISMATCH not in str(r["error"]) and t["x"] in r["resolved"], r
            for _ in range(2):
                r = phone.do("pull")
                assert r["error"] is None, r
                assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
            assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "v1"
            refusing.on = False
            r = phone.do("sync")
            assert r["error"] is None and r["view"]["dirty"] == [], r
            assert _server_object(db, t["x"])["payload_hash"] == carols["payload_hash"]
            return
        refusing.on = False
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [], r
        _saved_in_fin(db, t, url, t["x"], "phone-edit")
        # Sent: what was counted before the Keep is not counted any more.
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit-2")["error"] is None
        r = phone.do("pull")
        assert r["error"] is None, r
        r = phone.do("sync")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    assert _reads(t["alice"], url, t["x"]) == "phone-edit-2"
