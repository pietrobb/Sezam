"""web-p7 review 4 B3 (OPERATOR RULE, real server): the phone's guards of
review 3 B1 and B2 for a delete.

The team of tests/test_r13_web_refused_copies_apart.py; the phone is the
unmodified app services (tests/phone_device.py), in step, nothing forged.

* Review 3 B1 for a kept delete: the dialog's 'Keep my changes' of a delete
  comes with a server version the phone holds no copy of. Rebased on that
  version with no hash, the delete went out as a base the server refuses
  (426) for the whole request: every later Sync failed and nothing was sent.
* Review 3 B2 for a delete: a queued delete of a row the server confirmed
  is made on a live copy, and counts as that copy in the state hash. Counted
  as deleted, a pull at the same seq after a push the server refused said
  STATE MISMATCH on every Sync.
"""

from __future__ import annotations

from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r13_phone_state_hash_queued_change import MISMATCH, _honest, _Refusing
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object


def _admin(t):
    return t["laptop"].db.get_meta("user_id")


def test_a_kept_delete_never_rebases_on_a_server_copy_it_holds_no_hash_of(server, tmp_path):  # noqa: F811
    """An honest conflict: the laptop edited x, the phone deleted it; the
    dialog's Keep comes with a server version the phone holds no copy of.
    Nothing is kept on it, the phone's new item goes out (no 426), and the
    Keep with the copy held aside ends synced with x deleted."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    phone = _honest(url, tmp_path)
    try:
        _client(laptop, url).pull()
        laptop.update_entry(t["x"], fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
        assert _client(laptop, url).push()["conflicts"] == []
        assert phone.do("delete_entry", id=t["x"])["error"] is None
        phone.do("push")  # a conflict
        r = phone.do("pull")  # the laptop's copy held aside
        assert r["view"]["conflicts"] == [t["x"]], r["view"]
        r = phone.do("keep", id=t["x"], server_version=7)
        assert r["error"] == "not kept", r
        r = phone.do("create_entry", parent=t["fin"], name="other", value="o")
        assert r["error"] is None, r
        [new] = [d for d in r["view"]["dirty"] if d != t["x"]]
        r = phone.do("push")
        assert "426" not in str(r["error"]), r
        assert r["view"]["dirty"] == [t["x"]], r["view"]  # the new item went out
        r = phone.do("sync", keep="mine")
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r
        assert all(e["id"] != t["x"] for e in r["view"]["entries"]), r["view"]
    finally:
        phone.close()
    assert _server_object(db, new)["signature_user_id"] == _admin(t)
    row = _server_object(db, t["x"])
    assert row["is_deleted"] and row["signature_user_id"] == _admin(t), row


def test_a_delete_the_server_refuses_at_the_same_seq_then_the_pull_passes(server, tmp_path, monkeypatch):  # noqa: F811
    """The server refuses the delete (its seq unchanged); the pull at the
    same seq passes, and once the server takes it, x is deleted."""
    url, db = server
    t = _team(url, tmp_path)
    refusing = _Refusing(monkeypatch)
    phone = _honest(url, tmp_path)
    try:
        assert phone.do("delete_entry", id=t["x"])["error"] is None
        refusing.on = True
        for _ in range(2):
            r = phone.do("sync")
            assert MISMATCH not in str(r["error"]), r
            assert r["error"] == f"push: {t['x']}: refused by this server", r
            assert r["view"]["dirty"] == [t["x"]], r["view"]
            r = phone.do("pull")
            assert r["error"] is None, r
        refusing.on = False
        r = phone.do("sync")
        assert r["error"] is None and r["view"]["dirty"] == [], r
        assert all(e["id"] != t["x"] for e in r["view"]["entries"]), r["view"]
    finally:
        phone.close()
    row = _server_object(db, t["x"])
    assert row["is_deleted"] and row["signature_user_id"] == _admin(t), row
