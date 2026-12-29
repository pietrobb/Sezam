"""R11-P0-4 (review 11 of de4a8891), web: one reply is not a rollback.

One unsigned pull reply with a lower head or another check_token asked the
user at once whether to take the server's state; one click took it and set
the page's unsent work aside. Any error whose text held "410" (a 502 with
"84102" in it) started a full pull with the same question, and so did a 410
from tombstone GC, though the server had gone nowhere.

Now the core's gate asks for the head again; only a second reply showing the
rollback asks the user, who confirms with the account password. A 410 is told
by its status, and the full pull after it keeps the queue and sends it.
"""

from __future__ import annotations

import copy

from sezam import cli
from tests.cleared_marks_until_l1_6 import clear_marks
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}


def _lie(**patch) -> dict:
    return {"method": "GET", "path": "/api/sync", "mode": "patch", "patch": patch}


def _names(view: dict) -> set[str]:
    return {e["name"] for e in view["entries"]}


def _setup(url, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    tab = WebTab(url, tmp_path / "tab.log")
    login = tab.do("login", username="admin", password=PASSWORD)
    assert login["error"] is None, login
    return laptop, folder, tab


def _save(tab, folder, name, **kwargs) -> dict:
    return tab.do("save_object", mode="entry", name=name, parent=folder,
                  fields=[{"key": "password", "value": name}], **kwargs)


def test_one_lying_reply_asks_nothing_and_takes_nothing(server, tmp_path):  # noqa: F811
    url, _db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        assert _save(tab, folder, "w1")["error"] is None
        assert _save(tab, folder, "w2", fail=OFFLINE)["view"]["dirty"]
        for lie in (_lie(head_commit_seq=0), _lie(check_token="made-up")):
            pulled = tab.do("refresh", confirm=True, fail=lie)
            assert pulled["failure"]["fired"], pulled
            assert pulled["error"] is None, pulled
            assert not pulled["confirms"] and not pulled["downloads"], pulled
            assert {"db01", "w1", "w2"} <= _names(pulled["view"]) and pulled["view"]["dirty"]
        sent = tab.do("retry")
        assert sent["error"] is None and not sent["view"]["dirty"], sent
    finally:
        tab.kill()


def test_an_error_mentioning_410_starts_no_full_pull(server, tmp_path):  # noqa: F811
    url, _db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        assert _save(tab, folder, "w1", fail=OFFLINE)["view"]["dirty"]
        failed = tab.do("refresh", confirm=True, fail={
            "method": "GET", "path": "/api/sync", "mode": "status", "status": 502,
            "detail": "upstream 84102 Gone"})
        assert failed["error"], failed
        assert not failed["confirms"] and not failed["downloads"], failed
        assert [c for c in failed["calls"] if c["path"] == "/api/sync" and c["method"] == "GET"] == [
            {"method": "GET", "path": "/api/sync", "status": "injected status"}], failed["calls"]
        assert failed["view"]["dirty"], failed["view"]
        sent = tab.do("retry")
        assert sent["error"] is None and not sent["view"]["dirty"], sent
        assert "w1" in _names(sent["view"])
    finally:
        tab.kill()


def test_taking_a_restored_server_needs_the_password(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        backup = copy.deepcopy(db._storage)
        assert _save(tab, folder, "lost")["error"] is None
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))

        wrong = tab.do("refresh", confirm=True, takeover_password="not the password")
        assert "rollback_wrong_password" in (wrong["error"] or ""), wrong
        assert any("attack" in c or "rollback_confirm" in c for c in wrong["confirms"]), wrong
        assert "lost" in _names(wrong["view"]) and not wrong["downloads"], wrong

        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None, taken
        assert _names(taken["view"]) == {"db01"} and len(taken["downloads"]) == 1, taken
    finally:
        tab.kill()


def test_a_410_from_tombstone_gc_keeps_the_queue_and_sends_it(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, folder, tab = _setup(url, tmp_path)
    try:
        gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
        assert _client(laptop, url).push()["conflicts"] == []
        assert "gone" in _names(tab.do("refresh")["view"])
        assert _save(tab, folder, "offline", fail=OFFLINE)["view"]["dirty"]
        laptop.delete_entry(gone)
        assert _client(laptop, url).push()["conflicts"] == []
        clear_marks(db)

        pulled = tab.do("refresh", confirm=True)
        assert pulled["error"] is None, pulled
        assert any(c.get("status") == 410 for c in pulled["calls"]), pulled["calls"]
        assert not pulled["confirms"] and not pulled["downloads"], pulled
        assert _names(pulled["view"]) == {"db01", "offline"} and pulled["view"]["dirty"], pulled["view"]
        sent = tab.do("retry")
        assert sent["error"] is None and not sent["view"]["dirty"], sent
    finally:
        tab.kill()
    _client(laptop, url).pull()
    assert {e["name"] for e in laptop.list_entries(folder)} == {"db01", "offline"}
    laptop.lock()
