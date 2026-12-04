"""R11-P0-1 (review 11 of de4a8891): accepting a restored server on the web
page threw away what the page had sent and the server lost, with no file.

Rule (b) (RC1 #528) takes the server's state, but what only the page had is
saved to a file first (docs/ZNAME_OBMEDZENIA.md, step 3). The page saved its
queue alone: a folder F with its own key, an item f1 in it, an item c1 and an
edit r1, all sent before the server was restored from an older backup, were
gone. Now the page saves everything it holds of its own that the restored
server lacks or holds older (the core decides which), with the folder's key,
and the import sends it again: a second tab and the desktop read all of it.
"""

from __future__ import annotations

import copy
import json

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _entries(view: dict) -> dict[str, dict]:
    return {e["name"]: e for e in view["entries"]}


def test_web_saves_what_the_restored_server_lost_and_imports_it(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    servers = laptop.create_node("Servers")
    laptop.create_entry(servers, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    log = tmp_path / "tab.log"

    tab = WebTab(url, log)
    try:
        login = tab.do("login", username="admin", password=PASSWORD)
        assert login["error"] is None, login
        db01 = _entries(login["view"])["db01"]["id"]
        backup = copy.deepcopy(db._storage)

        assert tab.do("save_object", mode="folder", name="F", parent="ROOT")["error"] is None
        f = {n["name"]: n["id"] for n in tab.do("refresh")["view"]["nodes"]}["F"]
        for name, parent in (("f1", f), ("c1", servers)):
            saved = tab.do("save_object", mode="entry", name=name, parent=parent,
                           fields=[{"key": "password", "value": name}])
            assert saved["error"] is None, saved
        r1 = tab.do("save_object", mode="entry", id=db01, name="db01", fields=[{"key": "password", "value": "r1"}])
        assert r1["error"] is None, r1
        sent = tab.do("refresh")
        assert sent["error"] is None and not sent["view"]["dirty"], sent
        made = _entries(sent["view"])
        f1, c1 = made["f1"]["id"], made["c1"]["id"]

        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None, taken
        assert any("rollback_confirm" in c for c in taken["confirms"]), taken
        # Rule (b): the page now shows the restored server's state ...
        assert set(_entries(taken["view"])) == {"db01"} and not taken["view"]["dirty"]
        # ... and the file holds all four, with F's own key.
        assert len(taken["downloads"]) == 1, taken["downloads"]
        saved = json.loads(taken["downloads"][0])
        by_id = {o["id"]: o for o in saved["objects"]}
        assert {f, f1, c1, db01} <= set(by_id), sorted(by_id)
        assert any(o["object_type"] == "dek" and o["parent_ref"] == f for o in saved["objects"]), saved
        assert by_id[db01]["base_version"] < by_id[db01]["version"]

        imported = tab.do("import_unsent", text=taken["downloads"][0])
        assert imported["error"] is None, imported
        retried = tab.do("retry")
        assert retried["error"] is None, retried
        back = tab.do("refresh")
        assert back["error"] is None and not back["view"]["dirty"], back
        shown = _entries(back["view"])
        assert {name: shown[name]["password"] for name in ("f1", "c1", "db01")} == {
            "f1": "f1", "c1": "c1", "db01": "r1"}, shown
    finally:
        tab.kill()

    other = WebTab(url, tmp_path / "other.log")
    try:
        fresh = other.do("login", username="admin", password=PASSWORD)
        assert fresh["error"] is None, fresh
        shown = _entries(fresh["view"])
        assert not any(e["undecryptable"] for e in shown.values()), shown
        assert {name: shown[name]["password"] for name in ("f1", "c1", "db01")} == {
            "f1": "f1", "c1": "c1", "db01": "r1"}, shown
    finally:
        other.kill()

    _client(laptop, url).pull()
    (entry,) = laptop.list_entries(f)
    assert laptop.get_field_value(entry["id"], "password") == "f1"
    values = {e["name"]: laptop.get_field_value(e["id"], "password") for e in laptop.list_entries(servers)}
    assert values == {"db01": "r1", "c1": "c1"}
    laptop.lock()
