"""R11-P0-2 (review 11 of de4a8891): a folder the web page made could end with
items no device can read.

The folder's own key (RC1 #530) went out alone and its failure was caught:
the folder went anyway, and an item saved in it went under a key the server
never got; the key stayed queued past the next save, and Retry was offered
only for a conflict. Now the key, the folder and what is sealed under the key
go out in one atomic request, and nothing sealed under a key the server has
not taken is ever sent. Made offline and saved through a server restore, the
file brings the key back too (R11-P0-1): the item reads in the same tab, a
new tab and on the desktop.
"""

from __future__ import annotations

import copy

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

SYNC_503 = {"method": "POST", "path": "/api/sync", "mode": "status", "status": 503}
OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}


def _node(view: dict, name: str) -> str:
    return {n["name"]: n["id"] for n in view["nodes"]}[name]


def _keys_of(db, folder: str) -> list[dict]:
    return [o for o in db._storage["vault_objects"] if o["object_type"] == "dek" and o["parent_ref"] == folder]


def _password(view: dict, name: str):
    (entry,) = [e for e in view["entries"] if e["name"] == name]
    return None if entry["undecryptable"] else entry["password"]


def test_a_refused_key_takes_its_folder_and_items_with_it(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        refused = tab.do("save_object", mode="folder", name="F", parent="ROOT", fail=SYNC_503)
        assert refused["failure"]["fired"], refused
        shown = tab.do("refresh")
        f = _node(shown["view"], "F")
        # Nothing of it is on the server, and the queue offers Retry.
        assert not _keys_of(db, f)
        assert f not in {o["id"] for o in db._storage["vault_objects"]}
        assert len(shown["view"]["dirty"]) == 2 and shown["retry_offered"], shown

        saved = tab.do("save_object", mode="entry", name="f1", parent=f,
                       fields=[{"key": "password", "value": "f1"}])
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"], saved["view"]["dirty"]
        (key,) = _keys_of(db, f)
        sent = [c for c in saved["calls"] if c["method"] == "POST" and c["path"] == "/api/sync"]
        assert sent and key["id"] in sent[0]["keys"], sent
    finally:
        tab.kill()

    _client(laptop, url).pull()
    (entry,) = laptop.list_entries(f)
    assert laptop.get_field_value(entry["id"], "password") == "f1"
    laptop.lock()


def test_a_folder_made_offline_comes_back_with_its_key_after_a_restore(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    servers = laptop.create_node("Servers")
    cli._server_connect_flow(url, laptop, PASSWORD)
    log = tmp_path / "tab.log"

    tab = WebTab(url, log)
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        backup = copy.deepcopy(db._storage)
        sent = tab.do("save_object", mode="entry", name="c1", parent=servers,
                      fields=[{"key": "password", "value": "c1"}])
        assert sent["error"] is None and not sent["view"]["dirty"], sent
        offline = tab.do("save_object", mode="folder", name="F", parent="ROOT", fail=OFFLINE)
        f = _node(tab.do("refresh")["view"], "F")
        offline = tab.do("save_object", mode="entry", name="f1", parent=f,
                         fields=[{"key": "password", "value": "f1"}], fail=OFFLINE)
        assert offline["failure"]["fired"] and len(offline["view"]["dirty"]) == 3, offline

        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None and len(taken["downloads"]) == 1, taken
        assert tab.do("import_unsent", text=taken["downloads"][0])["error"] is None
        assert tab.do("retry")["error"] is None
        back = tab.do("refresh")
        assert back["error"] is None and not back["view"]["dirty"], back
        assert (_password(back["view"], "f1"), _password(back["view"], "c1")) == ("f1", "c1")
    finally:
        tab.kill()

    other = WebTab(url, tmp_path / "other.log")
    try:
        fresh = other.do("login", username="admin", password=PASSWORD)
        assert fresh["error"] is None, fresh
        assert (_password(fresh["view"], "f1"), _password(fresh["view"], "c1")) == ("f1", "c1")
    finally:
        other.kill()

    _client(laptop, url).pull()
    (entry,) = laptop.list_entries(f)
    assert laptop.get_field_value(entry["id"], "password") == "f1"
    laptop.lock()
