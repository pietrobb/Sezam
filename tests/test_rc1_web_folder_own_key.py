"""RC1 #530 on the web page: a folder it makes has a key of its own.

The desktop shares only a folder's own key; a folder the page made was sealed
under its parent's ("This folder has no key of its own to share"). Now the
page makes the folder's key as the desktop does, and a folder moved on the
page keeps it: only its name is sealed again, under the new parent's key.
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def test_web_folder_has_its_own_key_and_keeps_it_on_a_move(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        for name in ("A", "B"):
            assert tab.do("save_object", mode="folder", name=name, parent="ROOT")["error"] is None
        made = {n["name"]: n["id"] for n in tab.do("refresh")["view"]["nodes"]}
        a, b = made["A"], made["B"]
        saved = tab.do("save_object", mode="entry", name="b1", parent=b,
                       fields=[{"key": "password", "value": "s", "sensitive": True}])
        assert saved["error"] is None, saved
        moved = tab.do("save_object", mode="folder", id=b, name="B", parent=a)
        assert moved["error"] is None, moved
    finally:
        tab.kill()

    keys = {o["parent_ref"]: o["id"] for o in db._storage["vault_objects"]
            if o["object_type"] == "dek" and o["parent_ref"] in (a, b)}
    assert set(keys) == {a, b}, keys

    desk.pull()
    own = {r["id"]: r["dek_id"] for r in laptop.db.fetchall("SELECT id, dek_id FROM nodes")}
    assert own[a] == keys[a] and own[b] == keys[b]
    assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (b,))["parent_id"] == a
    (entry,) = laptop.list_entries(b)
    assert laptop.get_field_value(entry["id"], "password") == "s"
    laptop.lock()
