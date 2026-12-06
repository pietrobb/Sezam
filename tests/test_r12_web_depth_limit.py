"""Review 12 of d70aba5 (low), web: own folders deeper than 64 the other devices refuse.

The browser created a folder or an item with 64 folders or more above it,
or moved a folder's subtree down there; the server took it, and the laptop
refused it ("more than 64 folders above it, or a cycle"), as every client
does since R11-P1-1. Now the browser refuses it first, with the reason.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault.sync_writers import IGNORED_WRITES_META
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

TOO_DEEP = "entry.too_deep"  # the tab's t() answers the message key


def _node(view: dict, name: str) -> str:
    ids = [n["id"] for n in view["nodes"] if n["name"] == name]
    assert ids, f"the browser does not show the folder {name} it just made"
    return ids[0]


def test_the_browser_creates_or_moves_nothing_the_laptop_refuses_as_too_deep(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Servers")
    cli._server_connect_flow(url, laptop, PASSWORD)
    before = {r["id"] for r in laptop.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0")}

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        view = tab.do("login", username="admin", password=PASSWORD)
        assert view["error"] is None, view
        chain = [_node(view["view"], "Servers")]  # one folder above it
        refused = None
        for level in range(70):
            done = tab.do("save_object", mode="folder", name=f"L{level}", parent=chain[-1])
            if done["error"]:
                refused = done["error"]
                break
            chain.append(_node(done["view"], f"L{level}"))
        assert refused is not None and TOO_DEEP in refused, refused
        assert len(chain) == 63  # Servers and L0..L61: L61 has 63 folders above it

        item = tab.do("save_object", mode="entry", name="too deep", parent=chain[-1],
                      fields=[{"key": "password", "value": "x"}])
        assert TOO_DEEP in (item["error"] or ""), item["error"]

        branch = tab.do("save_object", mode="folder", name="B", parent="ROOT")
        assert branch["error"] is None, branch
        b = _node(branch["view"], "B")
        assert tab.do("save_object", mode="folder", name="B1", parent=b)["error"] is None
        # B fits one above the deepest; its child B1 would have 64 above it.
        moved = tab.do("save_object", mode="folder", id=b, parent=chain[-2])
        assert TOO_DEEP in (moved["error"] or ""), moved["error"]
        entry_moved = tab.do("save_object", mode="entry", name="kept", parent=b,
                             fields=[{"key": "password", "value": "y"}])
        assert entry_moved["error"] is None, entry_moved
        kept = next(e["id"] for e in entry_moved["view"]["entries"] if e["name"] == "kept")
        moved = tab.do("save_object", mode="entry", id=kept, parent=chain[-1])
        assert TOO_DEEP in (moved["error"] or ""), moved["error"]
        assert not tab.do("retry")["view"]["dirty"]
    finally:
        tab.kill()

    _client(laptop, url).pull()
    assert (laptop.db.get_meta_json(IGNORED_WRITES_META) or {}) == {}, "the laptop refused what the browser made"
    now = {r["id"] for r in laptop.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0")}
    assert len(now - before) == 62 + 2  # L0..L61, B and B1
    laptop.lock()
