"""SPEC G4 on the web page: an own key the server holds in a copy no password
of this account opens. The folder is named with a sentence a person
understands, everything else is read and typed (below a root whose own key is
the dead one too), nothing is written in the closed folder, and it opens as
soon as another device of the account sends a copy that opens.
"""

from __future__ import annotations

import pytest

from sezam import cli
from tests import web_tab
from tests.test_dead_own_key_shuts_nothing import LOCKED, SECRETS, _all_read, _field, _filled, _folder, _key, _send_dead
from tests.test_integration_client_server import PASSWORD, _client, _logged_member, server  # noqa: F401
from tests.test_key_change_cut_everywhere import _learns, _syncs
from tests.test_page_password_change import NEW
from tests.test_r13_i13_folder_in_a_removed_members_tree import _as_before, story  # noqa: F401

# The rows of the tree as they are drawn, in order.
SHOWN = """
  async shown() {
    const from = created.length;
    page('renderTree')(page('state').tree);
    stepData = created.slice(from).map(e => e.innerHTML || e.textContent || '').filter(Boolean);
    return null;
  },
  // Selected in the tree: are the buttons to change and to delete it there?
  async offered_for(step) {
    page('renderEntry')(page('state').entries[step.id]);
    const there = id => !document.getElementById(id).classList.contains('hidden');
    stepData = { edit: there('edit-entry-btn'), delete: there('delete-entry-btn') };
    return null;
  },
  // The folders the window for a new item offers.
  async offered() {
    const from = created.length;
    page('populateParentSelect')(null);
    stepData = created.slice(from).map(e => e.value).filter(Boolean);
    return null;
  },
  // The key a change of an item in this folder is sealed under.
  async sealed_under(step) {
    stepData = page('resolveWriteDekId')(step.parent, { parent_ref: step.parent, dekId: step.key, tier: step.tier });
    return null;
  },
"""


@pytest.fixture
def account(server, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(web_tab, "TAB", web_tab.TAB.replace("const tabActions = {", "const tabActions = {" + SHOWN, 1))
    url, db = server
    laptop = _filled(tmp_path / "laptop")
    cli._server_connect_flow(url, laptop, PASSWORD)
    _syncs(laptop, url)
    tabs = []

    def dead(which: str, password: str = PASSWORD):
        _send_dead(db, laptop, url, _key(laptop, which))
        tabs.append(web_tab.WebTab(url, tmp_path / f"tab{len(tabs)}.log"))
        assert tabs[-1].do("login", username="admin", password=password)["error"] is None
        return tabs[-1]

    yield url, db, laptop, dead
    for tab in tabs:
        tab.kill()


def _read(tab) -> dict:
    return {e["name"]: e["password"] for e in tab.do("refresh")["view"]["entries"] if not e["undecryptable"]}


def _shown(tab) -> list[str]:
    return tab.do("shown")["data"]


@pytest.mark.parametrize("which", [w for w in LOCKED if w != "audit"])
def test_everything_else_is_read_and_typed_and_the_folder_opens_again(account, which):
    url, db, laptop, dead = account
    old_lab, servers, mine = (_folder(laptop, name) for name in ("Old lab", "Servers", "Mine"))
    closed = {"folder": old_lab, "root": laptop.db.get_meta("root_node_id"), "personal": mine}.get(which)
    tab = dead(which)

    assert _read(tab) == {t: v for t, v in SECRETS.items() if t not in LOCKED[which]}
    rows = _shown(tab)
    named = [row for row in rows if "tree.does_not_open" in row]
    assert len(named) == len([row for row in rows if row == "tree.why_closed"]) == (1 if closed else 0), rows
    assert not any("tree.other_personal" in row for row in rows), rows  # it is nobody else's

    # Typed: in a folder whose own key opens. Not in the closed one: under
    # another key the folder's own devices would not look for it there.
    open_folder = old_lab if which != "folder" else servers
    assert tab.do("save_object", mode="entry", name="meanwhile", parent=open_folder, fields=_field("kept"))["error"] is None
    if closed:
        before = len(db._storage["vault_objects"])
        refused = tab.do("save_object", mode="entry", name="in the dark", parent=closed, fields=_field("x"))
        assert "tree.why_closed" in str(refused["error"]), refused
        assert len(db._storage["vault_objects"]) == before

    # The laptop still has the key: its next sync sends a copy that opens.
    _syncs(laptop, url)
    assert _read(tab) == {**SECRETS, "meanwhile": "kept"}
    assert not any("does_not_open" in row or "why_closed" in row for row in _shown(tab))
    _client(laptop, url).pull()
    assert _all_read(laptop) == {*SECRETS, "meanwhile"}


@pytest.mark.parametrize("which", ["folder", "root"])
def test_a_folder_that_does_not_open_is_not_offered(account, which):
    """Every other one is, also below a top folder that does not open: there
    only their names cannot be read."""
    _url, _db, laptop, dead = account
    ids = {name: _folder(laptop, name) for name in ("Old lab", "Servers", "Mine")}
    offered = dead(which).do("offered")["data"]
    assert (laptop.db.get_meta("root_node_id") in offered, ids["Old lab"] in offered) == (
        which == "folder", which == "root"), offered
    assert {ids["Servers"], ids["Mine"]} <= set(offered)


def test_no_second_root_is_made_beside_one_that_does_not_open(story):  # noqa: F811
    """A page whose account had no root makes one, to bring home the shared
    folders of a removed member. An account whose root does not open here has one."""
    _as_before(story)
    root = story.own_root(story.dave)
    key = story.dave.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (root,))["dek_id"]
    _send_dead(story.db, story.dave, story.url, key)
    before = story.place()
    page = story.page("p", "dave")
    page.do("refresh", confirm=True)
    roots = {o["id"] for o in story.db._storage["vault_objects"]
             if o["object_type"] == "node" and o["owner_id"] == story.dave_id and not o["parent_ref"]}
    assert roots == {root} and story.place() == before
    story.sync(story.dave)
    assert story.shown(page) == {name: name for name in story.items}
    assert story.place() == (root, 2, story.dave_id)


def test_an_item_that_does_not_open_is_not_typed_over(account, tmp_path):
    """The admin's page offered an empty form for it; saved, the item was gone."""
    url, _db, laptop, dead = account
    _logged_member(url, tmp_path, laptop, "bob")
    _syncs(laptop, url)
    item = next(e["id"] for e in laptop.list_entries(_folder(laptop, "Servers")) if e["name"] == "only-me")
    tab = dead("tier2")
    assert next(e for e in tab.do("view")["view"]["entries"] if e["id"] == item)["undecryptable"]
    assert tab.do("offered_for", id=item)["data"] == {"edit": False, "delete": True}


@pytest.mark.parametrize("which", ["folder", "personal"])
def test_an_item_with_a_key_of_its_own_is_typed_in_a_folder_that_does_not_open(account, which):
    """It opens there, so it is changed and deleted there, under its own key."""
    url, _db, laptop, dead = account
    folder = _folder(laptop, {"folder": "Old lab", "personal": "Mine"}[which])
    items = [laptop.create_entry(folder, name, _field("own"), tier=2) for name in ("kept", "dropped")]
    _syncs(laptop, url)
    tab = dead(which)
    assert {"kept": "own", "dropped": "own"}.items() <= _read(tab).items()
    assert tab.do("save_object", mode="entry", id=items[0], fields=_field("typed"))["error"] is None
    assert tab.do("delete_entry", id=items[1])["error"] is None
    _client(laptop, url).pull()
    assert laptop.get_field_value(items[0], "password") == "typed"
    assert items[1] not in {e["id"] for e in laptop.list_entries(folder)}


def test_another_key_that_opens_says_nothing_of_the_key_of_the_folder(account):
    """Only an item's own key does. Under any other one a change would be
    sealed though nobody knows here which key the folder has: it is refused."""
    _url, _db, laptop, dead = account
    folder, other = _folder(laptop, "Old lab"), _key(laptop, "root")
    tab = dead("folder")
    assert tab.do("sealed_under", parent=folder, key=other, tier=2)["data"] == other
    assert "tree.why_closed" in str(tab.do("sealed_under", parent=folder, key=other, tier=1)["error"])


def test_a_key_the_page_still_has_goes_with_the_new_password(account):
    """The dead copy came while the page was open: it kept the key, and the
    change of the password on it sends the key sealed under the new one."""
    url, db, laptop, dead = account
    tab = dead("tier2")  # a tab of its own, only to have one open
    _syncs(laptop, url)
    assert _read(tab) == SECRETS
    key = _key(laptop, "folder")
    _send_dead(db, laptop, url, key)
    assert _read(tab) == SECRETS

    changed = tab.do("change_password", password=PASSWORD, new_password=NEW)
    assert changed["error"] is None and not any("unopened" in a for a in changed["alerts"]), changed
    _learns(laptop, url, NEW)
    assert _all_read(laptop) == set(SECRETS)
