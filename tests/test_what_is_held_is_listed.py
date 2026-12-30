"""A folder that is not shown is a lost folder for a person.

Two promises, looked at through the tree a person sees:

- a folder that was moved into a shared one, with everything in it, stands in
  the tree of everybody who reads the shared one, after his first sync, and who
  may write there can put something in it;
- a folder or item this device holds in a folder the person may open is listed.
  When its name does not open it stands there under a stand-in name. What is
  not his (a colleague's private folder, whose rows every device holds too)
  stays out.
"""

from __future__ import annotations

import os
import re

import pytest

from sezam.vault import outbox
from sezam.vault.crud import DOES_NOT_OPEN
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault, server,
)
from tests.test_only_the_sender_gives_the_key import _typed, team  # noqa: F401
from tests.test_r13_r2_launder import _new_desktop
from tests.web_tab import WebTab

# Where the moved folder lay, and whether it and what is below it had keys of their own. A folder made in a
# shared one never has: there the program gives it none.
SHAPES = (("at the top", "own keys"), ("at the top", "no own keys"), ("in my private folder", "own keys"),
          ("in my private folder", "no own keys"), ("in another shared folder", ""), ("in the shared folder before", ""))
MADE = ("before the move", "after the move")


def tree(vault, folder) -> set[str]:
    """What the person sees below ``folder`` (None: all of it): every line of 'sezam list', with its path."""
    lines, above = [], []
    for line in vault.get_tree(folder):
        indent, kind, name = re.fullmatch(r"((?:│   |    )*)[├└]── \[([DE])\] (.*)", line).groups()
        del above[len(indent) // 4:]
        lines.append("".join(above) + name + ("/" if kind == "D" else ""))
        above.append(name + "/")
    assert len(lines) == len(set(lines)), sorted(lines)  # nothing stands there twice
    return set(lines)


def _new_device(url, tmp_path, username, name):
    vault = _vault(tmp_path / name, username)
    from sezam import cli

    cli._server_connect_flow(url, vault, PASSWORD)
    return vault, _client(vault, url)


@pytest.mark.parametrize("synced", ["the others synced before the move", "the others sync after the move only"])
def test_a_folder_moved_into_a_shared_one_is_in_everybodys_tree(team, tmp_path, synced):  # noqa: F811
    """Red on 62c4924: the members saw the moved folder "(does not open)" and none of its subfolders, for good.

    One team, one move for each shape: where the folder lay before, when what is in it was made, and whether the
    folders had keys of their own. Bob writes in Ops, Carol reads it, Dave joins after the moves."""
    t = team
    fin = t.admin.create_node("Fin")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, fin, "read")
    carols = _client(t.carol, t.url)
    before = {"at the top": None, "in my private folder": t.mine, "in another shared folder": fin,
              "in the shared folder before": t.ops}
    boxes, wanted = {}, {"Sub/", "x"}

    def fill(box, name, own_keys):
        inner = t.admin.create_node("Inner", parent_id=box, create_dek=own_keys)
        deep = t.admin.create_node("Deep", parent_id=inner, create_dek=own_keys)
        for folder, item in ((box, "direct"), (inner, "inside"), (deep, "deepest")):
            t.admin.create_entry(folder, item, _typed("x"))
        wanted.update(f"Sub/{name}/{line}" for line in (
            "", "direct", "Inner/", "Inner/inside", "Inner/Deep/", "Inner/Deep/deepest"))

    for where, keys in SHAPES:
        for made in MADE:
            name, own_keys = f"{where}, {keys}, {made}", keys == "own keys"
            box = t.admin.create_node(name, parent_id=before[where], create_dek=own_keys)
            boxes[box] = (name, where, made, own_keys)
            if made == "before the move":
                fill(box, name, own_keys)

    def all_sync(times=1):
        for _ in range(times):
            assert t.client.push()["conflicts"] == []
            for client in (t.second_client, t.bobs, carols):
                assert client.push().get("conflicts", []) == []
                client.pull()

    if synced == "the others synced before the move":
        all_sync()
        for box, (_name, where, _made, _own) in boxes.items():  # taken out for a while: they see it go
            if where == "in the shared folder before":
                t.admin.move_node(box, t.mine)
        all_sync()
        assert tree(t.bob, t.ops) == {"Sub/", "x"}
    for box in boxes:
        t.admin.move_node(box, t.sub)
    if synced == "the others synced before the move":
        all_sync()
    for box, (name, _where, made, own_keys) in boxes.items():
        if made == "after the move":
            fill(box, name, own_keys)
    all_sync()

    dave_id, dave = _logged_member(t.url, tmp_path, t.admin, "dave", keep=True)
    _share_with_logged_member(t.url, t.admin, dave_id, t.ops, "write")
    bob2, bob2_client = _new_device(t.url, tmp_path, "bob", "bob2")
    admin3, admin3_client = _new_desktop(t.url, tmp_path, "third")
    daves = _client(dave, t.url)
    daves.pull(), bob2_client.pull()
    everybody = {
        "the admin": (t.admin, t.client), "his other desktop": (t.second, t.second_client),
        "his new desktop": (admin3, admin3_client), "Bob, who writes": (t.bob, t.bobs),
        "Carol, who reads": (t.carol, carols), "Dave, who joined later": (dave, daves),
        "Bob's new desktop": (bob2, bob2_client),
    }
    try:
        for after in ("a sync", "a full resync"):
            assert {who: (sorted(tree(vault, t.ops) - wanted), sorted(wanted - tree(vault, t.ops)))
                    for who, (vault, _client_of) in everybody.items()} == {who: ([], []) for who in everybody}, after
            for who, (vault, client) in everybody.items():
                assert vault.closed() == set(), who
                assert {vault.why_closed(box) for box in boxes} == {None}, who
                client.full_resync(confirmed=True, dirty_export_path=tmp_path / f"{who} {after}.db")
        for vault, client in (everybody["Bob, who writes"], everybody["Dave, who joined later"]):
            for box in boxes:  # he may write there: what he makes lies under the key everybody here has
                assert vault.dek_mgr.get_dek_for_node(box) == vault.dek_mgr.get_dek_for_node(t.ops)
    finally:
        for vault in (dave, bob2, admin3):
            vault.lock()


@pytest.mark.parametrize("synced", [True, False], ids=["the admin synced before the move", "he syncs after it only"])
def test_a_members_private_folder_moved_into_a_shared_one_is_in_the_admins_tree(team, tmp_path, synced):  # noqa: F811
    """The other way round. Before the move it is Bob's alone: no other tree shows it, and no line hints at it."""
    t = team
    his = t.bob.create_personal_folder("His")
    box = t.bob.create_node("Box", parent_id=his)
    t.bob.create_entry(t.bob.create_node("Inner", parent_id=box), "item", _typed("x"))
    carols = _client(t.carol, t.url)
    carols.pull()
    assert t.bobs.push()["conflicts"] == []
    everybody = {"admin": (t.admin, t.client), "his other": (t.second, t.second_client), "Carol": (t.carol, carols)}
    seen = {who: tree(vault, None) for who, (vault, _client_of) in everybody.items()}
    ops = _name("shared folder", t.ops)
    assert tree(t.bob, None) == {f"{ops}/", f"{ops}/Sub/", f"{ops}/x", "His/", "His/Box/", "His/Box/Inner/", "His/Box/Inner/item"}
    if synced:
        for who, (vault, client) in everybody.items():
            client.pull()
            assert tree(vault, None) == seen[who], who  # nothing of Bob's, not even a stand-in
    t.bob.move_node(box, t.ops)
    assert t.bobs.push()["conflicts"] == []
    for who, (vault, client) in everybody.items():
        client.pull()
        assert tree(vault, t.ops) == {"Sub/", "x", "Box/", "Box/Inner/", "Box/Inner/item"}, who
        assert tree(vault, None) - seen[who] == {
            line for line in tree(vault, None) if "/Box/" in line}, who


def _paths(view, top) -> set[str]:
    """The lines below ``top`` as the page's or the phone's tree has them."""
    nodes = {node["id"]: (node["name"], node.get("parent_ref", node.get("parent"))) for node in view["nodes"]}

    def path(parent):
        above = []
        while parent in nodes and parent != top:
            above.insert(0, nodes[parent][0])
            parent = nodes[parent][1]
        return "".join(name + "/" for name in above) if parent == top else None

    lines = [path(node) for node in nodes if node != top] + [
        folder + entry["name"] for entry in view["entries"]
        if (folder := path(entry.get("parent_ref", entry.get("parent")))) is not None]
    return {line for line in lines if line is not None}


@pytest.mark.parametrize("program", ["page", "phone"])
def test_the_members_page_and_phone_have_the_moved_folder_too(team, tmp_path, program):  # noqa: F811
    """They read a name with the key it is sealed with, so they had it before (62c4924). This keeps it so: Bob,
    signed in all the time, and Bob on a new tab or phone."""
    t = team
    fin = t.admin.create_node("Fin")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, fin, "read")
    before = {"at the top": None, "in my private folder": t.mine, "in another shared folder": fin}
    boxes, wanted = [], {"Sub/", "x"}
    for where, keys in SHAPES[:-1]:
        name = f"{where}, {keys}"
        boxes.append(t.admin.create_node(name, parent_id=before[where], create_dek=keys == "own keys"))
        inner = t.admin.create_node("Inner", parent_id=boxes[-1], create_dek=keys == "own keys")
        t.admin.create_entry(inner, "inside", _typed("x"))
        wanted |= {f"Sub/{name}/", f"Sub/{name}/Inner/", f"Sub/{name}/Inner/inside"}
    assert t.client.push()["conflicts"] == []

    def move():
        for box in boxes:
            t.admin.move_node(box, t.sub)
        assert t.client.push()["conflicts"] == []

    if program == "page":
        tabs = []

        def sign_in():
            tabs.append(WebTab(t.url, tmp_path / f"tab{len(tabs)}.log"))
            said = tabs[-1].do("login", username="bob", password=PASSWORD)
            assert said["error"] is None, said
            return lambda tab=tabs[-1]: tab.do("refresh")["view"]
    else:
        if flutter() is None:
            if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
                pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
            pytest.skip("flutter is not installed")
        tabs = []

        def sign_in():
            for tab in tabs:
                tab.close()  # one phone app runs at a time
            tabs.append(PhoneDevice(t.url, tmp_path / f"phone{len(tabs)}"))
            assert tabs[-1].do("connect", username="bob", password=PASSWORD)["error"] is None
            return lambda phone=tabs[-1]: phone.do("sync")["view"]
    try:
        looks = sign_in()
        assert _paths(looks(), t.ops) == {"Sub/", "x"}
        move()
        assert _paths(looks(), t.ops) == wanted
        assert _paths(sign_in()(), t.ops) == wanted
    finally:
        for tab in tabs:
            tab.close() if program == "phone" else tab.kill()


# ---- what is held is listed, with a stand-in name when it does not open ----


def _name(kind, object_id):
    """The stand-in name, as crud._sealed_folder_name and _sealed_item_name write it."""
    return f"({kind} {object_id[-8:]})"


def _damage(vault, table, object_id):
    """One wrong byte in what this device holds of the name."""
    blob = bytearray(vault.db.fetchone(f"SELECT encrypted_meta FROM {table} WHERE id = ?", (object_id,))[0])
    blob[-1] ^= 1
    vault.db.execute(f"UPDATE {table} SET encrypted_meta = ? WHERE id = ?", (bytes(blob), object_id))


@pytest.fixture
def damaged(tmp_path):
    """A vault with a folder and an item whose names do not open, each once in the root and once in Work.
    Each such folder holds an item that opens."""
    vault = _vault(tmp_path / "v", "admin")
    root, work = vault.db.get_meta("root_node_id"), vault.create_node("Work")
    held = {}
    for place in (root, work):
        folder = vault.create_node("Lost name", parent_id=place, create_dek=False)
        held[place] = folder, vault.create_entry(place, "lost item", _typed("x"))
        vault.create_entry(folder, "inside", _typed("kept"))
        vault.create_entry(place, "beside", _typed("x"))
        _damage(vault, "nodes", held[place][0]), _damage(vault, "entries", held[place][1])
    vault.lock()
    vault.unlock(PASSWORD)
    yield vault, work, held
    vault.lock()


def _lines(vault, held, place, above=""):
    folder, item = held[place]
    return {above + _name("folder", folder) + "/", above + _name("folder", folder) + "/inside",
            above + _name("item", item) + DOES_NOT_OPEN, above + "beside"}


def test_what_does_not_open_stands_in_the_list_without_its_name(damaged, tmp_path, monkeypatch):
    """The list, the search and the export: they left the folder out with all that opens in it."""
    from sezam import cli
    from click.testing import CliRunner

    vault, work, held = damaged
    root = vault.db.get_meta("root_node_id")
    assert tree(vault, None) == _lines(vault, held, root) | {"Work/"} | _lines(vault, held, work, "Work/")
    printed = "\n".join(vault.get_tree())
    for folder, item in held.values():
        assert _name("folder", folder) in printed and _name("item", item) + DOES_NOT_OPEN in printed
    # The path a search answers with is the one the list shows, and it leads there.
    paths = {f"{hit['path']}/{hit['name']}" for hit in vault.search("inside")}
    assert paths == {_name("folder", held[root][0]) + "/inside", "Work/" + _name("folder", held[work][0]) + "/inside"}
    assert {vault.find_entry_by_path(path)["fields"][0]["value"] for path in paths} == {"kept"}
    # An export takes what opens and says how much does not. In a folder without a name it keeps an AI out.
    skipped = {"folders": 0, "entries": 0}
    assert sorted((entry["name"], entry["_effective_tier"]) for entry in cli._collect_all_entries(
        vault, skipped=skipped)) == [("beside", None), ("beside", None), ("inside", 2), ("inside", 2)]
    assert skipped == {"folders": 2, "entries": 2}
    vault.lock()
    monkeypatch.setenv("SEZAM_VAULT", str(vault.path))
    monkeypatch.setattr(cli, "_load_session", lambda: None)
    monkeypatch.setattr(cli, "_get_password", lambda *_a, **_k: PASSWORD)
    said = CliRunner().invoke(cli.main, ["list"])
    assert said.exit_code == 0 and said.output.count("(item ") == said.output.count("(folder ") == 2, said.output
    assert "'sezam status' says why something does not open" in said.output
    vault.unlock(PASSWORD)


def test_an_ai_agent_sees_nothing_of_what_does_not_open(damaged):
    """Its own rule may hide it from an agent, and that rule does not open either."""
    from sezam.mcp.approval import ApprovalManager
    from sezam.mcp.broker import MCPBroker

    vault, work, _held = damaged
    broker = MCPBroker(vault, ApprovalManager())
    assert {path for path, _entry, _tier in broker._visible_entries()} == {"beside", "Work/beside"}
    assert broker.vault_list() == {"nodes": [{"name": "Work"}], "entries": [{"name": "beside", "path": "beside"}]}
    assert broker.vault_list("Work") == {"nodes": [], "entries": [{"name": "beside", "path": "Work/beside"}]}
    assert broker.vault_search("inside") == {"results": []}


def test_the_window_shows_what_does_not_open(damaged):
    import sys

    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    from sezam.gui import main_window

    QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv)
    vault, work, held = damaged
    window = main_window.MainWindow(vault.path)
    window._vault = vault
    try:
        assert window._rebuild_tree() == 6  # the items, two of them without a name
        shown, todo = [], [window._tree.topLevelItem(i) for i in range(window._tree.topLevelItemCount())]
        while todo:
            line = todo.pop()
            shown.append(line.text(0).strip())
            todo += [line.child(i) for i in range(line.childCount())]
        assert sorted(shown) == sorted(line.rstrip("/").rpartition("/")[2] for line in tree(vault, None))
        window._detail.show_folder(work, vault)
        words = [label.text().strip() for label in window._detail.findChildren(QtWidgets.QLabel)]
        assert "1 subfolders  |  2 entries" in words and _name("item", held[work][1]) + DOES_NOT_OPEN in words
    finally:
        window._vault = None
        window.deleteLater()


def test_a_subfolder_with_a_key_of_its_own_stands_closed_until_it_is_shared_too(team):  # noqa: F811
    """The ordinary way to a folder that does not open. The admin made Clients with subfolders for himself, so
    each has a key of its own, and shares Clients. Who reads Clients gets no key of those below (that comes with
    package 4.2b). He saw "Acme (does not open)" and not a word of the folders in it (62c4924)."""
    t = team
    clients = t.admin.create_node("Clients")
    acme = t.admin.create_node("Acme", parent_id=clients)
    servers = t.admin.create_node("Servers", parent_id=acme)
    t.admin.create_entry(servers, "db01", _typed("x"))
    _share_with_logged_member(t.url, t.admin, t.carol_id, clients, "read")
    carols = _client(t.carol, t.url)
    carols.pull()
    assert tree(t.carol, clients) == {f"Acme{DOES_NOT_OPEN}/", f"Acme{DOES_NOT_OPEN}/{_name('folder', servers)}{DOES_NOT_OPEN}/"}
    for folder in (acme, servers):
        _share_with_logged_member(t.url, t.admin, t.carol_id, folder, "read")
    carols.pull()
    assert tree(t.carol, clients) == {"Acme/", "Acme/Servers/", "Acme/Servers/db01"}


def test_a_folder_in_one_that_does_not_open_is_listed_once(team):  # noqa: F811
    """Bob's device has not got the key of Box yet. What he may read in it is in his tree, once."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.sub)
    inner = t.admin.create_node("Inner", parent_id=box, create_dek=False)
    apart = t.admin.create_node("Apart", parent_id=box)
    for folder in (inner, apart):
        t.admin.create_entry(folder, "item", _typed("x"))
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    assert tree(t.bob, t.sub) == {"Box/", "Box/Inner/", "Box/Inner/item", "Box/Apart/", "Box/Apart/item"}

    before, strangers = tree(t.bob, None), t.bob.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (t.mine,))[0]
    t.bob.db.execute("UPDATE nodes SET dek_id = ? WHERE id IN (?, ?)", (strangers, box, inner))
    assert not t.bob._opens_node(box) and not t.bob._opens_node(inner) and t.bob._opens_node(apart)
    [ops] = {line.partition("/")[0] for line in before}
    shut = f"{ops}/Sub/Box{DOES_NOT_OPEN}/"
    lost = f"{shut}{_name('folder', inner)}{DOES_NOT_OPEN}/"
    assert tree(t.bob, None) == {line for line in before if "/Box/" not in line} | {
        shut, lost, f"{shut}Apart/", f"{shut}Apart/item"}  # the line of Inner speaks for its item


def test_a_strangers_folder_hung_in_the_root_is_not_listed(team):  # noqa: F811
    """Bob's device holds the rows of the admin's private folders. A pull hangs one in Bob's root when the folder
    it lay in is gone. It is not his, and no line says that something of his does not open. What the admin shared
    with him out of it stays where it was, on top."""
    t = team
    inner = t.admin.create_node("Inner", parent_id=t.mine)
    t.admin.create_entry(inner, "secret", _typed("x"))
    his = t.admin.create_node("For Bob", parent_id=inner)
    t.admin.create_entry(his, "for bob", _typed("x"))
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.bob_id, his, "read")
    t.bobs.pull()
    before, line = tree(t.bob, None), _name("shared folder", his)
    assert line + "/for bob" in before
    t.bob._rebuild_search_index()
    assert [hit["path"] for hit in t.bob.search("bob")] == [line]
    assert t.bob.find_entry_by_path(f"{line}/for bob")["name"] == "for bob"
    assert t.bob.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (inner,))
    outbox.queue_write(t.bob.db, his)  # as after a loss of the server, when it is sent again
    assert tree(t.bob, None) == before
    t.bob.db.execute("PRAGMA foreign_keys = OFF")
    t.bob.db.execute("DELETE FROM nodes WHERE id = ?", (t.mine,))
    t.bobs._reattach_orphans()
    root = t.bob.db.get_meta("root_node_id")
    assert {t.bob.db.fetchone(q, (i,))[0] for q, i in (
        ("SELECT parent_id FROM nodes WHERE id = ?", inner), ("SELECT node_id FROM entries WHERE id = ?", t.own))} == {root}
    assert tree(t.bob, None) == before
    t.bob.db.execute("DELETE FROM nodes WHERE id = ?", (inner,))  # now the shared one itself is hung there
    t.bobs._reattach_orphans()
    assert tree(t.bob, None) == {seen.replace(line, _name("folder", his)) for seen in before}
    t.bob._rebuild_search_index()
    assert [hit["path"] for hit in t.bob.search("bob")] == [_name("folder", his)]


def test_folders_that_lie_in_each_other_end_no_listing(team, monkeypatch):  # noqa: F811
    """A server's moves can put two folders in each other. What is below them has a line in the root, and the
    program does not walk round and round."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.sub)
    inner = t.admin.create_node("Inner", parent_id=box)
    apart = t.admin.create_node("Apart", parent_id=inner)
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    strangers = t.bob.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (t.mine,))[0]
    t.bob.db.execute("UPDATE nodes SET dek_id = ? WHERE id IN (?, ?)", (strangers, box, inner))
    t.bob.db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (inner, box))
    asked, ask = [], t.bob.db.fetchone
    monkeypatch.setattr(t.bob.db, "fetchone", lambda *a: (asked.append(a), ask(*a))[1] if len(asked) < 5000 else 1 / 0)
    assert apart in {node["id"] for node in t.bob.list_nodes()}


@pytest.mark.parametrize("then", ["moved", "typed on", "deleted"])
@pytest.mark.parametrize("what", ["an item", "a folder"])
def test_what_was_put_into_a_folder_while_it_was_deleted_is_seen(team, what, then):  # noqa: F811
    """Two people at once: one deletes Old, the other has just put something new into it, and the server has it.
    It lives on for everybody, and stood in nobody's tree (62c4924). It stands on top, until somebody moves it."""
    from sezam import cli
    from sezam.mcp.approval import ApprovalManager
    from sezam.mcp.broker import MCPBroker

    t = team
    old = t.admin.create_node("Old", parent_id=t.ops)
    t.admin.create_entry(old, "known", _typed("x"))
    assert t.client.push()["conflicts"] == []
    everybody = {"admin": (t.admin, t.client), "his other": (t.second, t.second_client), "Bob": (t.bob, t.bobs)}
    for _vault_of, client in everybody.values():
        client.pull()
    before = {who: {line for line in tree(vault, None) if "Old" not in line} for who, (vault, _c) in everybody.items()}
    place = old if what == "an item" else t.second.create_node("New", parent_id=old)
    new = t.second.create_entry(place, "db07", _typed("typed just now"))
    assert t.second_client.push()["conflicts"] == []
    t.admin.delete_node(old)
    assert t.client.push()["conflicts"] == []
    path = "db07" if what == "an item" else "New/db07"
    for who, (vault, client) in everybody.items():
        client.pull()
        assert tree(vault, None) == before[who] | ({"db07"} if what == "an item" else {"New/", "New/db07"}), who
        vault.lock()
        vault.unlock(PASSWORD)
        assert [f"{hit['path']}/{hit['name']}".strip("/") for hit in vault.search("db07")] == [path], who
        assert vault.find_entry_by_path(path)["fields"][0]["value"] == "typed just now", who
        skipped = {"folders": 0, "entries": 0}
        assert "db07" in {entry["name"] for entry in cli._collect_all_entries(vault, skipped=skipped)}, who
        assert skipped == {"folders": 0, "entries": 0}, who
        # The rule that may hide it from an AI agent stood on the folder that is gone.
        agent = MCPBroker(vault, ApprovalManager())
        agent._require_access = lambda: None  # the switch is not what this is about
        assert path not in {seen for seen, _entry, _tier in agent._visible_entries()}, who
        assert not {"db07", "New"} & {line["name"] for lines in agent.vault_list().values() for line in lines}, who
        assert agent.vault_read(path) == {"status": "not_found"} and agent.vault_search("db07") == {"results": []}, who
    # Moved, it is where it was moved to; typed on, it brings its folder back; deleted, it is gone.
    if then == "moved":
        t.admin.move_entry(new, t.sub) if what == "an item" else t.admin.move_node(place, t.sub)
    elif then == "typed on":
        t.admin.update_entry(new, fields=_typed("typed on"))
    else:
        t.admin.delete_entry(new) if what == "an item" else t.admin.delete_node(place)
    client = _client(t.admin, t.url)
    assert client.push()["conflicts"] == []
    client.pull()
    _client(t.bob, t.url).pull()
    for who, vault in (("admin", t.admin), ("Bob", t.bob)):
        if then == "deleted":
            assert tree(vault, None) == before[who], who
            continue
        assert f"{'Sub' if then == 'moved' else 'Old'}/{path}" in tree(vault, t.ops)
        assert vault.read_entry(new)["fields"][0]["value"] == ("typed just now" if then == "moved" else "typed on")


@pytest.mark.parametrize("what", ["an item", "a folder"])
def test_somebody_elses_item_left_in_a_deleted_folder_is_not_listed(team, what):  # noqa: F811
    """The same, in a private folder of the admin's. Bob's device holds these rows too, and nothing says so."""
    t = team
    old = t.admin.create_node("Old", parent_id=t.mine)
    assert t.client.push()["conflicts"] == []
    t.second_client.pull(), t.bobs.pull()
    place = old if what == "an item" else t.second.create_node("New", parent_id=old)
    new = t.second.create_entry(place, "secret", _typed("mine alone"))
    assert t.second_client.push()["conflicts"] == []
    t.admin.delete_node(old)
    assert t.client.push()["conflicts"] == []
    before = tree(t.bob, None)
    t.bobs.pull(), t.client.pull()
    assert t.bob.db.fetchone("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (new,))
    assert tree(t.bob, None) == before
    assert ("secret" if what == "an item" else "New/secret") in tree(t.admin, None)  # it is his


def _key_waits(vault, folder):
    """``folder`` got a new key, as after somebody was removed, and it is still on its way to this device."""
    db, old_key = vault.db, vault.dek_mgr.get_dek_for_node(folder)[0]
    with db.transaction(immediate=True):
        new_key, _ = vault.dek_mgr.create_dek("folder", folder)
        db.execute("UPDATE nodes SET dek_id = ? WHERE dek_id = ?", (new_key, old_key))
        db.execute("DROP TRIGGER IF EXISTS key_store_no_delete")
        db.execute("DELETE FROM key_store WHERE id = ?", (new_key,))
        db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (b"\1" * 72, new_key))
        db.set_meta_json("foreign_dek_ids", [*db.get_meta_json("foreign_dek_ids"), new_key])
    vault.lock()
    vault.unlock(PASSWORD)
    assert not vault._opens_node(folder)


@pytest.mark.parametrize("typed", ["something typed", "nothing typed"])
def test_a_shared_folder_that_waits_for_its_key_does_not_vanish(team, typed):  # noqa: F811
    """Bob has the new list of the team and not the new key of Ops yet. Ops stood nowhere in his tree meanwhile, and
    nor did what he typed in it (62c4924)."""
    t = team
    mine = t.bob.create_entry(t.ops, "typed", _typed("not sent yet")) if typed == "something typed" else None
    ops = _name("shared folder", t.ops)
    assert tree(t.bob, None) == {f"{ops}/", f"{ops}/Sub/", f"{ops}/x"} | ({f"{ops}/typed"} if mine else set())
    _key_waits(t.bob, t.ops)
    shut = f"{ops}{DOES_NOT_OPEN}/"
    assert tree(t.bob, None) == {shut, f"{shut}{_name('folder', t.sub)}{DOES_NOT_OPEN}/"} | (
        {f"{shut}typed"} if mine else set())
    assert mine is None or t.bob.read_entry(mine)["fields"][0]["value"] == "not sent yet"


@pytest.mark.parametrize("what", ["an item", "a folder"])
def test_what_he_typed_is_seen_while_the_log_of_the_team_is_refused(team, what):  # noqa: F811
    """Then nothing says who reads Ops. Bob typed in it, so it is his to see (62c4924: it stood nowhere)."""
    t = team
    if what == "an item":
        t.bob.create_entry(t.ops, "typed", _typed("not sent yet"))
    else:
        t.bob.create_node("typed", parent_id=t.ops)
    t.bob.db.execute("UPDATE team_log SET hash = ? WHERE seq = (SELECT MAX(seq) FROM team_log)", ("00" * 32,))
    t.bob.lock()
    t.bob.unlock(PASSWORD)
    shut = f"{_name('shared folder', t.ops)}{DOES_NOT_OPEN}/"
    assert tree(t.bob, None) == (
        {shut, f"{shut}{_name('folder', t.sub)}{DOES_NOT_OPEN}/", f"{shut}typed"} if what == "an item"
        else {f"typed{DOES_NOT_OPEN}/"})


def test_a_folder_of_the_team_he_may_not_read_is_no_business_of_his(team):  # noqa: F811
    t = team
    fin = t.admin.create_node("Fin")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, fin, "read")
    before = tree(t.bob, None)
    t.bobs.pull()
    assert t.bob.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (fin,)) and tree(t.bob, None) == before


def test_what_lives_on_with_a_key_of_its_own_below_a_deleted_folder_is_seen(team):  # noqa: F811
    """Apart, shared with Bob for itself, lives on in Ops, which is deleted and whose new key he lacks. No line
    stands for Ops, so Apart has one, without its name: that lies under the key of Ops."""
    t = team
    apart = t.admin.create_node("Apart")
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.bob_id, apart, "read")
    t.admin.create_entry(apart, "item", _typed("x"))
    t.admin.move_node(apart, t.ops)
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    _key_waits(t.bob, t.ops)
    t.bob.db.execute("UPDATE nodes SET is_deleted = 1 WHERE id IN (?, ?)", (t.ops, t.sub))
    assert tree(t.bob, None) == {f"{_name('shared folder', apart)}/", f"{_name('shared folder', apart)}/item"}
