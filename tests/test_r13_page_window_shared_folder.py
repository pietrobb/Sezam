"""R13 small-ends 1: the page's own screens in a folder shared with a member.

The folder's name is sealed under the key of the folder above it, so the page
cannot read it, and the item window left it out with everything below it. From
the page's screens a member could not make an item in a folder shared with
them; saving their own item in it moved the item out of the folder, since a
<select> given a value it has no option for sends none.

The select here behaves as the browser's: only an offered folder is chosen.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault.revocation import grant_member
from tests import web_tab
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)

F = [{"key": "password", "value": "v", "sensitive": True}]

# A click in the tree and the window's select, as the browser has them: `pick`
# names the folder chosen in the window (none: what it opened with), `click`
# the one clicked in the tree before, `nowhere` opens an item that is in no folder.
WINDOW = """
  async window(step) {
    const state = page('state');
    const all = [];
    const rows = nodes => nodes.forEach(n => { all.push(n); rows(n.children || []); });
    rows(state.tree || []);
    if (step.click) {
      const from = created.length;
      page('renderTreeNode')(all.find(n => n.id === step.click), 0);
      const row = created[from];
      for (const listener of row.listeners.click) listener({});
      stepData = { row: row.innerHTML };
    }
    let options = [], value = '';
    const real = document.getElementById;
    const select = {
      set innerHTML(_html) { options = []; value = ''; },
      appendChild(o) { options.push(o); if (options.length === 1) value = o.value; },
      get value() { return value; },
      set value(v) { value = options.some(o => o.value === String(v)) ? String(v) : ''; },
    };
    document.getElementById = id => id === 'modal-parent' ? select : real(id);
    const existing = step.id ? (step.mode === 'folder' ? state.nodes : state.entries)[step.id] : undefined;
    const opens = existing && step.nowhere ? { ...existing, parent_ref: null } : existing;
    try {
      page(step.mode === 'folder' ? 'openFolderModal' : 'openEntryModal')(opens);
      const opened = value;
      if (step.pick) select.value = step.pick;
      stepData = { ...stepData, options: Object.fromEntries(options.map(o => [o.value, o.textContent.trim()])),
        opened, chosen: value };
      if (!step.name) return null;
      real('modal-name').value = step.name;
      fieldRows = ((existing && existing.fields) || [{ key: 'password', value: 'w', sensitive: true }]).map(f => ({
        querySelector: cls => ({ '.field-key-input': { value: f.key }, '.field-value-input': { value: f.value },
          '.field-sensitive-input': { checked: f.sensitive !== false } })[cls] }));
      await page('handleModalSave')({ preventDefault() {} });
      return real('modal-error');
    } finally {
      fieldRows = [];
      document.getElementById = real;
    }
  },
"""


class Page:
    def __init__(self, tab):
        self.tab = tab

    def window(self, **step):
        out = self.tab.do("window", **step)
        return out["error"], out["data"]


@pytest.fixture
def shared(server, tmp_path, monkeypatch):  # noqa: F811
    """Ops (not shared) / Fin (shared with alice) / Sub; alice's page after her laptop's first item in Fin."""
    monkeypatch.setattr(web_tab, "TAB", web_tab.TAB.replace(
        "const tabActions = {", "const tabActions = {" + WINDOW, 1))
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    ops = laptop.create_node("Ops")
    fin = laptop.create_node("Fin", parent_id=ops)
    other = laptop.create_node("Other")
    laptop.create_entry(fin, "of the admin", F)
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    client = _client(laptop, url)
    grant_member(laptop, client, alice_id, fin, "write", confirm_fingerprint=lambda _: True)
    her = _client(alice, url)
    her.pull()
    item = alice.create_entry(fin, "hers", F)
    sub = alice.create_node("Sub", parent_id=fin)
    assert {item, sub} <= {a["id"] for a in her.push()["accepted"]}
    client.pull()
    tab = web_tab.WebTab(url, tmp_path / "tab.log")

    class Ns:
        pass

    ns = Ns()
    ns.__dict__.update(url=url, db=_db, tmp_path=tmp_path, laptop=laptop, client=client, alice_id=alice_id, alice=alice, her=her,
                       ops=ops, fin=fin, sub=sub, other=other, item=item, tab=tab, page=Page(tab))
    yield ns
    tab.kill()


def _login(shared):
    assert shared.tab.do("login", username="alice", password=PASSWORD)["error"] in (None, "")


def _on_the_laptop(shared):
    """Every item and folder of Fin as the admin's laptop reads them: name -> parent."""
    shared.client.pull()
    vault, names, folders = shared.laptop, {}, [None]
    for folder in folders:
        found = vault.list_nodes(folder)
        folders += [node["id"] for node in found]
        names.update({row["name"]: folder for row in found + (vault.list_entries(folder) if folder else [])})
    return names


def test_a_member_works_in_a_shared_folder_from_the_pages_screens(shared):
    _login(shared)
    fin, sub = shared.fin, shared.sub
    label = f'tree.shared_folder {{"id":"{fin[-8:]}"}}'
    error, seen = shared.page.window()
    assert not error
    # Fin under the name the tree has for it, what is in it, her own root, and nothing not shared with her.
    assert seen["options"][fin] == label and seen["options"][sub] == "Sub"
    assert set(seen["options"]) == {fin, sub, seen["opened"]}
    assert seen["opened"] == shared.tab.do("view")["view"]["rootNodeId"]

    # Create: chosen in the window, and after a click on the folder in the tree.
    assert shared.page.window(name="chosen", pick=fin)[0] in (None, "")
    error, seen = shared.page.window(name="clicked", click=fin)
    assert error in (None, "") and seen["chosen"] == fin and "tree.shared_folder" in seen["row"]
    # A folder nobody shared with her is neither.
    error, seen = shared.page.window(click=shared.ops)
    assert seen["opened"] == fin and "tree.other_personal" in seen["row"]
    # Edit: the window opens on the item's folder, and the item stays in it.
    error, seen = shared.page.window(name="hers 2", id=shared.item)
    assert error in (None, "") and seen["opened"] == fin
    # A subfolder, and an item of her own root moved into the shared folder.
    assert shared.page.window(name="Sub 2", mode="folder", pick=fin)[0] in (None, "")
    root = shared.tab.do("view")["view"]["rootNodeId"]
    assert shared.page.window(name="moved", pick=root)[0] in (None, "")
    moved = next(e["id"] for e in shared.tab.do("view")["view"]["entries"] if e["name"] == "moved")
    error, seen = shared.page.window(name="moved", id=moved, pick=fin)
    assert error in (None, "") and seen["opened"] == root

    got = _on_the_laptop(shared)
    assert {name: got.get(name) for name in ("chosen", "clicked", "hers 2", "Sub 2", "moved")} == dict.fromkeys(
        ("chosen", "clicked", "hers 2", "Sub 2", "moved"), fin)


def test_a_reader_is_offered_no_folder_to_write_in(shared):
    """Lowered to read: Fin and Sub are not offered for a new item, her own item's folder still is.
    Other, which she may write in, is."""
    grant_member(shared.laptop, shared.client, shared.alice_id, shared.fin, "read",
                 confirm_fingerprint=lambda _: True)
    grant_member(shared.laptop, shared.client, shared.alice_id, shared.other, "write",
                 confirm_fingerprint=lambda _: True)
    _login(shared)
    error, seen = shared.page.window()
    root = shared.tab.do("view")["view"]["rootNodeId"]
    assert list(seen["options"]) == [shared.other, root] and seen["opened"] == root
    # Sub opens, so it can be clicked; a new item then goes into her own root, not into no folder or another shared one.
    error, seen = shared.page.window(name="after a click", click=shared.sub)
    assert error in (None, "") and seen["chosen"] == root
    # Her own item there: the window names its folder; the log refuses the save, nothing moves.
    error, seen = shared.page.window(name="hers 2", id=shared.item)
    assert seen["opened"] == shared.fin and error
    assert _on_the_laptop(shared)["hers"] == shared.fin


def test_the_admins_window_is_as_before(shared):
    assert shared.tab.do("login", username="admin", password=PASSWORD)["error"] in (None, "")
    root = shared.tab.do("view")["view"]["rootNodeId"]
    error, seen = shared.page.window()
    assert set(seen["options"]) == {root, shared.ops, shared.fin, shared.sub, shared.other}
    assert seen["options"][shared.fin] == "Fin" and seen["opened"] == root
    _error, seen = shared.page.window(mode="folder", id=shared.fin)
    assert set(seen["options"]) == {root, shared.ops, shared.other}


def test_an_item_whose_folder_is_gone_moves_only_where_the_user_says(shared):
    """The laptop deleted Private before it saw another device's item in it: the page finds the item by a search
    only. The window chose the folder clicked last, Fin, and the save gave the item to Fin's members."""
    private = shared.laptop.create_node("Private")
    assert shared.client.push()["conflicts"] == []
    other = _vault(shared.tmp_path / "other", "admin")
    cli._server_connect_flow(shared.url, other, PASSWORD)
    _client(other, shared.url).pull()
    secret = other.create_entry(private, "secret", F)
    assert _client(other, shared.url).push()["conflicts"] == []
    shared.laptop.delete_node(private)
    assert shared.client.push()["conflicts"] == []
    assert shared.tab.do("login", username="admin", password=PASSWORD)["error"] in (None, "")
    root = shared.tab.do("view")["view"]["rootNodeId"]
    assert shared.page.window(click=shared.fin)[1]["opened"] == shared.fin

    def served():
        return next(row for row in shared.db._storage["vault_objects"] if row["id"] == secret)

    # No folder is chosen, the root neither: nobody named it. The save asks for one.
    error, seen = shared.page.window(name="secret 2", id=secret)
    assert seen["opened"] == "" and error == "entry.folder_required"
    assert served()["parent_ref"] == private and served()["version"] == 1
    assert shared.page.window(id=secret, nowhere=True)[1]["opened"] == ""
    # The user names one.
    error, seen = shared.page.window(name="secret 2", id=secret, pick=root)
    assert error in (None, "") and served()["parent_ref"] == root
    shared.her.pull()
    assert "secret 2" not in {entry["name"] for entry in shared.alice.list_entries(shared.fin)}
    shared.client.pull()
    assert "secret 2" in {entry["name"] for entry in shared.laptop.list_entries(root)}


def test_a_member_without_a_root_names_the_folder(shared):
    """The page made her account, so she has no root of her own: a shared folder nobody clicked is not chosen."""
    root = shared.alice.db.get_meta("root_node_id")
    rows = shared.db._storage["vault_objects"]
    rows[:] = [row for row in rows if row["id"] != root]
    _login(shared)
    error, seen = shared.page.window(name="new")
    assert set(seen["options"]) == {shared.fin, shared.sub}
    assert seen["opened"] == "" and error == "entry.folder_required"
    assert shared.page.window(name="new", mode="folder")[0] == "entry.folder_required"
    assert shared.page.window(name="new", pick=shared.fin)[0] in (None, "")
    assert _on_the_laptop(shared)["new"] == shared.fin
