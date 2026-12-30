"""R13 i13: a shared folder inside an unshared folder of an account that left.

The founder shares Work/Deep, where Work is his alone, hands the admin role to
Dave, and Dave removes him. No failure of the server, nobody lies. On 4f5cd84
every device that had not taken Deep before lacked it with all that is in it
(what a removed account wrote below the first level of its own tree counts for
nobody): each new desktop and page of Dave and of the members. Dave's old
desktop read it but could neither rename nor move it, so with that desktop
lost no device of the admin showed the folder.

Now the admin's next push, or his page's next sync, puts it below his own
root: same key, same members, same content, named by its id until he renames
it. While its owner is an active member it stays where they put it.
"""

from __future__ import annotations

import base64
import copy

import pytest

from sezam import cli, teamlog
from sezam.models import NodeMeta
from sezam.vault import outbox, rekey_net, revocation, sync_send, team_folders_home
from sezam.vault.misplaced import OTHER_KEY_WRITES_META
from sezam.vault.reseed import ReseedError, rejoin_server
from sezam.vault.sealed import MAX_OBJECT_VERSION
from sezam.vault.sync_writers import DEK_SIGNERS_META
from sezam.vault.team_migration import confirm_founder, hand_over_admin
from tests.restored_team import _pw, _yes
from tests.story_of_a_handover import ADMINS, Story
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_phone_member_shared_folder import MEMBER_PASSWORD, _approve
from tests.test_rollback_commit_token_sm7 import _restore
from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401  (needs node)
from tests.test_team_log_desktop import _forget_server_cache
from tests.web_tab import WebTab


class Deep(Story):
    """And a folder shared inside one of the founder's own that is not."""

    def __init__(self, *args):
        super().__init__(*args)
        self.tabs: list[WebTab] = []
        self.root = self.founder.db.get_meta("root_node_id")
        self.work = self.founder.create_node("Work")
        self.deep = self.founder.create_node("Deep", self.work)
        for member in (self.dave_id, self.carol_id):
            self.grant(self.founder, member, self.deep)
        self.add(self.founder, self.deep, "in deep")
        self.sync(self.founder, self.dave, self.carol)
        self.add(self.carol, self.deep, "of Carol in deep")
        self.sync(self.founder, self.dave)

    def new_desktop(self, name: str, account: str, password: str = PASSWORD):
        """A new device of ``account``, as its user sets it up."""
        vault = _vault(self.tmp_path / name, account)
        cli._server_connect_flow(self.url, vault, password)
        confirm_founder(vault, self.client(vault), self.founder.keypair.fingerprint)
        self.sync(vault)
        return vault

    def page(self, name: str, account: str, password: str = PASSWORD) -> WebTab:
        tab = WebTab(self.url, self.tmp_path / f"{name}.log")
        self.tabs.append(tab)
        assert tab.do("login", username=account, password=password, confirm=True)["error"] is None
        assert tab.do("founder", open=True, fingerprint=self.founder.keypair.fingerprint)["error"] is None
        return tab

    def shown(self, tab) -> dict[str, str]:
        result = tab.do("refresh", confirm=True)
        assert result["error"] is None and not result["view"]["dirty"] and not result["view"]["conflicts"], result
        return {e["name"]: e["password"] for e in result["view"]["entries"] if not e["undecryptable"]}

    def node(self, node_id: str) -> dict:
        return next(o for o in self.db._storage["vault_objects"] if o["id"] == node_id)

    def own_root(self, vault) -> str:
        return vault.db.get_meta("root_node_id")

    def place(self) -> tuple:
        """Where the server has Deep, at which version, who signed it."""
        return tuple(self.node(self.deep)[k] for k in ("parent_ref", "version", "signature_user_id"))

    def access(self) -> list[tuple]:
        """Every live key and envelope of the shared folders."""
        return sorted((o["id"], o["object_type"], o["target_user_id"] or "", o["access_level"] or "")
                      for o in self.db._storage["vault_objects"]
                      if o["object_type"] in ("dek", "envelope") and o["parent_ref"] and not o["is_deleted"])

    def nothing_waits(self, *vaults) -> bool:
        """Two more rounds change nothing on the server and leave nothing here."""
        before = [(o["id"], o["version"]) for o in self.db._storage["vault_objects"] if o["object_type"] == "node"]
        for _ in range(2):
            self.sync(*vaults)
        for vault in vaults:
            left = [tuple(row) for row in vault.db.fetchall("SELECT kind, object_id, state FROM outbox WHERE kind != 'audit'")]
            assert (left, self.client(vault).get_pull_conflicts()) == ([], [])
        return before == [(o["id"], o["version"]) for o in self.db._storage["vault_objects"]
                          if o["object_type"] == "node"]

    def close(self) -> None:
        for tab in self.tabs:
            tab.kill()
        for vault in (self.founder, self.dave, self.carol):
            vault.lock()


@pytest.fixture
def story(server, tmp_path, monkeypatch):  # noqa: F811
    story = Deep(server, tmp_path, monkeypatch)
    yield story
    story.close()


def _as_before(story):
    """What Dave's desktop did on 4f5cd84: it removes the founder, Deep stays."""
    with story.monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_removed_members_folders_home", lambda client: [])
        story.dave_leads(removed=True)
    assert story.place() == (story.work, 1, story.founder_id)


# -- The whole story ----------------------------------------------------------


def test_the_removal_brings_the_folder_home(story):
    story.dave_leads(removed=True)
    assert story.place() == (story.own_root(story.dave), 2, story.dave_id)
    assert story.node(story.shared)["parent_ref"] == story.root  # every device has that one: it keeps place and name
    [line] = [line for line in rekey_net.stay_lines(story.dave.db) if "rename the folder" in line]
    assert story.deep in line

    story.dave.rename_node(story.deep, "Deep again")
    inside = story.dave.create_node("Projects")
    story.sync(story.dave)
    story.dave.move_node(story.deep, inside)
    story.sync(story.dave, story.carol)
    assert not [line for line in rekey_net.stay_lines(story.dave.db) if story.deep in line]
    new = story.new_desktop("new", "dave")
    assert story.reads(new) and story.reads(story.dave) and story.reads(story.carol)
    assert "Deep again" in {node["name"] for node in new.list_nodes(inside)}
    assert story.shown(story.page("p", "dave")) == {name: name for name in story.items}
    of_carol = story.new_desktop("carols", "carol")
    assert all(of_carol.get_field_value(item, "password") == name for name, item in story.items.items() if name != ADMINS)
    assert story.shown(story.page("c", "carol")) == {name: name for name in story.items if name != ADMINS}
    with pytest.raises(ReseedError):
        rejoin_server(story.founder, story.url, PASSWORD)  # the removed one stays out
    assert not [e for e in story.access() if e[2] == story.founder_id]
    story.add(story.carol, story.deep, "Carol writes on")
    story.sync(story.dave, new)
    assert story.reads(new) and story.nothing_waits(story.dave, new, story.carol, of_carol)


@pytest.mark.parametrize("device", ["desktop", "page"])
def test_a_new_device_does_it_when_the_old_desktop_is_lost(story, device):
    """Somebody already where 4f5cd84 left them."""
    _as_before(story)
    access = story.access()
    if device == "desktop":
        new = story.new_desktop("new", "dave")
        assert story.reads(new)
        assert any(story.deep in line for line in rekey_net.stay_lines(new.db))
    else:
        page = story.page("p", "dave")
        assert story.shown(page) == {name: name for name in story.items}
        saved = page.do("save_object", mode="folder", id=story.deep, name="Deep again")
        assert saved["error"] is None, saved
        saved = page.do("save_object", mode="entry", name="new", parent=story.deep, fields=_pw("new"))
        assert saved["error"] is None and not saved["view"]["dirty"], saved
    assert story.place()[0] == story.own_root(story.dave) and story.place()[2] == story.dave_id
    # Same keys, same members at the same level.
    assert story.access() == access
    story.sync(story.dave, story.carol)
    assert story.reads(story.dave) and story.reads(story.carol)
    assert story.nothing_waits(story.dave, story.carol)


def test_the_page_says_which_folder_to_rename(story):
    _as_before(story)
    page = story.page("p", "dave")
    alerts = page.do("refresh", confirm=True)["alerts"]
    assert not alerts  # said once, at the sync that brought it
    names = {n["id"]: n["name"] for n in page.do("view")["view"]["nodes"]}
    assert names[story.deep] == f"({story.deep})" and names[story.shared] != f"({story.shared})"


def test_removed_on_the_page(story):
    story.hand_over()
    story.sync(story.dave)
    page = story.page("p", "dave")
    removed = page.do("revoke", user_id=story.founder_id, confirm=True)
    [said] = removed["alerts"]  # which folders to rename; the removal itself is done
    assert said.startswith("sync.removed_members_folders_home") and story.deep in said and story.shared not in said
    assert story.shown(page) == {name: name for name in story.items}
    assert story.place() == (story.own_root(story.dave), 2, story.dave_id)
    assert not [e for e in story.access() if e[2] == story.founder_id]
    story.sync(story.dave, story.carol)
    assert story.reads(story.dave) and story.reads(story.carol) and story.nothing_waits(story.dave, story.carol)


def test_an_admin_who_only_ever_had_a_page(story):
    """Their account has no root of its own yet: the page makes it first."""
    client = story.client(story.founder)
    issued = client.create_invitation()
    tab, ids = WebTab(story.url, story.tmp_path / "erin.log"), []
    story.tabs.append(tab)
    joined = tab.register(lambda: ids.append(_approve(story.db, story.founder, story.url, "erin")), username="erin",
                          password=MEMBER_PASSWORD, invitation=issued["invitation_token"], genesis=issued["genesis_hash"])
    assert joined["error"] is None, joined
    erin = ids[0]
    for folder in (story.shared, story.deep):
        story.grant(story.founder, erin, folder)
    hand_over_admin(story.founder, story.client(story.founder), erin, _yes)
    page = story.page("p", "erin", MEMBER_PASSWORD)
    assert not [o for o in story.db._storage["vault_objects"] if o["object_type"] == "node" and o["owner_id"] == erin]

    removed = page.do("revoke", user_id=story.founder_id, confirm=True)
    assert [a.split()[0] for a in removed["alerts"]] == ["sync.removed_members_folders_home"], removed
    assert story.shown(page) == {name: name for name in story.items}
    [root] = [o["id"] for o in story.db._storage["vault_objects"]
              if o["object_type"] == "node" and o["owner_id"] == erin and not o["parent_ref"]]
    assert story.place() == (root, 2, erin)
    assert story.shown(story.page("q", "erin", MEMBER_PASSWORD)) == {name: name for name in story.items}
    story.sync(story.dave, story.carol)
    assert story.reads(story.carol) and story.nothing_waits(story.dave, story.carol)
    new = story.new_desktop("erins", "erin", MEMBER_PASSWORD)
    assert story.reads(new) and story.own_root(new) == root


# -- Whose folders move -------------------------------------------------------


def test_a_founder_who_stays_keeps_his_tree(story):
    story.dave_leads(removed=False)
    new = story.new_desktop("new", "dave")
    page = story.page("p", "dave")
    for _ in range(2):
        story.sync(story.dave, new, story.founder, story.carol)
        assert story.shown(page) == {name: name for name in story.items}
    assert story.place() == (story.work, 1, story.founder_id)
    assert story.node(story.shared)["parent_ref"] == story.root
    assert story.founder.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (story.deep,))["parent_id"] == story.work


def test_whoever_led_in_between_and_leaves(story):
    """Dave leads after the founder, then Carol, who removes Dave. Dave's
    folder comes to her; the founder's, who stays, does not."""
    story.dave_leads(removed=False)
    mine = story.dave.create_node("Dave's work")
    theirs = story.dave.create_node("In Dave's work", mine)
    story.grant(story.dave, story.carol_id, theirs)
    story.add(story.dave, theirs, "in Dave's work")
    story.sync(story.carol)
    hand_over_admin(story.dave, story.client(story.dave), story.carol_id, _yes)
    story.sync(story.carol)
    revocation.revoke_member(story.carol, story.client(story.carol), story.dave_id)
    story.sync(story.carol)
    assert story.node(theirs)["parent_ref"] == story.own_root(story.carol)
    assert story.place() == (story.work, 1, story.founder_id)
    assert not [e for e in story.access() if e[1] == "envelope" and e[2] == story.dave_id]
    new = story.new_desktop("new", "carol")
    assert new.get_field_value(story.items["in Dave's work"], "password") == "in Dave's work"
    assert new.get_field_value(story.items["in deep"], "password") == "in deep"
    assert story.nothing_waits(story.carol, new, story.founder)


def test_a_member_device_moves_nothing_and_sees_it_once_the_admin_did(story):
    """Carol's new desktop comes first: the folder shows with the next sync."""
    _as_before(story)
    carols, page = story.new_desktop("carols", "carol"), story.page("c", "carol")
    story.sync(carols)
    assert "in deep" not in story.shown(page) and story.place() == (story.work, 1, story.founder_id)
    story.sync(story.dave, carols)
    assert carols.get_field_value(story.items["in deep"], "password") == "in deep"
    assert story.shown(page) == {name: name for name in story.items if name != ADMINS}
    assert story.nothing_waits(carols, story.dave)


def test_a_folder_the_founder_deleted_does_not_come_back(story):
    old = story.founder.create_node("Old", story.work)
    story.grant(story.founder, story.dave_id, old)
    story.sync(story.founder, story.dave)
    story.founder.delete_node(old)
    story.sync(story.founder)
    _as_before(story)
    new = story.new_desktop("new", "dave")
    story.sync(story.dave)
    assert story.shown(story.page("p", "dave")) == {name: name for name in story.items}
    assert (bool(story.node(old)["is_deleted"]), story.node(old)["parent_ref"]) == (True, story.work)
    assert old not in {node["id"] for node in new.list_nodes()}


# -- Two devices, an unsent change, a restore ---------------------------------


def test_the_page_was_first(story):
    """A desktop that synced before the page brought it home follows."""
    _as_before(story)
    with story.monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_removed_members_folders_home", lambda client: [])
        second = story.new_desktop("second", "dave")
    page = story.page("p", "dave")
    assert story.place() == (story.own_root(story.dave), 2, story.dave_id)
    assert story.nothing_waits(story.dave, second)
    assert story.place()[1] == 2 and story.reads(second) and story.reads(story.dave)
    assert story.shown(page) == {name: name for name in story.items}


def test_the_second_of_two_desktops_is_refused_and_follows(story):
    _as_before(story)
    with story.monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_removed_members_folders_home", lambda client: [])
        second = story.new_desktop("second", "dave")
    story.client(story.dave).pull()
    first, late = story.client(story.dave), story.client(second)
    assert team_folders_home.bring_removed_members_folders_home(first) == [story.deep]
    assert team_folders_home.bring_removed_members_folders_home(late) == []
    assert not late.get_pull_conflicts() and not second.db.fetchall("SELECT * FROM outbox WHERE kind = 'write'")
    assert story.nothing_waits(second, story.dave)
    assert story.place() == (story.own_root(story.dave), 2, story.dave_id) and story.reads(second)


def test_carol_writes_in_it_meanwhile(story):
    """Her edit and her new item, made before she knew, arrive as they are."""
    _as_before(story)
    story.carol.update_entry(story.items["of Carol in deep"], fields=_pw("edited"))
    late = story.carol.create_entry(story.deep, "late", _pw("late"))
    story.sync(story.dave)
    story.sync(story.carol, story.dave)
    new = story.new_desktop("new", "dave")
    for vault in (new, story.dave, story.carol):
        assert vault.get_field_value(story.items["of Carol in deep"], "password") == "edited"
        assert vault.get_field_value(late, "password") == "late"
    assert story.nothing_waits(story.carol, story.dave, new)


@pytest.mark.parametrize("who", ["old", "new"])
def test_a_backup_from_before_it_came_home(story, who):
    _as_before(story)
    backup = copy.deepcopy(story.db._storage)
    story.sync(story.dave)
    new = story.new_desktop("new", "dave")
    vault = story.dave if who == "old" else new
    _restore(story.db, backup)
    _forget_server_cache()
    story.resync(vault)
    story.sync(vault)
    assert story.place()[0] == story.own_root(story.dave) and story.place()[2] == story.dave_id
    for other in (story.dave, new, story.carol):
        story.resync(other)
        story.sync(other)
        assert story.reads(other)
    assert story.nothing_waits(story.dave, new, story.carol)


def test_no_answer_from_the_server_costs_only_time(story):
    _as_before(story)
    client = story.client(story.dave)
    request = client._request
    story.monkeypatch.setattr(client, "_request", lambda method, path, body=None, *a, **k: (_ for _ in ()).throw(
        RuntimeError("no answer")) if method == "POST" and path == "/api/sync" else request(method, path, body, *a, **k))
    assert team_folders_home.bring_removed_members_folders_home(client) == []
    assert not story.dave.db.fetchall("SELECT * FROM outbox WHERE kind = 'write'") and rekey_net.stay_lines(story.dave.db) == []
    story.sync(story.dave)
    assert story.place()[1:] == (2, story.dave_id)


# -- The rule alone -----------------------------------------------------------


def test_what_counts_as_left_with_its_owner(story):
    _as_before(story)
    db = story.dave.db
    team = story.client(story.dave).team_state()

    def left(state=team) -> set[str]:
        return set(team_folders_home._left_with_their_owner(db, state, story.client(story.dave)._signer_id))
    assert left() == {story.deep}  # Shared is in the top folder, Inner in Shared, "Dave's" in his own tree
    db.begin()
    db.execute("UPDATE nodes SET is_deleted = 1 WHERE id = ?", (story.deep,))
    assert left() == set()
    db.execute("UPDATE nodes SET is_deleted = 0 WHERE id = ?", (story.deep,))
    outbox.queue_write(db, story.deep)
    assert left() == set()  # an unsent change of his own goes first
    outbox.drop_write(db, story.deep)
    assert left() == {story.deep}
    signers = db.get_meta_json(DEK_SIGNERS_META)
    db.set_meta_json(DEK_SIGNERS_META, {})
    assert left() == set()  # nobody known to own the tree
    db.set_meta_json(DEK_SIGNERS_META, signers)
    db.rollback()
    before = copy.deepcopy(team)
    before.members[story.founder_id].active = True
    assert left(before) == set()
    another = copy.deepcopy(team)
    another.folders[story.deep] = [(key, story.dave_id) for key, _maker in team.folders[story.deep]]
    assert left(another) == set()  # the tree of who never made a key of it


def test_a_name_that_opens_stays(story):
    """And the write goes above the newer copy the server has, refused here."""
    _as_before(story)
    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    db, dek_mgr = story.dave.db, story.dave.dek_mgr
    key_id, key = dek_mgr.get_dek_for_node(story.own_root(story.dave))
    db.execute("UPDATE nodes SET encrypted_meta = ? WHERE id = ?", (encrypt(
        NodeMeta(name="Its name").to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(story.deep), 1,
        BlobKind.NODE_META), story.deep))
    row = story.node(story.deep)
    row["version"], row["payload_hash"] = 5, "ab" * 32
    db.set_meta_json("refused_server_copies", {story.deep: [5, "ab" * 32]})
    assert story.deep in team_folders_home.bring_removed_members_folders_home(story.client(story.dave))
    assert story.place() == (story.own_root(story.dave), 6, story.dave_id)
    assert "Its name" in {node["name"] for node in story.dave.list_nodes()}
    assert not [line for line in rekey_net.stay_lines(db) if story.deep in line]


def test_a_folder_named_by_who_may_not_is_kept_for_nobody(story):
    """Carol, with the server, renames Inner after her write access was taken:
    a name under Shared's key. A new desktop of the admin refuses it, and does
    not keep it to sign it later (bring_home would, once Shared is re-keyed)."""
    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    story.dave_leads(removed=True)
    carol = story.client(story.carol)
    revocation.grant_member(story.dave, story.client(story.dave), story.carol_id, story.shared, "read",
                            confirm_fingerprint=_yes)
    story.sync(story.dave)
    key_id = teamlog.current_key(story.client(story.dave).team_state(), story.shared)
    key = story.dave.dek_mgr.unlock_dek(key_id)  # she reads: she holds it
    row = story.node(story.inner)
    version = row["version"] + 1
    forged = carol._make_sync_object(story.inner, "node", encrypt(
        NodeMeta(name="Made up").to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(story.inner), version,
        BlobKind.NODE_META), parent_ref=story.shared, version=version)
    row.update(payload=base64.b64decode(forged["payload"]), version=version, payload_hash=forged["payload_hash"],
               client_signature=bytes.fromhex(forged["signature"]), signature_user_id=story.carol_id)
    new = story.new_desktop("new", "dave")
    assert story.inner in new.db.get_meta_json("ignored_unauthorized_writes")
    assert story.inner not in new.db.get_meta_json(OTHER_KEY_WRITES_META)


@pytest.mark.parametrize("device", ["desktop", "page"])
def test_a_folder_deeper_in_the_tree_comes_too(story, device):
    """Work/Sub/Third: a new device refuses Sub as well, and only its refused
    copy says that Third hangs in the founder's tree."""
    third = story.founder.create_node("Third", story.founder.create_node("Sub", story.work))
    for member in (story.dave_id, story.carol_id):
        story.grant(story.founder, member, third)
    story.add(story.founder, third, "in third")
    story.sync(story.founder, story.dave, story.carol)
    _as_before(story)
    if device == "desktop":
        assert story.reads(story.new_desktop("new", "dave"))
    else:
        assert story.shown(story.page("p", "dave")) == {name: name for name in story.items}
    assert story.node(third)["parent_ref"] == story.own_root(story.dave)
    story.sync(story.dave, story.carol)
    assert story.reads(story.dave) and story.reads(story.carol) and story.nothing_waits(story.dave, story.carol)


@pytest.mark.parametrize("carol_is", ["a reader", "a reader below his root", "removed"])
@pytest.mark.parametrize("device", ["desktop", "page"])
def test_a_move_made_up_by_who_may_not_moves_nothing(story, device, carol_is):
    """Carol, who never led the team, and the server hang Inner in the removed
    founder's Work, or in a folder of hers (below his root, or once she is
    removed too), named under a key of her own. Dave's old desktop refuses it; his new one must not take
    it for a folder left with its owner, or it signs the move and every device
    loses the folder's place and name."""
    from server.app import personal_tree
    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    async def nobodys(*_args):
        return None

    parent, carol = story.work, story.client(story.carol)
    if carol_is != "a reader":
        hers = story.carol.create_node("Hers", story.own_root(story.carol))
        parent = hers if carol_is == "removed" else story.carol.create_node("In hers", hers)
        story.sync(story.carol)
    story.dave_leads(removed=True)
    if carol_is == "removed":
        revocation.revoke_member(story.dave, story.client(story.dave), story.carol_id)
    else:
        revocation.grant_member(story.dave, story.client(story.dave), story.carol_id, story.shared, "read",
                                confirm_fingerprint=_yes)
    story.sync(story.dave)
    key_id, key = story.carol.dek_mgr.get_dek_for_node(story.own_root(story.carol))

    def hangs(folder: str, below: str) -> int:
        row = story.node(folder)
        version = row["version"] + 1
        forged = carol._make_sync_object(folder, "node", encrypt(
            NodeMeta(name="Made up").to_json(), key, ulid_to_bytes(key_id), ulid_to_bytes(folder), version,
            BlobKind.NODE_META), parent_ref=below, version=version)
        row.update(payload=base64.b64decode(forged["payload"]), version=version, payload_hash=forged["payload_hash"],
                   parent_ref=below, client_signature=bytes.fromhex(forged["signature"]),
                   signature_user_id=story.carol_id)
        return version
    if carol_is == "a reader below his root":  # every new device takes her folder there, and what is in it
        hangs(hers, story.root)
    version = hangs(story.inner, parent)
    story.monkeypatch.setattr(personal_tree, "tree_owner", nobodys)  # her server takes the admin's move there too
    if device == "desktop":
        story.sync(story.new_desktop("new", "dave"))
    else:
        story.page("p", "dave").do("refresh", confirm=True)
    assert (story.node(story.inner)["version"], story.node(story.inner)["signature_user_id"]) == (version, story.carol_id)
    story.sync(story.dave)
    assert "Inner" in {node["name"] for node in story.dave.list_nodes(story.shared)}


def test_one_at_the_last_version_stays_and_the_other_comes(story):
    """Never by an honest client; the server refuses such a version and it
    would be sent with the others at every push."""
    other = story.founder.create_node("Other", story.work)
    story.grant(story.founder, story.dave_id, other)
    story.sync(story.founder, story.dave)
    _as_before(story)
    client = story.client(story.dave)
    story.dave.db.execute("UPDATE nodes SET version = ? WHERE id = ?", (MAX_OBJECT_VERSION, story.deep))
    sent = []
    request = client._request

    def spy(method, path, body=None, *args, **kwargs):
        if method == "POST" and path == "/api/sync":
            sent.extend(obj["id"] for obj in body["objects"])
        return request(method, path, body, *args, **kwargs)
    story.monkeypatch.setattr(client, "_request", spy)
    assert team_folders_home.bring_removed_members_folders_home(client) == [other] == sent


def test_only_a_confirmed_admin_asks_the_server(story):
    _as_before(story)
    for vault, trusted in ((story.carol, True), (story.dave, False)):
        client = story.client(vault)
        story.monkeypatch.setattr(client, "team_log_trusted", lambda trusted=trusted: trusted)
        story.monkeypatch.setattr(client, "_request", lambda *a, **k: pytest.fail("asked"))
        assert team_folders_home.bring_removed_members_folders_home(client) == []


def test_what_the_page_counts_as_left_with_its_owner():
    out = _run_source(_function("webFoldersOfRemovedOwners"), """(() => {
      payloadDekId = copy => copy.key || 'of its owner';
      const node = (id, parent_ref, signer, more = {}) => ({ id, parent_ref, signer, version: 1, object_type: 'node', ...more });
      const run = (change = () => {}) => {
        const made = [['K', 'gone'], ['K2', 'here']];
        const team = { folders: { deep: made, inner: made, mine: made, loop: made, first: made }, dekIndex: { shared: ['mine', 0] },
                       members: { gone: { active: false }, here: { active: true }, me: { active: true } } };
        const objects = Object.fromEntries([node('top', null, 'gone'), node('work', 'top', 'gone'),
          node('first', 'top', 'gone'), node('deep', 'work', 'gone'), node('inner', 'deep', 'me'), node('root', null, 'me'), node('mine', 'root', 'me'),
          node('loop', 'a', 'gone'), node('a', 'b', 'gone'), node('b', 'a', 'gone')].map(o => [o.id, o]));
        Object.assign(state, { syncObjects: objects, refusedCopies: {}, outbox: {}, syncConflicts: {} });
        change(objects, state, team);
        return webFoldersOfRemovedOwners(team).map(({ copy, base }) => [copy.id, base.version]);
      };
      const apart = more => (o, s) => {
        delete o.deep;
        s.refusedCopies.deep = { copy: node('deep', 'work', 'gone', { version: 3, ...more }) };
      };
      return {
        held: run(), 'the owner is here': run(o => { o.top.signer = 'here'; }),
        'an owner the log never had': run(o => { o.top.signer = 'x'; }),
        'who never made a key of it': run((o, s, team) => { team.folders.deep = [['K2', 'here']]; }),
        'the top is not here': run(o => { delete o.top; }), deleted: run(o => { o.deep.is_deleted = 1; }),
        'an unsent change': run((o, s) => { s.outbox.deep = {}; }), 'a conflict': run((o, s) => { s.syncConflicts.deep = {}; }),
        'never taken': run(apart({})), "never taken, named under a shared folder's key": run(apart({ key: 'shared' })),
        'deleted, never taken': run(apart({ is_deleted: 1 })),
        'a newer one refused': run((o, s) => { s.refusedCopies.deep = { copy: { ...o.deep, version: 4 } }; }),
        'an older one refused': run((o, s) => { o.deep.version = 6; s.refusedCopies.deep = { copy: { ...o.deep, version: 4 } }; }),
        'never taken, by another account': run(apart({ signer: 'me' })),
        'never taken, nor the one above': run((o, s) => {
          apart({ parent_ref: 'sub' })(o, s); s.refusedCopies.sub = { copy: node('sub', 'work', 'gone') };
        }),
        'inside a shared folder': run((o, s, team) => { team.folders.work = []; }),
        'the top folder is shared': run((o, s, team) => { team.folders.top = []; }),
      };
    })()""")
    assert out == {
        "held": [["deep", 1]], "the owner is here": [], "an owner the log never had": [], "who never made a key of it": [], "the top is not here": [],
        "deleted": [], "an unsent change": [], "a conflict": [], "never taken": [["deep", 3]],
        "never taken, named under a shared folder's key": [],
        "never taken, by another account": [], "never taken, nor the one above": [["deep", 3]],
        "deleted, never taken": [], "a newer one refused": [["deep", 4]], "an older one refused": [["deep", 6]],
        "inside a shared folder": [], "the top folder is shared": [],
    }


def test_the_page_brings_no_more_than_one_refresh_may():
    """A server that says it took them and never shows it does not keep the
    page in a circle: the bound of bringWebStraysHome. No answer: no error."""
    out = _run_source(_function("bringWebFoldersOfRemovedHome"), """(async () => {
      let answer = objects => ({ accepted: objects.map(({ id }) => ({ id })) });
      const sent = [], said = [];
      Object.assign(globalThis, {
        webIsAdmin: () => true, webTeamLogTrusted: () => true, splitForPush: objects => [objects], BLOB_KIND: {},
        webFoldersOfRemovedOwners: () => ['a', 'b', 'c'].map(id => ({ copy: { id }, base: { version: 1 } })),
        openWebCopyOrNull: () => null, encryptEnvelope: value => value, buildSignedSyncObject: async (_s, fields) => fields,
        apiFetch: async (_path, { body }) => { sent.push(body.objects.map(o => o.id).join('')); return answer(body.objects); },
        t: (key, { folders }) => folders, alert: text => said.push(text),
      });
      const root = { id: 'root', signer: 'me', dekId: 'R' };
      Object.assign(state, { teamLog: {}, userId: 'me', kekDekIds: ['R'], deks: {}, allNodes: [root] });
      const left = { home: 5 };
      const took = [];
      for (let i = 0; i < 3; i++) took.push(await bringWebFoldersOfRemovedHome({}, left));
      answer = () => { throw new Error('no answer'); };
      took.push(await bringWebFoldersOfRemovedHome({}, { home: 5 }));
      return [took, sent, said];
    })()""")
    assert out == [[3, 2, 0, 0], ["abc", "ab", "abc"], ["(a), (b), (c)", "(a), (b)"]]


# -- N3 of review 1 of I10-I12 ------------------------------------------------


def test_a_lost_key_that_names_no_folder_is_looked_for_in_every_folder():
    """K1 of F, then K3. This account's K2 replaced K1 (an archive under it
    says so) and the log lost it. Sent again after a restore, K2 names no
    folder: what was queued under it was refused for good."""
    out = _run_source(_function("webLostKeysReplaced"), """(() => {
      const run = (folder, archive) => {
        const asked = [];
        state.teamLog = { team: { folders: { F: [['K1', 'a'], ['K3', 'a']], G: [['G1', 'a'], ['G2', 'a']] },
                                  dekIndex: { K1: ['F', 0], K3: ['F', 1], G1: ['G', 0], G2: ['G', 1] } } };
        state.syncObjects = { K2: { id: 'K2', object_type: 'dek', parent_ref: folder },
                              A: { id: 'A', object_type: archive, parent_ref: 'K2' } };
        state.deks = { K1: 'K1', G1: 'G1' };
        globalThis.SezamTeamLog = { currentKey: (team, folder) => team.folders[folder].at(-1)[0] };
        webLostSuccessors = (key, bytes, folder) => { asked.push(folder); return new Map(key === 'K1' ? [['K2', {}]] : []); };
        webRemovedAndBack = () => [];
        return [webLostKeysReplaced({}), asked.join()];
      };
      return [run('F', 'dek_archive'), run(null, 'dek_archive'), run(undefined, 'dek_archive'), run(null, 'node')];
    })()""")
    assert out == [[{"K2": "K3"}, "F"], [{"K2": "K3"}, "F,G"], [{"K2": "K3"}, "F,G"], [{}, ""]]
