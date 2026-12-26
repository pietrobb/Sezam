"""R13 restore-2: after a whole restore every folder can be written again (D4 (1)).

The admin's page removes Carol, which re-keys folder F from K1 to K2. No
desktop syncs after it, and the whole database is restored from before the
removal. The server's log is a prefix of what the page and the members hold,
so whoever comes first puts the end of the log back: it names K2, a key the
server does not have. A page sends no key again and the desktops never held
it: on d6bd6d5 F took no write from anybody for good, and every later removal
failed too.

An admin device that opens the newest key the server has makes the next one,
and its folder.key record names K2 as replaced.

Revision 1 (review 1). Carol's items stayed on K1 when the device that made K3
did not hold them, and every admin device that did hold them dropped them at
its full resync (B1); a page took them along in the first folder of her
removal only (B2). What an admin's device had taken of a writer who is out
goes back over the server's refused copy, whenever that device comes; the page
judges a folder by the log as it was while the folder took writes.

Revision 2 (review 2, B1). That rule brought back what Carol had deleted
before she was removed or lowered, with no restore at all: a tombstone stays
under the replaced key. A deletion stands unless a key of the folder is lost.
"""

from __future__ import annotations

import base64
import copy
import sqlite3
from types import SimpleNamespace

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, resync_went_back, revocation
from sezam.vault.rekey_abandon import abandon_pending_rekey
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rekey_without_absent_members import _revoke_fails
from tests.test_r13_rekey_net import _bad_item
from tests.test_r13_restore_requeued_rekey import (
    _everybody_ends_synced, _grant, _key, _on_server, _pw, _reads, _resync, _restored, _revoke, _team,
)
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab


class Page:
    """The admin's (or a member's) browser; ``go`` syncs it as its user does."""

    def __init__(self, team, name: str, username: str = "admin"):
        self.team, self.username = team, username
        self.tab = WebTab(team.url, team.tmp_path / f"{name}.log")
        self.alerts: list[str] = []
        self.step("login", username=username, password=PASSWORD, confirm=True)

    def step(self, action, **args) -> dict:
        result = self.tab.do(action, **args)
        assert result["error"] is None, result["error"]
        self.alerts += result["alerts"]
        return result

    def go(self) -> dict:
        """{item name: password} shown after a sync; a restore is confirmed."""
        result = self.step("refresh", confirm=True)
        return {e["name"]: e.get("password") for e in result["view"]["entries"]}

    def remove(self, name) -> None:
        result = self.step("revoke", user_id=self.team.ids[name], confirm=True)
        assert not [a for a in result["alerts"] if a.startswith("admin.")], result["alerts"]


@pytest.fixture
def story(server, tmp_path, monkeypatch):  # noqa: F811
    """Everybody synced; c is Carol's, y is Dave's and no other device has seen it."""
    team = _team(server, tmp_path, monkeypatch)
    pages = []

    def page(name, username="admin") -> Page:
        pages.append(Page(team, name, username))
        return pages[-1]
    team.c = team.vaults["carol"].create_entry(team.folder, "c", _pw("of Carol"))
    for vault in (team.vaults["carol"], team.laptop, team.second, team.vaults["dave"]):
        _sync(vault, team.url)
    admin = page("page")
    team.y = team.vaults["dave"].create_entry(team.folder, "y", _pw("of Dave"))
    _sync(team.vaults["dave"], team.url)
    yield SimpleNamespace(team=team, page=page, admin=admin)
    for open_page in pages:
        open_page.tab.close()


def _comes(story, who: str) -> None:
    """The device ``who`` syncs as its user does after the restore."""
    team = story.team
    if who == "page":
        story.admin.go()
    elif who == "new page":
        story.page("new-page").go()
    elif who == "new laptop":
        new = _vault(team.tmp_path / "new-laptop", "admin")
        cli._server_connect_flow(team.url, new, PASSWORD)
        _sync(new, team.url)
    else:
        vault = {"laptop": team.laptop, "second": team.second}.get(who) or team.vaults[who]
        _resync(team, vault)
        _sync(vault, team.url)


ALL = {"x": "v1", "c": "of Carol", "y": "of Dave"}


def _all_well(story, *, members=("dave",), removed=("carol",), more=()) -> None:
    team = story.team
    _everybody_ends_synced(team, members=members, removed=removed)
    for vault in (team.laptop, team.second, *(team.vaults[name] for name in members)):
        for item, value in ((team.c, "of Carol"), (team.y, "of Dave"), *more):
            assert _reads(vault, item) == value
    assert ALL.items() <= story.admin.go().items()
    assert ALL.items() <= story.page("fresh").go().items()


@pytest.mark.parametrize("order", [
    "page", "laptop", "dave", "new page", "new laptop", "laptop,page", "dave,laptop", "dave,new page", "dave,new laptop",
])
def test_the_folder_takes_writes_again_whoever_comes_first(story, order):
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    first_key = _key(team)
    story.admin.remove("carol")
    lost_key = _key(team)
    if "dave" in order:
        _sync(team.vaults["dave"], team.url)
    _restored(team, backup)

    for who in order.split(","):
        _comes(story, who)
    for who in ("dave", "page", "laptop", "second"):
        _comes(story, who)
    _all_well(story)
    assert [key for key, _ in _state(team.db).folders[team.folder]][:2] == [first_key, lost_key]
    assert not [a for a in story.admin.alerts if "EQUIVOCATION" in a]

    # A further removal goes through, from the page and from a desktop.
    if order.endswith("page"):
        story.admin.remove("dave")
    else:
        _revoke(team, team.laptop, "dave")
    _all_well(story, members=(), removed=("carol", "dave"))


@pytest.mark.parametrize("who", ["old page", "new page", "laptop", "new laptop"])
def test_one_admin_device_is_enough(story, who):
    """Dave's device put the log back and no page that made K2 comes. The next
    key is there, and what was sealed with K1 is sealed with it: a new browser
    shows it. Carol's c only where the admin device had it before (a new one
    has nothing but the server's word that she wrote it in time)."""
    team = story.team
    old_page = story.page("old-page")
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    first_key = _key(team)
    story.admin.remove("carol")
    lost_key = _key(team)
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    assert _key(team) == lost_key and not _on_server(team, lost_key)

    if who == "old page":
        old_page.go()
    else:
        _comes(story, who)
    generations = [key for key, _ in _state(team.db).folders[team.folder]]
    assert generations[:2] == [first_key, lost_key] and len(generations) == 3
    assert _on_server(team, _key(team))
    want = ALL if "new" not in who else {"x": "v1", "y": "of Dave"}
    shown = story.page("fresh").go()
    assert {name: shown.get(name) for name in want} == want
    dave = team.vaults["dave"]
    _resync(team, dave)
    later = dave.create_entry(team.folder, "later", _pw("later"))
    _sync(dave, team.url)
    assert _on_server(team, later) and _reads(dave, team.x) == "v1"


@pytest.mark.parametrize("who", ["page", "laptop", "new laptop,laptop"])
def test_what_the_removed_member_wrote_after_the_restore_is_not_taken(story, who):
    """Until the log is back the restored server lets Carol write under K1. Her
    removal stands: the re-key over K2 seals none of it."""
    team = story.team
    carol = team.vaults["carol"]
    sub = carol.create_node("Sub", team.folder, create_dek=False)
    z = carol.create_entry(sub, "z", _pw("new"))
    _sync(carol, team.url)
    _sync(team.laptop, team.url)
    team.laptop.update_entry(z, fields=_pw("of the laptop"))
    for vault in (team.laptop, carol, team.second):
        _sync(vault, team.url)
    story.admin.go()
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _sync(carol, team.url)
    carol.update_entry(team.c, fields=_pw("changed"))
    carol.update_entry(z, fields=_pw("changed"))
    planted = carol.create_entry(team.folder, "planted", _pw("planted"))
    _sync(carol, team.url)
    assert _on_server(team, planted)

    _comes(story, "page" if who == "page" else "dave")
    for name in who.split(","):
        _comes(story, name)
    _sync(team.laptop, team.url)  # one full resync is enough; z goes with the sync after the re-key
    _comes(story, "dave")
    assert _reads(team.vaults["dave"], z) == "of the laptop"
    for name in ("laptop", "dave", "second"):
        _comes(story, name)
    _all_well(story, more=((z, "of the laptop"),))
    shown = story.admin.go()
    assert "planted" not in shown and shown["z"] == "of the laptop"
    for vault in (team.laptop, team.vaults["dave"]):
        assert vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (planted,)) is None


@pytest.mark.parametrize("who", ["page", "new page"])
def test_an_admin_with_the_page_only(story, who):
    """No desktop of the admin's comes any more."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _restored(team, backup)

    _comes(story, who)
    dave = team.vaults["dave"]
    _resync(team, dave)
    later = dave.create_entry(team.folder, "later", _pw("later"))
    _sync(dave, team.url)
    assert _on_server(team, later)
    for shown in (story.admin.go(), story.page("fresh").go()):
        assert (ALL | {"later": "later"}).items() <= shown.items()
    story.admin.remove("dave")
    assert teamlog.may_seal(_state(team.db), team.folder) and _on_server(team, _key(team))


@pytest.mark.parametrize("maker", ["page", "laptop"])
@pytest.mark.parametrize("first", ["page", "second", "new page"])
def test_a_device_that_holds_the_lost_key_comes_back_later(story, maker, first):
    """The laptop synced K2 (or made it) and has work under it. The others put
    the log back and make K3 meanwhile: no fight about the key, and what the
    laptop wrote after the backup is in the copy its full resync keeps."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    if maker == "page":
        story.admin.remove("carol")
    else:
        _revoke(team, team.laptop, "carol")
    _sync(team.laptop, team.url)
    sent = team.laptop.create_entry(team.folder, "sent", _pw("sent"))
    _sync(team.laptop, team.url)
    _sync(team.vaults["dave"], team.url)
    unsent = team.laptop.create_entry(team.folder, "unsent", _pw("unsent"))
    _restored(team, backup)
    _comes(story, "dave")
    _comes(story, first)
    key = _key(team)
    assert _on_server(team, key)

    kept = team.tmp_path / "before-resync" / "sezam.db"
    kept.parent.mkdir()
    _client(team.laptop, team.url).full_resync(confirmed=True, dirty_export_path=kept)
    with sqlite3.connect(kept) as db:
        assert {sent, unsent} <= {row[0] for row in db.execute("SELECT id FROM entries")}
    for who in ("second", "laptop", "dave", "page"):
        _comes(story, who)
    _all_well(story)
    assert _key(team) == key


def test_the_device_with_the_lost_key_comes_first(story):
    """It holds K2 itself: the server gets K2 back and nobody makes another."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    _revoke(team, team.laptop, "carol")
    lost_key = _key(team)
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    for who in ("laptop", "dave", "page", "second"):
        _comes(story, who)
    _all_well(story)
    generations = [key for key, _ in _state(team.db).folders[team.folder]]
    assert lost_key in generations and len(generations) <= 3, generations


def test_a_removal_right_after_the_log_was_put_back(story):
    """The laptop removes Dave before any push of its own: the lost key is
    replaced first, else the re-key of the removal would wait for K2."""
    team = story.team
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _revoke(team, team.laptop, "dave")
    assert not pending_states.rekey_batch(team.laptop.db)
    for who in ("page", "second", "laptop"):
        _comes(story, who)
    _all_well(story, members=(), removed=("carol", "dave"))


def test_a_waiting_re_key_names_the_way_out(story, monkeypatch):
    """The laptop's own re-key was not taken before the log was put back. It
    waits for a device with K2, as before, and says what to do when none has it."""
    team = story.team
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _revoke_fails(team, monkeypatch, "/api/sync")
    _comes(story, "dave")
    _sync(team.laptop, team.url)
    waits = revocation.push_with_queued_revocations(team.laptop, _client(team.laptop, team.url))["rekey_waits"]
    assert "sezam abandon-rekey" in waits["message"]
    abandon_pending_rekey(_client(team.laptop, team.url))
    for who in ("laptop", "dave", "page", "second"):
        _comes(story, who)
    _all_well(story)


def test_no_key_is_made_by_a_log_not_trusted(story, monkeypatch):
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _resync(team, team.laptop)
    client = _client(team.laptop, team.url)
    with monkeypatch.context() as patch:
        patch.setattr(type(client), "team_log_trusted", lambda *_: False)
        assert revocation.finish_lost_key_rekeys(team.laptop, client) == {}
    assert len(revocation.finish_lost_key_rekeys(team.laptop, client)) == 1


@pytest.mark.parametrize("path", ["/api/team-log", "/api/sync"])
def test_a_queued_removal_goes_over_the_lost_key(story, monkeypatch, path):
    """The laptop decided Dave's removal while the server took no record (or
    no re-key). The page then puts the log back, and both removals stand."""
    team = story.team
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _restored(team, backup)
    _revoke_fails(team, monkeypatch, path, "dave")
    _comes(story, "page")
    _sync(team.laptop, team.url)
    revocation.push_with_queued_revocations(team.laptop, _client(team.laptop, team.url))
    for who in ("page", "second", "laptop"):
        _comes(story, who)
    _all_well(story, members=(), removed=("carol", "dave"))


@pytest.mark.parametrize("who, item, kept", [
    ("laptop", "y", True), ("laptop", "c", False), ("dave", "x", False)])
def test_which_refused_copy_a_desktop_takes(story, who, item, kept):
    """A copy sealed with K1 while the log names K2, which this device does not
    open. The admin takes it to seal it again when its writer may still write
    there; a member's device cannot seal it again."""
    team = story.team
    vault = team.vaults[who] if who == "dave" else team.laptop
    _sync(vault, team.url)
    client = _client(vault, team.url)
    served = client._request("GET", "/api/sync?since_commit_seq=0", auth=True)["objects"]
    story.admin.remove("carol")
    log = _state(team.db)
    client.team_state = lambda: log
    item = getattr(team, item)
    assert client._writes_to_reseal_on_retired_keys(served, {item}) == ({item} if kept else set())


def _carol_in_two_folders(story):
    """Carol's subfolders in F with her item c2 and the laptop's z in them, and
    her item c3 in a second folder G. (G, an admin's page that holds it all,
    {item: value}.)"""
    team, carol = story.team, story.team.vaults["carol"]
    other = team.laptop.create_node("G")
    _client(team.laptop, team.url).push()
    for name in ("carol", "dave"):
        _grant(team, team.laptop, name, other)
    _sync(carol, team.url)
    below = carol.create_node("Below", carol.create_node("Sub", team.folder, create_dek=False), create_dek=False)
    items = {team.x: "v1", team.y: "of Dave", team.c: "changed",
             carol.create_entry(below, "c2", _pw("c2")): "c2", carol.create_entry(other, "c3", _pw("c3")): "c3"}
    _sync(carol, team.url)
    _sync(team.laptop, team.url)
    items[team.laptop.create_entry(below, "z", _pw("z"))] = "z"
    for vault in (team.laptop, team.second, team.vaults["dave"], carol):
        _sync(vault, team.url)
    return other, story.page("old-page"), items


def _carol_changes_c(story, old_page) -> None:
    """After the backup, and every admin device took it."""
    team = story.team
    team.vaults["carol"].update_entry(team.c, fields=_pw("changed"))
    for vault in (team.vaults["carol"], team.laptop, team.second):
        _sync(vault, team.url)
    for page in (old_page, story.admin):
        page.go()


def _everybody_reads(story, items, order, old_page) -> None:
    team = story.team
    for who in ("dave", *order.split(",")):
        old_page.go() if who == "old page" else _comes(story, who)
    assert sorted(story.page("shown").go().values()) == sorted(items.values())
    for who in ("second", "dave", "page"):
        _comes(story, who)
    for vault in (team.second, team.vaults["dave"]):
        assert {item: _reads(vault, item) for item in items} == items
        assert not {row["object_id"] for row in vault.db.fetchall("SELECT object_id FROM outbox")} & set(items)
    assert sorted(story.page("shown-later").go().values()) == sorted(items.values())


@pytest.mark.parametrize("order", [
    "laptop", "old page", "new page,laptop", "new laptop,laptop", "new page,old page", "new laptop,old page"])
def test_what_an_admin_device_held_of_the_removed_member_comes_back(story, order):
    """Whichever admin device makes K3, and whenever the one that holds Carol's
    items comes: they are everybody's again, in every folder of the removal,
    with what is in her subfolders."""
    team = story.team
    _other, old_page, items = _carol_in_two_folders(story)
    backup = copy.deepcopy(team.db._storage)
    _carol_changes_c(story, old_page)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _everybody_reads(story, items, order, old_page)


@pytest.mark.parametrize("order", ["second", "old page", "new page,second", "new laptop,old page"])
def test_what_an_admin_device_held_of_a_lowered_member_comes_back(story, order):
    """The same when the laptop let her only read: it holds K2 and never comes."""
    team = story.team
    other, old_page, items = _carol_in_two_folders(story)
    backup = copy.deepcopy(team.db._storage)
    _carol_changes_c(story, old_page)
    first_key = _key(team)
    for folder in (team.folder, other):
        _grant(team, team.laptop, "carol", folder, "read")
        _sync(team.laptop, team.url)
    assert _key(team) != first_key
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _everybody_reads(story, items, order, old_page)


def test_an_unsent_change_of_a_removed_members_item(story):
    """The laptop changed Carol's c and did not send it: it sends nothing of c
    (rule (b); the change is in the copy the full resync saves). The second
    desktop brings c, also when its full resync ran twice before it sent."""
    team = story.team
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _comes(story, "new laptop")
    team.laptop.update_entry(team.c, fields=_pw("unsent"))
    _comes(story, "laptop")
    assert not team.laptop.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (team.c,))
    assert "c" not in story.page("fresh").go()
    _resync(team, team.second)
    _comes(story, "second")
    _sync(team.laptop, team.url)
    assert _reads(team.laptop, team.c) == "of Carol"
    assert story.page("later").go()["c"] == "of Carol"


@pytest.mark.parametrize("what", ["does not open", "title does not open", "too large sealed again"])
def test_one_item_that_cannot_be_sealed_again_stops_nothing(story, what):
    """Such an item (or folder) of Carol's stays as it is; c comes back."""
    team = story.team
    carol, ids = team.vaults["carol"], team.ids
    bad = _bad_item(team.db, team.url, {"alice": carol, "alice_id": ids["carol"], "fin": team.folder}, what)
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        _sync(vault, team.url)
    backup = copy.deepcopy(team.db._storage)
    said = story.admin.tab.do("revoke", user_id=ids["carol"], confirm=True)
    assert said["error"].startswith("admin.rekey_items_left")  # done, and the item named
    assert not _state(team.db).members[ids["carol"]].active
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    for who in ("dave", "laptop", "page", "second", "dave"):
        _comes(story, who)
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        assert _reads(vault, team.c) == "of Carol"
        assert not vault.db.fetchone("SELECT 1 FROM outbox WHERE object_id IN (?, ?)", (team.c, bad))
    assert ALL.items() <= story.page("fresh").go().items()


@pytest.mark.parametrize("other", ["page", "second"])
def test_two_devices_that_bring_the_same_item_back(story, other):
    """The laptop has queued Carol's c, still under K1, when another device
    makes K3 and seals c: one content on both sides, nothing to settle by hand."""
    team = story.team
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _resync(team, team.laptop)
    assert team.laptop.db.fetchone("SELECT 1 FROM outbox WHERE object_id = ?", (team.c,))
    _comes(story, other)
    for _ in range(2):
        _sync(team.laptop, team.url)
    assert _client(team.laptop, team.url).get_pull_conflicts() == []
    _all_well(story)


@pytest.mark.parametrize("comes", ["page", "second"])
@pytest.mark.parametrize("removal", ["removed", "lowered"])
def test_what_a_member_deleted_before_the_removal_stays_deleted(story, removal, comes):
    """Nothing is restored: an admin's device that was away for all of it
    comes back (a browser closed meanwhile, or a desktop's full resync)."""
    team, carol = story.team, story.team.vaults["carol"]
    if comes == "page":
        profile = story.admin.tab.close()
    carol.delete_entry(team.c)
    for vault in (carol, team.laptop, team.vaults["dave"]):
        _sync(vault, team.url)
    if removal == "removed":
        _revoke(team, team.laptop, "carol")
    else:
        _grant(team, team.laptop, "carol", team.folder, "read")
    _sync(team.laptop, team.url)
    if comes == "page":
        story.admin.tab = WebTab(team.url, team.tmp_path / "again.log", idb=profile)
        story.admin.step("login", username="admin", password=PASSWORD, confirm=True)
    _comes(story, comes)
    _sync(team.vaults["dave"], team.url)
    assert not team.vaults["dave"].db.fetchone("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (team.c,))
    assert story.page("fresh").go() == {"x": "v1", "y": "of Dave"}


@pytest.mark.parametrize("order", ["page", "second", "new laptop,old page"])
def test_what_the_removed_member_deleted_after_the_restore_comes_back(story, order):
    """The restored server lets her delete until the log is back."""
    team, carol = story.team, story.team.vaults["carol"]
    old_page = story.page("old-page")
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _sync(carol, team.url)
    carol.delete_entry(team.c)
    _sync(carol, team.url)
    for who in ("dave", *order.split(",")):
        old_page.go() if who == "old page" else _comes(story, who)
    assert story.page("shown").go()["c"] == "of Carol"
    _all_well(story)


@pytest.mark.parametrize("comes", ["old page", "second"])
def test_an_item_comes_back_after_the_lost_key_did(story, comes):
    """The laptop lowered Carol and held K2; its unsent change of c went to the
    saved copy (rule (b)). It sent K2 again: the server lacks no key by now,
    and c is still for the device that holds it to bring."""
    team = story.team
    other, old_page, items = _carol_in_two_folders(story)
    backup = copy.deepcopy(team.db._storage)
    _carol_changes_c(story, old_page)
    for folder in (team.folder, other):
        _grant(team, team.laptop, "carol", folder, "read")
        _sync(team.laptop, team.url)
    lost_key = _key(team)
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _comes(story, "new laptop")
    assert not _on_server(team, lost_key)
    team.laptop.update_entry(team.c, fields=_pw("unsent"))
    _comes(story, "laptop")
    assert _on_server(team, lost_key) and "c" not in story.page("without").go()
    old_page.go() if comes == "old page" else _comes(story, comes)
    assert sorted(story.page("shown").go().values()) == sorted(items.values())


@pytest.mark.parametrize("who, item, change, kept", [
    ("laptop", "c", None, True), ("laptop", "y", None, False), ("laptop", "c", "K1 is current", False),
    ("laptop", "c", "not refused", False), ("laptop", "c", "deleted here", False), ("dave", "c", None, False),
    ("laptop", "c", "deleted by Carol, K2 is lost", True), ("laptop", "c", "deleted by Carol", False),
    ("laptop", "c", "deleted by Carol, a key before it is lost", False),
    ("laptop", "c", "moved by Carol", False), ("laptop", "c", "moved by Carol, K2 is lost", True),
    ("laptop", "c", "moved by Carol, broken", True)])
def test_what_goes_back_over_a_refused_copy(story, who, item, change, kept):
    """Only the admin's copy, over a copy under a replaced key whose writer is
    out: a copy on the current key can be a write the log this device read just
    before does not name yet. A deletion of hers stands when the server has
    every key of the folder from the deletion's own on; so does her whole copy
    below another team folder (int10-d)."""
    team = story.team
    vault = team.vaults[who] if who == "dave" else team.laptop
    if change == "deleted by Carol, a key before it is lost":
        first_key = _key(team)
        _revoke(team, team.laptop, "dave")
        for device in (team.vaults["carol"], team.laptop):
            _sync(device, team.url)
        team.c = team.vaults["carol"].create_entry(team.folder, "c", _pw("of Carol"))
        _sync(team.vaults["carol"], team.url)
        story.admin.go()
    elsewhere = _carol_in_two_folders(story)[0] if change and change.startswith("moved by Carol") else None
    _sync(vault, team.url)
    client = _client(vault, team.url)
    served = {o["id"]: o for o in client._request("GET", "/api/sync?since_commit_seq=0", auth=True)["objects"]}
    log = _state(team.db)
    if change == "K1 is current":
        log = teamlog.apply_change(log, "access.set", team.laptop.db.get_meta("user_id"), {
            "folder": team.folder, "user_id": team.ids["carol"], "level": "read"})
    else:
        story.admin.remove("carol")
        log = _state(team.db)
    client.team_state = lambda: log
    item = getattr(team, item)
    if change and change.startswith("deleted by Carol"):
        served[item] = {**served[item], "is_deleted": 1}
        if change != "deleted by Carol, K2 is lost":
            served[_key(team)] = {}
        if change.endswith("before it is lost"):
            del served[first_key]
    if elsewhere:
        served[item] = {**served[item], "parent_ref": elsewhere}
        if change != "moved by Carol, K2 is lost":
            served[_key(team)] = {}
        if change.endswith("broken"):
            payload = base64.b64decode(served[item]["payload"])
            served[item]["payload"] = base64.b64encode(payload[:-1] + bytes([payload[-1] ^ 1])).decode()
    if change == "deleted here":
        vault.delete_entry(item)
        vault.db.execute("DELETE FROM outbox")  # the server took the delete
    refused = set() if change == "not refused" else {item}
    out = resync_went_back.keep_of_a_writer_out(client, resync_went_back.accepted_copies(vault.db), refused, served)
    assert out == {"nodes": {}, "entries": {item: 1} if kept else {}}
