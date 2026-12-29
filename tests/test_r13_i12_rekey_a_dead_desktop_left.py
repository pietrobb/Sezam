"""I12 (D4 (1), INV-7): the page finishes the re-key a dead desktop left.

The admin's desktop removes or lowers Carol. The record is in the team log,
the re-key of folder F is a request of its own, and the desktop dies for good
before it arrives. The folder then takes no write from anybody. On bbd8f96 the
page (its Retry and a new browser too) and the phone answered every write with
"folder waits for a re-key"; only a desktop signed in anew, or the removal of
somebody else on the page, ended it, and neither was named anywhere. Now the
admin's page makes the re-key at its next sync, as a desktop's push does.
"""

from __future__ import annotations

import pytest

from sezam import teamlog
from sezam.vault import revocation
from sezam.vault.dek import archive_removed
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _no_put_back, _sealed_with, _state, _sync
from tests.test_r13_rekey_without_absent_members import _revoke_fails
from tests.test_r13_restore_lost_key import story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _everybody_ends_synced, _grant, _key, _on_server, _pw, _reads, _revoke
from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401  (needs node)

LOST = {"method": "POST", "path": "/api/sync", "mode": "before"}
NEW_PASSWORD = "another-pw-Sezam!1"


def _dies(story, monkeypatch, what, name="carol") -> None:
    """The laptop's change of ``name`` is in the log, its re-key never arrives."""
    team = story.team
    if what == "removed":
        _revoke_fails(team, monkeypatch, "/api/sync", name)
    else:
        _grant(team, team.laptop, name, team.folder, "read")
    assert not teamlog.may_seal(_state(team.db), team.folder)


def _live(team, object_type, parent) -> list[dict]:
    return [o for o in team.db._storage["vault_objects"]
            if o["object_type"] == object_type and o["parent_ref"] == parent and not o["is_deleted"]]


def _levels(team, name, folder=None) -> list[str]:
    """The levels ``name`` holds the folder's current key at."""
    return [o["access_level"] for o in _live(team, "envelope", _key(team, folder))
            if o["target_user_id"] == team.ids[name]]


@pytest.mark.parametrize("browser", ["the open one", "a new one"])
@pytest.mark.parametrize("what", ["removed", "lowered"])
def test_the_page_alone_ends_the_wait_and_every_write_arrives(story, monkeypatch, what, browser):  # noqa: F811
    team, page = story.team, story.admin
    page.go()
    typed = {"mode": "entry", "fields": _pw("typed offline")}
    assert page.tab.do("save_object", id=team.x, fail=LOST, **typed)["view"]["dirty"] == [team.x]
    first_key = _key(team)
    _dies(story, monkeypatch, what)
    dave = team.vaults["dave"]
    later = dave.create_entry(team.folder, "later", _pw("of Dave, later"))
    refused = _client(dave, team.url).push()["conflicts"]
    assert [c["error"] for c in refused] == ["folder waits for a re-key"]

    if browser == "a new one":
        assert story.page("new").go()["x"] == "v1"
    saved = page.tab.do("save_object", mode="entry", name="new", parent=team.folder, fields=_pw("typed"))
    assert saved["error"] is None, saved
    page.step("retry")
    _sync(dave, team.url)

    key = _key(team)
    assert key != first_key and teamlog.may_seal(_state(team.db), team.folder)
    want = {"x": "typed offline", "new": "typed", "later": "of Dave, later", "y": "of Dave", "c": "of Carol"}
    assert page.go() == want == story.page("fresh").go()
    assert _reads(dave, team.x) == "typed offline" and _on_server(team, later)
    # The removed member gets no key, the lowered one the level she has now.
    assert _levels(team, "carol") == ([] if what == "removed" else ["read"])
    # A log lost later still says whom the re-key removed (rule P), and names no lowered member.
    _sync(team.second, team.url)
    [archive] = _live(team, "dek_archive", key)
    names = archive_removed(archive["id"], key, bytes(team.second.dek_mgr.unlock_dek(key)), team.ids["carol"])
    assert names is (True if what == "removed" else None)
    team.second.update_entry(team.x, fields=_pw("v1"))
    _everybody_ends_synced(team, removed=("carol",) if what == "removed" else ())


def test_every_folder_of_the_removed_member_is_finished(story, monkeypatch):  # noqa: F811
    """Each on its own; the account's status on the server changes nothing: no
    record but the two keys goes into the log."""
    team = story.team
    other = team.laptop.create_node("G")
    item = team.laptop.create_entry(other, "g", _pw("in G"))
    _client(team.laptop, team.url).push()
    _grant(team, team.laptop, "carol", other)
    first = {_key(team), _key(team, other)}
    _dies(story, monkeypatch, "removed")
    [carol] = [u for u in team.db._storage["users"] if u["id"] == team.ids["carol"]]
    carol["status"] = "active"
    head = _state(team.db).head_seq

    assert story.admin.go()["g"] == "in G"
    state = _state(team.db)
    assert not first & {_key(team), _key(team, other)} and state.head_seq == head + 2
    assert teamlog.may_seal(state, team.folder) and teamlog.may_seal(state, other)
    assert _levels(team, "carol") == _levels(team, "carol", other) == []
    _sync(team.second, team.url)
    assert _reads(team.second, item) == "in G"


@pytest.mark.parametrize("what", ["removed", "lowered"])
def test_the_desktop_was_only_away(story, monkeypatch, what):  # noqa: F811
    """The page came first; the laptop comes back with work under the old key
    (removed: under its own re-key, which was not taken). The page's key
    stands and nothing is lost. An edit made before the laptop knew of any
    re-key is the user's to decide, as after a re-key by any other device."""
    team = story.team
    _dies(story, monkeypatch, what)
    team.laptop.update_entry(team.x, fields=_pw("of the laptop"))
    mine = team.laptop.create_entry(team.folder, "mine", _pw("mine"))
    story.admin.go()
    key = _key(team)
    team.vaults["dave"].create_entry(team.folder, "between", _pw("between"))
    _sync(team.vaults["dave"], team.url)

    client = _client(team.laptop, team.url)
    client.pull()
    for conflict in revocation.push_with_queued_revocations(team.laptop, client)["conflicts"]:
        assert (what, conflict["id"]) == ("lowered", team.x)
        client.resolve_conflict(team.x, "local")
    _sync(team.laptop, team.url)
    assert _key(team) == key
    shown = story.admin.go()
    assert (shown["x"], shown["mine"], shown["between"]) == ("of the laptop", "mine", "between")
    assert _reads(team.laptop, mine) == "mine"
    team.laptop.update_entry(team.x, fields=_pw("v1"))
    _sync(team.laptop, team.url)
    _everybody_ends_synced(team, removed=("carol",) if what == "removed" else ())


def test_not_while_a_removal_waits_on_the_page(story, monkeypatch):  # noqa: F811
    """Dave's removal waits in the page's queue: the next key would be sealed
    to him. The removal's own re-key takes the folder along."""
    team, page = story.team, story.admin
    page.go()
    assert page.tab.do("revoke", user_id=team.ids["dave"], fail={**LOST, "always": True})["error"]
    _dies(story, monkeypatch, "lowered")
    first_key = _key(team)
    page.go()
    assert _key(team) == first_key
    page.step("retry")
    assert _key(team) != first_key and teamlog.may_seal(_state(team.db), team.folder)
    assert _levels(team, "dave") == [] and _levels(team, "carol") == ["read"]
    assert not [o for o in team.db._storage["vault_objects"] if o["object_type"] == "envelope"
                and o["target_user_id"] == team.ids["dave"] and o["parent_ref"] != first_key]


def test_a_deleted_folder_waits_for_nothing(story, monkeypatch):  # noqa: F811
    """Dave's item outlived the folder; the server takes nothing below it, so
    a batch for it would be refused at every sync."""
    team, page = story.team, story.admin
    page.go()
    team.second.delete_node(team.folder)
    _sync(team.second, team.url)
    _dies(story, monkeypatch, "removed")
    for _ in range(2):
        assert not [c for c in page.step("refresh")["calls"] if (c["method"], c["path"]) == ("POST", "/api/sync")]


def _types_and_the_log_is_lost(story) -> None:
    """The page's change of x and a new item stay queued under the key it just
    made; the server loses its log and the laptop, which never saw that
    re-key, puts its own copy back."""
    team, tab = story.team, story.admin.tab
    offline = {**LOST, "always": True}
    tab.do("save_object", mode="entry", name="typed", parent=team.folder, fields=_pw("typed"), fail=offline)
    queued = tab.do("save_object", mode="entry", id=team.x, fields=_pw("edit"), fail=offline)
    assert len(queued["view"]["dirty"]) == 2
    team.db._storage["team_log"] = []
    _client(team.laptop, team.url).pull()


def _changes_the_password(story) -> dict:
    """On the laptop; the page signs in anew and restores what it set aside."""
    team, tab = story.team, story.admin.tab
    client = _client(team.laptop, team.url)
    change_keys(team.laptop, PASSWORD, NEW_PASSWORD)
    client = _client(team.laptop, team.url)
    revocation.push_with_queued_revocations(team.laptop, client)
    client.pull()
    tab.do("refresh", confirm=True)
    signed_in = tab.do("login", username="admin", password=NEW_PASSWORD, old_password=PASSWORD, confirm=True)
    assert signed_in["error"] is None and signed_in["view"]["set_aside"], signed_in
    return tab.do("restore_set_aside", password=PASSWORD, confirm=True)


def _entries(result) -> dict:
    return {e["name"]: e["password"] for e in result["view"]["entries"]}


@pytest.mark.parametrize("password", ["the same", "changed"])
def test_what_was_typed_under_a_re_key_the_log_lost_arrives(story, password):  # noqa: F811
    """SecondAdminMachine-r18-1-web-create-folder-waits-rekey. The page makes
    the re-key now, so the log can lose it; the laptop then makes another one,
    and what the page typed under the first was refused for good ('sealed with
    a key the team log does not know'). After the laptop's re-key the edit of
    x meets another version of x: a conflict, as after any re-key."""
    team, tab = story.team, story.admin.tab
    story.admin.go()
    _grant(team, team.laptop, "carol", team.folder, "read")
    first_key = _key(team)
    story.admin.go()
    lost_key = _key(team)
    assert lost_key != first_key
    _types_and_the_log_is_lost(story)
    if password == "changed":
        _changes_the_password(story)
    else:
        _sync(team.laptop, team.url)
    assert lost_key not in [key for key, _ in _state(team.db).folders[team.folder]]

    tab.do("refresh", confirm=True)
    shown = tab.do("retry", confirm=True)
    assert "does not know" not in (shown["error"] or ""), shown
    assert set(shown["view"]["dirty"]) == set(shown["view"]["conflicts"]) <= {team.x}
    assert _entries(shown) == {"x": "edit", "typed": "typed", "c": "of Carol", "y": "of Dave"}
    [typed] = [e["id"] for e in shown["view"]["entries"] if e["name"] == "typed"]
    [row] = [o for o in team.db._storage["vault_objects"] if o["id"] == typed]
    assert _sealed_with(row) == _key(team)
    _sync(team.vaults["dave"], team.url)
    assert _reads(team.vaults["dave"], typed) == "typed"


def test_not_for_the_member_that_re_key_removed(story, monkeypatch):  # noqa: F811
    """Rule P: the page removed Carol, the log lost it, and an older desktop
    of the admin put back a log with her in it and made a key she holds. What
    the page wrote without her does not go out under it; removed again, it does."""
    team, tab = story.team, story.admin.tab
    _no_put_back(monkeypatch)
    monkeypatch.setattr("sezam.vault.crud.refuse_if_removed_is_back", lambda *_a: None)
    story.admin.go()
    story.admin.remove("carol")
    _types_and_the_log_is_lost(story)
    _revoke(team, team.laptop, "dave")
    assert _levels(team, "carol")  # she holds the key the laptop made
    # Package 3.2: said by the sender, before the write rule: it was typed for others.
    assert "sync.pending.no_place" in _changes_the_password(story)["error"]
    waits = tab.do("retry", confirm=True)
    assert len(waits["view"]["dirty"]) == 2, waits
    typed = next(e["id"] for e in waits["view"]["entries"] if e["name"] == "typed")
    assert not _on_server(team, typed)

    assert tab.do("revoke", user_id=team.ids["carol"], confirm=True)["error"] is None
    tab.do("refresh", confirm=True)
    tab.do("retry", confirm=True)
    assert _on_server(team, typed) and not _levels(team, "carol")


def test_which_lost_key_was_replaced():
    """Folder F: K1, then K3. This account's K2 replaced K1 and the log does not name it."""
    out = _run_source(_function("webLostKeysReplaced"), """(() => {
      const run = ({ keys = ['K1', 'K3'], opens = ['K1'], superseded = [], back = [], known = {} } = {}) => {
        const asked = [];
        state.teamLog = { team: { folders: { F: keys.map(key => [key, 'admin']), G: [['G1', 'admin'], ['G2', 'admin']] },
                                  dekIndex: { K1: ['F', 0], K3: ['F', 1], G1: ['G', 0], G2: ['G', 1], ...known } } };
        state.syncObjects = { K2: { id: 'K2', object_type: 'dek', parent_ref: 'F' } };
        state.deks = Object.fromEntries([...opens, 'G1'].map(id => [id, id]));
        state.supersededDeks = Object.fromEntries(superseded.map(id => [id, id]));
        globalThis.SezamTeamLog = { currentKey: (team, folder) => team.folders[folder].at(-1)[0] };
        webLostSuccessors = (key, bytes, folder) => {
          if (bytes !== key) throw new Error('not its key');
          asked.push(`${folder} ${key}`);
          return new Map(key === 'K1' ? [['K2', {}]] : []);
        };
        webRemovedAndBack = () => back;
        return [webLostKeysReplaced({}), asked.join()];
      };
      return {
        replaced: run(), 'opened as an earlier key': run({ opens: [], superseded: ['K1'] }),
        'still current': run({ keys: ['K1'] }), 'not opened here': run({ opens: [] }),
        'whom it removed is back': run({ back: ['carol'] }), 'the log names every key': run({ known: { K2: ['F', 2] } }),
      };
    })()""")
    assert out == {
        "replaced": [{"K2": "K3"}, "F K1"], "opened as an earlier key": [{"K2": "K3"}, "F K1"],
        "still current": [{}, ""], "not opened here": [{}, ""],
        "whom it removed is back": [{}, "F K1"], "the log names every key": [{}, ""],
    }
