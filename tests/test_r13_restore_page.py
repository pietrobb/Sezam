"""R13 restore-2: the page after a restore or a reseed (D4 (1), D5 principle 3).

1. The admin's page removes Carol while Dave has not run 'sezam server rejoin'
   after a reseed. The server has no account for him and refused the whole
   batch ('Atomic batch conflict'): on d6bd6d5 nobody could be removed on the
   page until every member was back. It goes without his envelopes now, as the
   desktop's (tests/test_r13_rekey_without_absent_members.py).
2. Eve got F after the backup, and only the page removed her again. After the
   restore the second desktop changes the team. The served log never named
   Eve in F, so F stayed on the key she holds; the page notes who its own
   account's lost records let in, as the desktop does.
3. Dave confirms the restored server in his browser while its log is still
   refused. The browser kept its lost copy of x for good and called the
   server's copy of the same version an equivocation. A server that really
   serves two contents of one version is still reported.
4. The request that makes the page's lost removal again is lost (review 1 N1).
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault.reseed import rejoin_server, reseed_server
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rekey_net_page import _rule, network  # noqa: F401  (fixture)
from tests.test_r13_restore_lost_key import Page, story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import (
    _grant, _key, _on_server, _pw, _reads, _resync, _restored, _revoke, _second_changes_the_team, _team,
)
from tests.test_review_web import _function, _run, _run_source, pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab


@pytest.mark.parametrize("dave", ["rejoins", "stays away"])
def test_a_removal_on_the_page_completes_while_a_member_has_not_rejoined(story, dave):  # noqa: F811
    team = story.team
    _wipe(team.db)
    reseed_server(team.laptop, team.url, PASSWORD)
    old_key = _key(team)
    story.admin.go()

    story.admin.remove("carol")
    state = _state(team.db)
    assert not state.members[team.ids["carol"]].active
    assert _key(team) != old_key and teamlog.may_seal(state, team.folder)
    _sync(team.laptop, team.url)
    later = team.laptop.create_entry(team.folder, "later", _pw("later"))
    _sync(team.laptop, team.url)
    assert _on_server(team, later)
    assert story.admin.go()["later"] == "later"
    if dave == "stays away":
        return

    member = team.vaults["dave"]
    assert rejoin_server(member, team.url, PASSWORD)["conflicts"] == []
    _sync(team.laptop, team.url)  # the admin's desktop seals him the new key
    _sync(member, team.url)
    assert (_reads(member, team.x), _reads(member, later)) == ("v1", "later")
    assert not team.vaults["carol"].opens_key(_key(team))


@pytest.mark.parametrize("reloaded", [False, True])
def test_who_only_the_page_removed_does_not_keep_the_key(story, reloaded):  # noqa: F811
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    first_key = _key(team)
    _grant(team, team.laptop, "eve", team.folder)  # the laptop never comes back
    eve = team.vaults["eve"]
    _sync(eve, team.url)
    assert eve.opens_key(first_key)
    page = story.admin
    page.go()
    page.remove("eve")
    page.go()
    _restored(team, backup)
    _second_changes_the_team(team)
    assert _key(team) == first_key
    if reloaded:  # the same browser, opened again
        page.tab = WebTab(team.url, team.tmp_path / "again.log", idb=page.tab.close())
        page.step("login", username="admin", password=PASSWORD, confirm=True)

    page.go()
    assert not _state(team.db).members[team.ids["eve"]].active
    key = _key(team)
    assert key != first_key and _on_server(team, key)
    for vault in (team.second, team.vaults["dave"]):
        _sync(vault, team.url)
    later = team.second.create_entry(team.folder, "later", _pw("later"))
    _sync(team.second, team.url)
    _resync(team, team.vaults["dave"])
    assert _reads(team.vaults["dave"], later) == "later"
    assert page.go()["later"] == "later"
    assert not eve.opens_key(key)
    # Once, not on every sync.
    page.go()
    assert _key(team) == key


@pytest.fixture
def waiting(server, tmp_path, monkeypatch):  # noqa: F811
    """Dave's browser took the restored server while the log was refused."""
    team = _team(server, tmp_path, monkeypatch)
    page = Page(team, "dave-page", "dave")
    backup = copy.deepcopy(team.db._storage)
    _grant(team, team.laptop, "eve", team.folder)
    team.laptop.update_entry(team.x, fields=_pw("v2-lost"))
    _sync(team.laptop, team.url)
    assert page.go() == {"x": "v2-lost"}
    _restored(team, backup)
    _second_changes_the_team(team)
    team.second.update_entry(team.x, fields=_pw("v2-new"))
    _sync(team.second, team.url)
    refused = page.tab.do("refresh", confirm=True)
    assert refused["view"].get("teamLogRefused")
    _resync(team, team.laptop)
    _sync(team.laptop, team.url)
    team.page = page
    yield team
    page.tab.close()


def test_a_browser_that_took_the_restored_server_shows_its_copy(waiting):
    page = waiting.page
    assert page.go() == {"x": "v2-new"}
    assert page.go() == {"x": "v2-new"}
    assert not [a for a in page.alerts if "EQUIVOCATION" in a]


def test_a_server_that_equivocates_afterwards_is_still_reported(waiting):
    """The held copy is the server's own again: two contents of one version."""
    team, page = waiting, waiting.page
    assert page.go() == {"x": "v2-new"}
    before = copy.deepcopy(team.db._storage)
    team.second.update_entry(team.x, fields=_pw("v3-a"))
    _sync(team.second, team.url)
    other = next(copy.deepcopy(o) for o in team.db._storage["vault_objects"] if o["id"] == team.x)
    _restored(team, before)
    _sync(team.laptop, team.url)
    team.laptop.update_entry(team.x, fields=_pw("v3-b"))
    _sync(team.laptop, team.url)
    assert page.go() == {"x": "v3-b"}
    # The next change it serves is the other version 3 of x.
    filler = team.laptop.create_entry(team.folder, "filler", _pw("filler"))
    _sync(team.laptop, team.url)
    rows = team.db._storage["vault_objects"]
    seq = next(o["commit_seq"] for o in rows if o["id"] == filler)
    rows[:] = [o for o in rows if o["id"] not in (team.x, filler)] + [{**other, "commit_seq": seq}]
    shown = page.go()
    assert shown["x"] == "v3-b"
    assert [a for a in page.alerts if "EQUIVOCATION" in a and team.x in a]


def test_a_refused_copy_without_a_restore_excuses_no_equivocation(story):  # noqa: F811
    """Nobody restored anything. Dave's page holds version 2 of c; the server
    serves it a copy of Carol's the log refuses, then another version 2."""
    team, laptop, carol = story.team, story.team.laptop, story.team.vaults["carol"]
    page = story.page("dave-page", "dave")

    def row() -> dict:
        return next(copy.deepcopy(o) for o in team.db._storage["vault_objects"] if o["id"] == team.c)

    def serve(other) -> None:  # as the server's next change, in the place of a new item
        filler = laptop.create_entry(team.folder, "filler", _pw("filler"))
        _sync(laptop, team.url)
        rows = team.db._storage["vault_objects"]
        seq = next(o["commit_seq"] for o in rows if o["id"] == filler)
        rows[:] = [o for o in rows if o["id"] not in (team.c, filler)] + [{**other, "commit_seq": seq}]
    first = row()
    carol.update_entry(team.c, fields=_pw("two"))
    _sync(carol, team.url)
    assert page.go()["c"] == "two"
    carol.update_entry(team.c, fields=_pw("three"))
    _sync(carol, team.url)
    third = row()
    rows = team.db._storage["vault_objects"]  # the laptop is shown the first one still, and seals it again
    rows[:] = [o for o in rows if o["id"] != team.c] + [{**first, "commit_seq": third["commit_seq"]}]
    _revoke(team, laptop, "carol")
    _sync(laptop, team.url)
    second = row()
    assert (second["version"], third["version"]) == (2, 3)
    serve(third)
    page.go()
    assert not page.alerts
    serve(second)
    assert "c" not in page.go()
    assert [a for a in page.alerts if "EQUIVOCATION" in a and team.c in a]


GATE = """(async () => {
  // Folder F: K0, K1, then K2. What the server serves, holds and this page opens.
  const run = async ({ live = ['K1'], held = [], opens = ['K1'], admin = true, trusted = true, refused = false,
                       stale = null, queued = [], access = {}, notes = [], superseded = [], made = [] } = {}) => {
    const asked = [], built = [];
    state.keysMadeOverLost = new Set(made);
    state.syncObjects = Object.fromEntries(live.map(id => [id, { id, object_type: 'dek', is_deleted: 0 }]));
    state.deks = Object.fromEntries(opens.map(id => [id, 'key']));
    state.supersededDeks = Object.fromEntries(superseded.map(id => [id, 'key']));
    state.teamLog = { team: { folders: { F: [['K0', 'a'], ['K1', 'a'], ['K2', 'a']] }, access: { F: access },
      members: { bob: { active: true } }, stale: stale ? { F: stale } : {} } };
    pendingWebRevocations = async () => queued;
    globalThis.SezamTeamLog = {
      currentKey: (team, folder) => team.folders[folder]?.at(-1)[0] ?? null,
      isStale: () => Boolean(stale), isAdmin: (_team, id) => id === 'admin',
    };
    webIsAdmin = () => admin;
    webTeamLogTrusted = () => trusted;
    webRekeysTheServerLost = async bodies => {
      const ids = bodies.map(b => b.data.dek_id);
      asked.push(...ids);
      return new Set(ids.filter(id => !held.includes(id)));
    };
    loadWebTeamLedger = async () => ({ lostRekeys: notes });
    webLostKeyRekey = (folder, from) => ({ folder, from, over: true });
    buildWebRekeyBatch = async (whom, _s, rekey) => { built.push({ ...rekey, whom }); return { objects: [{ id: 'K3' }] }; };
    assertSyncUnitFits = () => {};
    pushWebRekeyBatch = async () => { if (refused) throw new Error('refused'); };
    const again = await rekeyWebOverLostKeys({});
    return [again, built.map(b => `${b.over ? 'over ' : ''}${b.from}${b.whom ? ` without ${b.whom}` : ''}`).join(), asked.join(),
            state.keysMadeOverLost.has('K3')];
  };
  const both = { live: ['K1', 'K2'], opens: ['K1', 'K2'] };
  const note = (key, ...users) => ({ notes: [{ folder: 'F', key, users }] });
  return {
    lost: await run(),
    'an earlier key is there too': await run({ live: ['K0', 'K1'], opens: ['K0', 'K1'] }),
    'a later key opened is not there': await run({ live: ['K0'], opens: ['K0', 'K1'] }),
    'opened as an earlier key': await run({ opens: [], superseded: ['K1'] }),
    'opens no key there': await run({ opens: [] }),
    'the server holds it': await run({ held: ['K2'] }),
    'served': await run(both),
    'a member': await run({ admin: false }),
    'a log not trusted': await run({ trusted: false }),
    'made here just now': await run({ made: ['K2'] }),
    'the server refuses it': await run({ refused: true }),
    'noted, who has no access any more': await run({ ...both, ...note('K2', 'eve') }),
    'noted, who has access': await run({ ...both, ...note('K2', 'eve'), access: { eve: 'write' } }),
    'noted, an admin': await run({ ...both, ...note('K2', 'admin') }),
    'noted, the folder waits': await run({ ...both, ...note('K2'), stale: { bob: 1 } }),
    'waits after a lowering': await run({ ...both, stale: { bob: 1 } }),
    'waits after a removal': await run({ ...both, stale: { bob: 1, carol: 1 } }),
    'waits, a removal queued here': await run({ ...both, stale: { bob: 1 }, queued: ['dave'] }),
    'noted, on another key by now': await run({ ...both, ...note('K1', 'eve') }),
    'noted, a key not opened': await run({ ...both, opens: ['K1'], ...note('K2', 'eve') }),
  };
})()"""


def test_when_the_page_makes_the_next_key():
    out = _run_source(_function("rekeyWebOverLostKeys"), GATE)
    made = {name: got[:2] for name, got in out.items() if got[0]}
    assert made == {
        "lost": [True, "over K1"], "opened as an earlier key": [True, "over K1"],
        "an earlier key is there too": [True, "over K1"], "a later key opened is not there": [True, "over K0"],
        "noted, who has no access any more": [True, "K2"], "noted, the folder waits": [True, "K2"],
        "waits after a lowering": [True, "K2"], "waits after a removal": [True, "K2 without carol"],
    }
    assert out["lost"][3] and not out["the server refuses it"][3]
    assert out["the server refuses it"][1] == "over K1"  # tried, and again on the next sync
    assert {name for name, got in out.items() if got[1]} == {*made, "the server refuses it"}
    # The server is asked only about a current key it does not serve.
    assert not [name for name, got in out.items() if got[2] and name in (
        "served", "a member", "a log not trusted", "made here just now")]


def test_whose_envelopes_leave_the_batch():
    out = _run_source(_function("webAccountsTheServerLacks"), """(() => {
      const objects = [{ id: 'k', object_type: 'dek' }, { id: 'e1', object_type: 'envelope', target_user_id: 'dave' },
                       { id: 'e2', object_type: 'envelope', target_user_id: 'bob' }];
      const absent = id => ({ id, error: 'unknown target user' });
      const of = (...conflicts) => [...webAccountsTheServerLacks(objects, { detail: { conflicts } })];
      return [of(absent('e1')), of(absent('e1'), { id: 'e2', error: 'conflict' }), of(absent('e1'), absent('k')), of(),
              [...webAccountsTheServerLacks(objects, new Error('network'))]];
    })()""")
    assert out == [["dave"], [], [], [], []]


@pytest.mark.parametrize("removed", [True, False])
def test_what_the_page_seals_over_a_lost_key(removed):
    """The view the re-key over K2 is built on (webLostKeyRekey): the refused
    copies it takes, and what it seals again of each key. (``removed``: else
    the log shows no removal the re-key was made for.)"""
    out = _run_source(_function("webLostKeyRekey"), f"const REMOVED = {json.dumps(removed)};" + """(() => {
      const bodies = [
        { type: 'genesis', data: {} }, { type: 'folder.key', data: { folder: 'F', dek_id: 'K1', prev_dek_id: null } },
        { type: 'access.set', data: { folder: 'F', user_id: 'dave' } },
        { type: 'member.remove', data: { user_id: 'carol' } }, { type: 'member.remove', data: { user_id: 'gone' } },
        { type: 'folder.key', data: { folder: 'E', dek_id: 'E2', prev_dek_id: 'E1' } },  // of the same removal
        { type: 'folder.key', data: { folder: 'F', dek_id: 'K2', prev_dek_id: 'K1' } }];
      const at = upTo => ({ upTo, stale: REMOVED && upTo > 3 && upTo < 7, key: upTo < 7 ? 'K1' : 'K2' });
      globalThis.SezamTeamLog = {
        parseBody: body => body, replay: records => at(records.length), applyRecord: team => at(team.upTo + 1),
        isStale: (team, folder) => folder === 'F' && team.stale, currentKey: team => team.key,
        mayWrite: (_team, _folder, signer) => signer !== 'carol',  // eve may by now
      };
      state.teamLog = { records: bodies.map(body => ({ body })), team: { upTo: bodies.length } };
      state.userId = 'admin';
      const copy = (id, signer, key = 'K1', client_signature = `${id}-${signer}`) =>
        [id, { id, object_type: 'entry', signer, key, client_signature }];
      encryptedPayloadDekId = obj => obj.key;
      const told = [];
      writesNotToSeal = (objects, _me, log, held) => {  // by the log F still took writes under, against what is held
        told.push(log.team.upTo, log.records.length, held === state.syncObjects);
        return new Set(Object.values(objects).filter(o => o.signer === 'eve').map(o => o.id));
      };
      state.syncObjects = Object.fromEntries([copy('held', 'carol'), copy('edited', 'carol', 'K1', 'before'),
        copy('forged', 'eve', 'K1', 'before')]);
      state.refusedCopies = Object.fromEntries([copy('held', 'carol'), copy('edited', 'carol'), copy('unseen', 'dave'),
        copy('planted', 'carol'), copy('forged', 'eve'), copy('misplaced', 'dave'), copy('older', 'dave', 'K0')]
        .map(([id, c]) => [id, { copy: c, byTeamLog: id !== 'misplaced' }]));
      const lost = webLostKeyRekey('F', 'K1', {}), { view } = lost;
      return { told, view: [lost.folder, lost.from], refused: Object.keys(view.refusedCopies).sort(),
               taken: Object.keys(view.syncObjects).sort(), edited: view.syncObjects.edited.client_signature,
               notToSeal: [...lost.notToSeal].sort(), session: Object.keys(state.refusedCopies).length };
    })()""")
    cut = 3 if removed else 6
    assert out == {
        "told": [cut, cut, True, cut, cut, True], "view": ["F", "K1"],
        "taken": ["edited", "forged", "held", "unseen"], "edited": "before",
        "refused": ["edited", "forged", "held", "misplaced", "older", "planted"],  # Carol's: webHeldOfWritersOut
        "notToSeal": ["forged"], "session": 7,
    }


def test_what_the_page_brings_back_of_writers_who_are_out():
    """The copies held below, over the server's copy of each; over a deletion
    only when the server lacks a key of the folder from its own on (K1, or K2);
    so over a whole copy below another team folder (int10-d)."""
    out = _run_source(_function("webHeldOfWritersOut"), """(() => {
      globalThis.SezamTeamLog = { currentKey: () => 'K3', mayWrite: (_team, _folder, signer) => signer === 'dave' };
      state.teamLog = { team: { dekIndex: { K1: ['F', 1], K3: ['F', 3] },
        folders: { F: [['K0', 'admin'], ['K1', 'admin'], ['K2', 'admin'], ['K3', 'admin']] } } };
      encryptedPayloadDekId = obj => obj.key;
      const copies = { 'removed': ['carol', 'K1'], 'may write': ['dave', 'K1'], 'the current key': ['carol', 'K3'],
        'no team key': ['carol', 'P'], 'not held': ['carol', 'K1'], 'deleted here': ['carol', 'K1'],
        'changed here': ['carol', 'K1'], 'deleted there': ['carol', 'K1'], 'in G': ['carol', 'K1'],
        'broken in G': ['carol', 'K1'], 'in F': ['carol', 'K1'] };
      webTeamFolderAbove = (_objects, _team, id) => id;
      webOpensWhole = copy => !copy.id.startsWith('broken');
      state.refusedCopies = Object.fromEntries(Object.entries(copies)
        .map(([id, [signer, key]]) => [id, { copy: { id, signer, key, is_deleted: id === 'deleted there' ? 1 : 0,
                                                 parent_ref: / in (.)$/.exec(` ${id}`)?.[1] ?? null },
                                         byTeamLog: true }]));
      state.syncObjects = Object.fromEntries(Object.keys(copies).filter(id => id !== 'not held')
        .map(id => [id, { id, held: true, is_deleted: id === 'deleted here' ? 1 : 0 }]));
      state.outbox = { 'changed here': {} };
      const as = (admin, ...served) => {
        webIsAdmin = () => admin;
        Object.assign(state.syncObjects, Object.fromEntries(served.map(key => [key, {}])));
        return webHeldOfWritersOut().map(({ id, held }) => [id, held]);
      };
      return [as(false), as(true, 'K1', 'K3'), as(true, 'K2')];
    })()""")
    always = [["broken in G", True], ["in F", True]]
    assert out == [[], [["removed", True], ["deleted there", True], ["in G", True], *always],
                   [["removed", True], *always]]


def test_a_copy_that_waits_in_the_queue_too_goes_once():
    held = """
        const send = sendItemsAfterTheirKeys;
        globalThis.sendItemsAfterTheirKeys = s => send(s, ['I', 'J'].map(id =>
            ({ id, object_type: 'entry', version: 3, payload: 'held' })));
        state.refusedCopies.J = { copy: { ...NOW, version: 7, payload_hash: 'h7' } };
    """
    out = _rule("entry", {"version": 4, "payload_hash": "h4"}, True, "sealed", held)
    assert out["sent"] == [[5, 4, "h4"], [8, 7, "h7"]]


def test_the_pin_kept_from_before_a_takeover_ends_with_the_session_or_the_pin():
    from tests.test_review13_forget_pin_web import _run as _forget_run

    out = _run(["setAsideWebCopiesForServerState", "resetSession"], """(() => {
      Object.assign(globalThis, { _jwtRefreshTimer: null, _openPasswordDialog: null, clearSensitiveDom() {} });
      document = { getElementById: () => null };
      state.syncCheckpoint = { team_log: 'pin' };
      setAsideWebCopiesForServerState();
      state.syncCheckpoint = null;
      setAsideWebCopiesForServerState();  // the restored server asked about once more
      const kept = state.pinBeforeTakeover;
      resetSession();
      return [kept, state.pinBeforeTakeover];
    })()""")
    assert out == ["pin", None]
    assert _forget_run("""
        state.pinBeforeTakeover = state.syncCheckpoint.team_log;
        await pull();
        await forget(want.slice(0, 16));
        return [state.pinBeforeTakeover];
    """) == [None]


@pytest.mark.parametrize("fate", ["before", "after"])
@pytest.mark.parametrize("reloaded", [False, True])
def test_a_lost_request_undoes_no_removal(story, network, fate, reloaded):  # noqa: F811
    """After the restore the page makes its removal of Eve again. That request
    (or its reply) is lost: on 1416392 the next pull had no pin, followed the
    server's log as new, and Eve was a member with F's key again."""
    team = story.team
    lost = []

    def hook(method, path, body):
        if lost == ["armed"] and method == "POST" and path == "/api/team-log":
            lost.append("done")
            return fate
        return None
    backup = copy.deepcopy(team.db._storage)
    first_key = _key(team)
    _grant(team, team.laptop, "eve", team.folder)
    eve = team.vaults["eve"]
    _sync(eve, team.url)
    page = Page(SimpleNamespace(url=network(team.url, hook), tmp_path=team.tmp_path, ids=team.ids), "way")
    try:
        page.go()
        page.remove("eve")
        page.go()
        _restored(team, backup)
        _second_changes_the_team(team)
        lost.append("armed")
        page.tab.do("refresh", confirm=True)
        assert lost == ["armed", "done"]
        if reloaded:
            page.tab = WebTab(page.team.url, team.tmp_path / "again.log", idb=page.tab.close())
            page.step("login", username="admin", password=PASSWORD, confirm=True)
        page.go()
        assert not _state(team.db).members[team.ids["eve"]].active
        assert _key(team) != first_key and _on_server(team, _key(team)) and not eve.opens_key(_key(team))
        assert {"x": "v1", "c": "of Carol", "y": "of Dave"}.items() <= page.go().items()
    finally:
        page.tab.kill()


def test_whose_lost_re_keys_the_page_notes():
    """F1 is back on K1, which this account replaced after Bob got F1; F2 was
    settled on the server's side; F3's re-key is another admin's."""
    out = _run_source(_function("noteWebLostRekeys"), """(async () => {
      const key = (folder, prev, dek, author = 'admin') =>
        ({ body: { type: 'folder.key', author, data: { folder, prev_dek_id: prev, dek_id: dek } } });
      const access = (folder, user_id, author = 'admin') =>
        ({ body: { type: 'access.set', author, data: { folder, user_id, level: 'write' } } });
      const current = { F1: 'K1', F2: 'K9', F3: 'K5' };
      globalThis.SezamTeamLog = { parseBody: body => body, currentKey: (_team, folder) => current[folder] };
      state.userId = 'admin';
      let saved = null;
      loadWebTeamLedger = async () => ({ lostRekeys: [] });
      saveWebTeamLedger = async ledger => { saved = ledger.lostRekeys; };
      await noteWebLostRekeys([access('F1', 'bob'), access('F2', 'eve'), key('F1', 'K1', 'K2'), key('F2', 'K3', 'K4'),
                               access('F1', 'carl', 'other'), key('F3', 'K5', 'K6', 'other')], {}, {});
      const noted = saved;
      saved = null;
      await noteWebLostRekeys([access('F1', 'bob')], {}, {});
      return { noted, nothing: saved };
    })()""")
    assert out == {"noted": [{"folder": "F1", "key": "K1", "users": ["bob"]}], "nothing": None}
