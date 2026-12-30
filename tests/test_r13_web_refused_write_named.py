"""R3/R4 on the web (plan WP8; R13 d11-saq3, tldk3): a write the team log refused is named and sealed again.

d11-saq3: the page signed in while the server had no team log, so it chose a
team folder's key without the log (its first generation). The log came back
with the folder re-keyed; the page's new folder went out under the old
generation and the server refused the atomic batch (409, 'sealed with an old
key generation'). The page showed "[object Object]" (the answer after a
refreshed token was read raw) or "Atomic batch conflict", and every Retry
sent the same ciphertext again, refused again, for good.

Now a refusal in `conflicts[]` is a named pending state (its `code` or the
log's `error`), never a raw object; the save pulls the log the server serves
and seals the write again under the key the shared core names
(reseal_target), then sends it once more; and a ciphertext the server
refused is not sent again against the same log by that push. The next Retry
asks the server again (package 3.2: the page keeps no memory of refused
sends). A server that lost its log (team_log_required) is a named wait
(tldk3); Retry sends its write again (review 1 of WP8, B1).
"""

from __future__ import annotations

import json

from sezam import cli
from sezam.vault import revocation
from tests import test_review_web as web
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_review_web import _function, pytestmark  # noqa: F401
from tests.test_team_log_desktop import _forget_server_cache, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_web_push_limits import PUSH, SEND, _run
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.test_web_recover_errors import _api_fetch_source
from tests.web_tab import WebTab

# The server's 409 for an atomic batch: detail {message, conflicts}.
STUBS = """
globalThis.posts = [];
globalThis.t = (key, values) => values ? `${key} ${JSON.stringify(values)}` : key;
globalThis.ensureSodium = async () => ({});
globalThis.saveWebDirtyState = async () => {};
globalThis.renderWebSyncConflicts = () => {};
globalThis.alert = () => {};
globalThis.state.outbox = {};
globalThis.state.syncConflicts = {};
globalThis.state.teamLog = { team: { headHash: 'H1' } };
let refusal = null;
globalThis.apiFetch = async (path, opts) => {
    posts.push(opts.body.objects.map(o => o.payload));
    if (refusal) {
        const err = new Error('Atomic batch conflict');
        err.status = 409; err.code = 'atomic_batch_conflict';
        err.detail = { message: 'Atomic batch conflict', conflicts: opts.body.objects.map(o => ({ id: o.id, ...refusal })) };
        throw err;
    }
    return { accepted: opts.body.objects.map(o => ({ id: o.id })), conflicts: [] };
};
const obj = (id, payload) => ({ id, version: 1, payload, payload_hash: `h-${payload}` });
async function attempt(fn) {
    try { await fn(); return null; } catch (err) { return err.message; }
}
""" + PUSH


def test_a_write_the_server_refused_for_a_lost_team_log_is_a_named_wait():
    """tldk3, plan WP8 team_log_required_is_a_wait; mutant WB2."""
    result = _run(SEND, STUBS + """
        refusal = { error: 'conflict', code: 'team_log_required' };
        const err = await attempt(() => push(obj('F1', 'c2VhbGVk')));
        return { err, queued: Object.keys(state.outbox), named: state.webPendingWrites?.F1 || null };
    """)
    assert result["err"] == "sync.pending.waits_for_team_log"
    assert result["queued"] == ["F1"]
    assert result["named"] == {"state": "waits_for_team_log", "reason": "conflict", "version": None}


def test_one_push_sends_a_refused_ciphertext_once_against_the_same_log():
    """R3: refused, the same ciphertext waits, named, for the rest of this
    push: its rounds send it again only when the log moved on or the write was
    sealed again; the next Retry asks the server again. An item in a folder
    that is on the server is no other case (review B3-1 of WP8). Mutant WB3."""
    result = _run(SEND, STUBS + """
        const out = {};
        for (const [name, extra] of [['alone', {}], ['in_folder', { parent_ref: 'FOLDER_ON_SERVER' }]]) {
            state.outbox = {};
            state.teamLog = { team: { headHash: 'H1' } };
            const item = { ...obj('F1', 'b2xk'), ...extra };
            const said = async run => { posts.length = 0; return [await attempt(run), posts.length]; };
            refusal = { error: 'sealed with an old key generation' };
            pulled = () => {};
            const same_log = await said(() => push(item));
            pulled = () => { state.teamLog = { team: { headHash: 'H2' } }; };
            const log_moved_on = await said(() => sendWebUnsent(['F1']));
            pulled = () => { state.outbox.F1 = { ...state.outbox.F1, payload: 'bmV3', payload_hash: 'h-new' }; };
            const sealed_again = await said(() => sendWebUnsent(['F1']));
            refusal = null;
            pulled = () => {};
            out[name] = { same_log, log_moved_on, sealed_again, next: await said(() => sendWebUnsent()),
                          queued: Object.keys(state.outbox) };
        }
        return out;
    """)
    reason = json.dumps({"id": "F1", "reason": "sealed with an old key generation"}, separators=(",", ":"))
    named = f"sync.pending.sealed_with_old_generation {reason}"
    for case in ("alone", "in_folder"):
        assert result[case] == {"same_log": [named, 1], "log_moved_on": [named, 2], "sealed_again": [named, 2],
                                "next": [None, 1], "queued": ["F1"]}, (case, result)


def test_the_answer_after_a_refreshed_token_names_the_conflict(monkeypatch):
    """d11-saq3: the push's token was revoked, the refresh worked, and the
    repeated push's 409 was read raw: '[object Object]'."""
    monkeypatch.setattr(web, "_function", lambda name: _api_fetch_source() if name == "apiFetch" else _function(name))
    result = web._run(["apiFetch"], """
    (async () => {
      API_BASE = '';
      t = key => key;
      state.token = 'T';
      let calls = 0;
      refreshJWT = async () => true;
      fetch = async () => (calls++ === 0
        ? { ok: false, status: 401, statusText: 'Unauthorized', headers: { get: () => null },
            json: async () => ({ detail: 'Token revoked', code: 'token_revoked' }) }
        : { ok: false, status: 409, statusText: 'Conflict', headers: { get: () => null },
            json: async () => ({ code: 'atomic_batch_conflict', detail: {
              message: 'Atomic batch conflict',
              conflicts: [{ id: 'F1', error: 'sealed with an old key generation', code: null }] } }) });
      try { await apiFetch('/api/sync', { method: 'POST', body: { objects: [] } }); }
      catch (err) { return { message: err.message, status: err.status, code: err.code, refused: err.detail?.conflicts?.length ?? null }; }
      return null;
    })()
    """, state={})
    assert result == {"message": "Atomic batch conflict", "status": 409, "code": "atomic_batch_conflict", "refused": 1}


def test_a_save_under_an_old_key_generation_is_sealed_again_and_lands(server, tmp_path):  # noqa: F811
    """d11-saq3 shape: the page signed in before the team log existed and
    chose the folder's first key; the log was founded and the folder
    re-keyed meanwhile. Plan WP8 retry_reseals_old_generation; mutant WB2."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        member = _member(url, tmp_path, laptop, desk)
        revocation.grant_member(laptop, desk, member, team, "read", confirm_fingerprint=lambda _fp: True)
        first = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))[0]
        desk.pull()
        assert revocation.revoke_member(laptop, desk, member) == 1
        current = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))[0]
        assert current != first

        saved = tab.do("save_object", mode="folder", name="Sub", parent=team)
        posts = [c for c in saved["calls"] if c["method"] == "POST" and c.get("path") == "/api/sync"]
        # The first send is refused for its key's generation, by name.
        assert posts and posts[0]["status"] == 409, saved["calls"]
        assert [r["error"] for r in posts[0]["refused"]] == ["sealed with an old key generation"]
        assert saved["error"] is None, saved["error"]
        assert not saved["view"]["dirty"], saved["view"]
        assert len(posts) == 2 and posts[1]["status"] == 200, posts
    finally:
        tab.kill()
    sub = next(o for o in db._storage["vault_objects"] if o["object_type"] == "node" and o["parent_ref"] == team)
    payload = bytes(sub["payload"])
    assert payload[3:29].decode() == current, "the folder went out under the old generation"
    desk.pull()
    assert [n["name"] for n in laptop.list_nodes(team)] == ["Sub"]
    laptop.lock()


def test_a_write_refused_while_its_folder_was_queued_goes_again_once_the_folder_arrived():
    """R13 sa2 (tests/test_r13_web_item_in_queued_folder.py): an item in a
    folder still queued here is refused by the team log's rule ('sealed with
    another folder's team key': the server does not know the folder yet).
    Once the folder is there, the same push sends the same ciphertext again.
    Mutant WB25."""
    result = _run(SEND, STUBS + """
        state.outbox.SUB = { ...obj('SUB', 'Zm9sZGVy'), object_type: 'node', parent_ref: 'TEAM' };
        globalThis.webOutgoing = async row => row;
        globalThis.assertTeamLogAllowsWrite = () => {};
        const item = { ...obj('E1', 'aXRlbQ=='), parent_ref: 'SUB' };
        refusal = { error: "sealed with another folder's team key" };
        pulled = () => {  // the folder arrived
            if (posts.some(([payload]) => payload === 'Zm9sZGVy')) delete state.outbox.SUB;
            refusal = null;
        };
        globalThis.webPushOrder = objects => objects;
        const post = globalThis.apiFetch;
        globalThis.apiFetch = async (path, opts) => {
            const kept = refusal;
            if (opts.body.objects[0].id === 'SUB') refusal = null;
            try { return await post(path, opts); } finally { refusal = kept; }
        };
        const err = await attempt(() => push(item));
        return { err, posts, queued: Object.keys(state.outbox) };
    """)
    assert result["err"] is None, result
    assert result["posts"] == [["Zm9sZGVy"], ["aXRlbQ=="], ["aXRlbQ=="]], result
    assert result["queued"] == ["E1"]  # until a pull brings it back


def test_a_write_held_back_for_a_lost_team_log_is_sent_again_by_retry():
    """Review 1 of WP8 (B1): a write the server held back because it lost its
    team log (team_log_required) was not refused for its ciphertext; it is
    sent again as it is (a device puts the same log back, the same head);
    mutant WB7."""
    result = _run(SEND, STUBS + """
        refusal = { error: 'conflict', code: 'team_log_required' };
        const first = await attempt(() => push(obj('F1', 'c2VhbGVk')));
        refusal = null;  // the log is back, at the same head
        const again = await attempt(() => sendWebUnsent());
        return { first, again, posts, queued: Object.keys(state.outbox) };
    """)
    assert result["first"] == "sync.pending.waits_for_team_log"
    assert result["again"] is None, result["again"]
    assert result["posts"] == [["c2VhbGVk"], ["c2VhbGVk"]], "the held-back write was never sent again"
    assert result["queued"] == ["F1"]


def test_the_page_retries_a_held_back_team_write_once_the_log_is_back(team, server, tmp_path):  # noqa: F811
    """B1 through the page and the real server, in one session: the server
    loses its team log, a team write waits (named), a device puts the log
    back and the first Retry lands the write (the parent landed it; the
    first version of WP8 answered every Retry with the wait, POSTing
    nothing)."""
    url, db = server
    _, _admin, client, bob, _ = team
    _found_with_bob(client, bob)
    client.pull()
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved_log = list(db._storage["team_log"])
        db._storage["team_log"] = []
        _forget_server_cache()
        saved = tab.do("save_object", mode="folder", name="NewF", parent="ROOT")
        assert saved["error"] == "sync.pending.waits_for_team_log", saved["error"]
        assert saved["view"]["dirty"], saved["view"]
        # A device puts the log back: the same records, the same head.
        client.pull()
        client.push()
        if not db._storage["team_log"]:
            db._storage["team_log"] = saved_log
            _forget_server_cache()
        assert len(db._storage["team_log"]) == len(saved_log)
        retried = tab.do("retry")
        posts = [c for c in retried["calls"] if c["method"] == "POST" and c.get("path") == "/api/sync"]
        assert retried["error"] is None, retried["error"]
        assert posts and all(c["status"] == 200 for c in posts), posts
        assert not retried["view"]["dirty"], retried["view"]
    finally:
        tab.kill()
