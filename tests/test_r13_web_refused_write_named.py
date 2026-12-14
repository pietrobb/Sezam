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
refused is not sent again against the same log. A server that lost its log
(team_log_required) is a named wait (tldk3); its write was not refused for
its ciphertext, so Retry sends it again (review 1 of WP8, B1).
"""

from __future__ import annotations

import json

from sezam import cli
from sezam.vault import revocation
from tests import test_review_web as web
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_review_web import _function, pytestmark  # noqa: F401
from tests.test_team_log_desktop import _forget_server_cache, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_web_push_limits import _run
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.test_web_recover_errors import _api_fetch_source
from tests.web_tab import WebTab

PUSH = [
    "assertNotStackedOnConflict", "assertTeamLogAllowsWrite", "webWriteState", "syncPayloadBytes",
    "assertSyncObjectFits", "pushEncryptedVaultObject", "pushEncryptedVaultObjectLocked", "webSendsWith",
    "renumberedAboveBase", "webBase", "withWebBase", "isSameSyncVersion",
]

# The server's 409 for an atomic batch: detail {message, conflicts}.
STUBS = """
globalThis.posts = [];
globalThis.t = (key, values) => values ? `${key} ${JSON.stringify(values)}` : key;
globalThis.ensureSodium = async () => ({});
globalThis.saveWebDirtyState = async () => {};
globalThis.renderWebSyncConflicts = () => {};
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
const obj = (id, payload) => ({ id, version: 1, payload });
async function attempt(fn) {
    try { await fn(); return null; } catch (err) { return { message: err.message, pending: err.pendingState || null }; }
}
"""


def test_a_write_the_server_refused_for_a_lost_team_log_is_a_named_wait():
    """tldk3, plan WP8 team_log_required_is_a_wait; mutant WB2."""
    result = _run(PUSH, STUBS + """
        refusal = { error: 'conflict', code: 'team_log_required' };
        const err = await attempt(() => pushEncryptedVaultObject(obj('F1', 'c2VhbGVk')));
        return { err, queued: Object.keys(state.outbox), named: state.webPendingWrites?.F1 || null };
    """)
    assert result["err"] == {"message": "sync.pending.waits_for_team_log", "pending": "waits_for_team_log"}
    assert result["queued"] == ["F1"]
    assert result["named"] == {"state": "waits_for_team_log", "reason": "conflict"}


def test_a_refused_ciphertext_is_not_sent_again_against_the_same_log():
    """R3: the same refused ciphertext waits, named, until the log moves on or
    the write is sealed again; mutant WB3."""
    result = _run(PUSH, STUBS + """
        refusal = { error: 'sealed with an old key generation' };
        const first = await attempt(() => pushEncryptedVaultObject(obj('F1', 'b2xk')));
        refusal = null;
        const again = await attempt(() => pushEncryptedVaultObject(obj('F1', 'b2xk')));
        const sentAgain = posts.length;
        const resealed = await attempt(() => pushEncryptedVaultObject(obj('F1', 'bmV3')));
        return { first, again, sentAgain, resealed, posts, queued: Object.keys(state.outbox) };
    """)
    reason = json.dumps({"id": "F1", "reason": "sealed with an old key generation"}, separators=(",", ":"))
    assert result["first"] == {"message": f"sync.pending.sealed_with_old_generation {reason}",
                               "pending": "sealed_with_old_generation"}
    assert result["again"] == result["first"]
    assert result["sentAgain"] == 1, "the refused ciphertext went out again"
    assert result["resealed"] is None and result["posts"] == [["b2xk"], ["bmV3"]]
    assert result["queued"] == []


def test_a_refused_item_whose_folder_is_on_the_server_is_not_sent_again_against_the_same_log():
    """R3 for an item with a parent (review B3-1 of WP8, B2): its folder is on
    the server, not queued here, so the refusal was the log's, not the
    queue's; the same ciphertext waits, named, as one with no parent does.
    Mutant WB30 (every parent counted as queued at the refusal: R3 off for
    almost every item)."""
    result = _run(PUSH, STUBS + """
        const item = { ...obj('E1', 'b2xk'), parent_ref: 'FOLDER_ON_SERVER' };
        refusal = { error: 'sealed with an old key generation' };
        const first = await attempt(() => pushEncryptedVaultObject(item));
        refusal = null;
        const again = await attempt(() => pushEncryptedVaultObject(item));
        const sentAgain = posts.length;
        const resealed = await attempt(() => pushEncryptedVaultObject({ ...item, payload: 'bmV3' }));
        return { first: first && first.pending, again, sentAgain, resealed, posts, queued: Object.keys(state.outbox) };
    """)
    assert result["first"] == "sealed_with_old_generation"
    assert result["again"] and result["again"]["pending"] == "sealed_with_old_generation", result["again"]
    assert result["sentAgain"] == 1, "the refused ciphertext went out again"
    assert result["resealed"] is None and result["posts"] == [["b2xk"], ["bmV3"]]
    assert result["queued"] == []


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


def test_a_write_refused_while_its_folder_was_queued_goes_again_once_the_folder_went_out():
    """R13 sa2 (tests/test_r13_web_item_in_queued_folder.py): an item in a
    folder still queued here is refused by the team log's rule ('sealed with
    another folder's team key': the server does not know the folder yet).
    Once the folder has gone out, the same ciphertext is sent again; while it
    is still queued, it is not. Mutant WB25."""
    result = _run(PUSH, STUBS + """
        state.outbox.SUB = { ...obj('SUB', 'Zm9sZGVy'), parent_ref: 'TEAM' };
        const item = { ...obj('E1', 'aXRlbQ=='), parent_ref: 'SUB' };
        refusal = { error: "sealed with another folder's team key" };
        const first = await attempt(() => pushEncryptedVaultObject(item));
        refusal = null;
        const waiting = await attempt(() => pushEncryptedVaultObject(item));
        const whileQueued = posts.length;
        await pushEncryptedVaultObject(state.outbox.SUB);  // the folder goes out
        const again = await attempt(() => pushEncryptedVaultObject(item));
        return { first: first && first.pending, waiting: waiting && waiting.pending, whileQueued, again,
                 posts, queued: Object.keys(state.outbox) };
    """)
    assert result["first"] == "refused_by_team_log" and result["waiting"] == "refused_by_team_log"
    assert result["whileQueued"] == 1, "sent again while its folder is still queued"
    assert result["again"] is None, result["again"]
    assert result["posts"] == [["aXRlbQ=="], ["Zm9sZGVy"], ["aXRlbQ=="]]
    assert result["queued"] == []


def test_a_write_held_back_for_a_lost_team_log_is_sent_again_by_retry():
    """Review 1 of WP8 (B1): a write the server held back because it lost its
    team log (team_log_required) was not refused for its ciphertext; it is
    sent again as it is (a device puts the same log back, the same head);
    mutant WB7."""
    result = _run(PUSH, STUBS + """
        refusal = { error: 'conflict', code: 'team_log_required' };
        const first = await attempt(() => pushEncryptedVaultObject(obj('F1', 'c2VhbGVk')));
        refusal = null;  // the log is back, at the same head
        const again = await attempt(() => pushEncryptedVaultObject(obj('F1', 'c2VhbGVk')));
        return { first: first && first.pending, again, posts, queued: Object.keys(state.outbox) };
    """)
    assert result["first"] == "waits_for_team_log"
    assert result["again"] is None, result["again"]
    assert result["posts"] == [["c2VhbGVk"], ["c2VhbGVk"]], "the held-back write was never sent again"
    assert result["queued"] == []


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
