"""web-p7: the rules of the two ways out, each guard with its case (the page's own functions).

tests/test_r13_web_refused_copies_apart.py runs the page against the real
server. Here:

* Keep my changes puts back, above a change, only a folder whose copy on the
  server the team log refused (state.refusedCopies, byTeamLog), as this page
  took it, one version above that copy and on its (version, hash), and only
  where the core's write rule lets this account write it; a copy refused for
  another reason (held for a folder that has not come, one a pull may still
  take) or one with no hash to build on is left as it is;
* Retry offers the two ways out of a queued change the write rule still
  refuses after its last pull, beside the copy the page took,
  unless another device's re-key ends the refusal ('folder waits for a
  re-key', 'sealed with an old key generation'), or the page took no copy.
"""

from __future__ import annotations

from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_push_limits import SEND, STUBS, _run

RESTORE = r"""
globalThis.WEB_MAX_OBJECT_VERSION = 2147483647;
globalThis.openWebCopyOrNull = (obj) => (obj.payload === 'unopened' ? null : { name: 'Sub' });
globalThis.sealingDekId = (obj) => 'FIN_KEY';
globalThis.resolveWriteDekId = (parent, existing) => (parent === 'FIN' ? 'FIN_KEY' : null);
globalThis.sealVaultObject = async (obj) => ({ ...obj, payload: `sealed-${obj.dekId}-${obj.version}` });
let takes = true;
globalThis.webWriteRuleTakes = (obj) => takes;
const setUp = (refused, taken = {}) => {
    state.deks = { FIN_KEY: 1 };
    state.outbox = {};
    state.outboxSent = {};
    state.syncObjects = {
        FIN: { id: 'FIN', object_type: 'node', parent_ref: null, version: 1, payload: 'f' },
        SUB: { id: 'SUB', object_type: 'node', parent_ref: 'FIN', version: 1, payload: 's', ...taken },
        X: { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 1, payload: 'x' },
    };
    state.refusedCopies = { SUB: refused };
};
const carol = { id: 'SUB', object_type: 'node', parent_ref: 'OPS', version: 2, payload_hash: 'a'.repeat(64) };
const change = { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 3 };
const run = async () => {
    const n = await restoreRefusedFoldersAbove(change, {});
    return { n, queued: state.outbox.SUB || null };
};
"""


def test_keep_puts_back_only_a_folder_the_log_refused_and_the_rule_lets_it_write():
    result = _run(
        ["restoreRefusedFoldersAbove"],
        STUBS + RESTORE + """
        const out = {};
        setUp({ copy: carol, byTeamLog: true });
        out.refused = await run();
        setUp({ copy: carol, byTeamLog: true });
        takes = false;
        out.rule = await run();
        takes = true;
        setUp({ copy: carol, byTeamLog: false });
        out.held = await run();
        setUp({ copy: { ...carol, payload_hash: null }, byTeamLog: true });
        out.no_hash = await run();
        setUp({ copy: carol, byTeamLog: true }, { is_deleted: 1 });
        out.deleted = await run();
        setUp({ copy: carol, byTeamLog: true }, { payload: 'unopened' });
        out.unopened = await run();
        // Review 1 B5: a refused copy one below the top version the server
        // takes (its unsigned version lied, Carol with the server): the folder
        // put back above it would be refused (422) on every Retry.
        setUp({ copy: { ...carol, version: 2147483647 }, byTeamLog: true });
        out.lied_top = await run();
        setUp({ copy: { ...carol, version: 'x' }, byTeamLog: true });
        out.lied_nan = await run();
        // ... and the key a write of it into its parent takes now is not here.
        setUp({ copy: carol, byTeamLog: true });
        state.deks = {};
        out.key_not_here = await run();
        return out;
        """,
    )
    queued = result["refused"]["queued"]
    assert result["refused"]["n"] == 1, result
    # As this page took it: its parent, the key of a write there, one above
    # the refused copy, on that copy's (version, hash).
    assert queued["parent_ref"] == "FIN" and queued["dekId"] == "FIN_KEY", queued
    assert queued["version"] == 3 and queued["base_version"] == 2 and queued["base_payload_hash"] == "a" * 64, queued
    for case in ("rule", "held", "no_hash", "deleted", "unopened", "lied_top", "lied_nan", "key_not_here"):
        assert result[case] == {"n": 0, "queued": None}, (case, result)


RETRY = r"""
globalThis.WEB_MAX_OBJECT_VERSION = 2147483647;
globalThis.pendingWebRevocations = async () => [];
let pulledYet = false;
globalThis.pullAndBuildTree = async () => { pulledYet = true; };
globalThis.webOutgoing = async (o) => o;
globalThis.webPushOrder = (objects) => objects;
let reason = '';
// Review 2: a gate's refusal (N1), not the write rule's verdict; and one the
// pull of Retry ends (RY7: the move was undone, the log moved on).
let gate = false;
let endsOnPull = false;
globalThis.assertTeamLogAllowsWrite = (o) => {
    if (o.id === 'X' && !(endsOnPull && pulledYet)) {
        throw Object.assign(teamLogRefusedError(reason), gate ? {} : { writeRule: true });
    }
};
const held = { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 1, payload: 'x1',
               payload_hash: 'b'.repeat(64), is_deleted: 0 };
const edit = { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 2, base_version: 1,
               base_payload_hash: 'b'.repeat(64) };
const retry = async (why, taken = held, change = edit) => {
    reason = why;
    pulledYet = false;
    state.teamLogRefusal = null;
    state.syncConflicts = {};
    state.syncObjects = taken ? { X: taken } : {};
    state.outbox = { X: { ...obj('X', 10), ...change } };
    const err = await attempt(() => retryAllWebDirtyObjects());
    const conflict = state.syncConflicts.X || null;
    return { err, conflict: conflict && (conflict.server_object.version ?? 'none'), left: Object.keys(state.outbox) };
};
const created = { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 1 };
"""


def test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it():
    result = _run(
        SEND + ["retryAllWebDirtyObjects", "teamLogRefusedError", "webNewestSeen", "webObjectVersion", "webHeldDecision"],
        STUBS + RETRY + """
        return {
            moved: await retry("sealed with another folder's team key"),
            no_access: await retry('team log gives no write access here'),
            rekey: await retry('folder waits for a re-key'),
            old_generation: await retry('sealed with an old key generation'),
            not_taken: await retry("sealed with another folder's team key", null),
            // Review 1 B2: a new item (no base, no copy taken): beside no
            // server version; Keep sends it again, Use the server's version drops it.
            created: await retry("sealed with another folder's team key", null, created),
            created_no_access: await retry('team log gives no write access here', null, created),
            created_rekey: await retry('folder waits for a re-key', null, created),
            // ... a delete the rule refuses (Use the server's version drops it),
            delete: await retry('team log gives no write access here', held, { ...edit, is_deleted: 1 }),
            // ... over a copy taken deleted, or with no hash (Keep builds on
            // nothing there; Use the server's version still drops it),
            held_deleted: await retry("sealed with another folder's team key", { ...held, is_deleted: 1 }),
            held_no_hash: await retry("sealed with another folder's team key", { ...held, payload_hash: null }),
            // ... but never a key (Use the server's version would drop it).
            key: await retry("sealed with another folder's team key", { ...held, object_type: 'dek' },
                             { ...edit, object_type: 'dek' }),
        };
        """,
    )
    for case in ("moved", "no_access", "delete", "held_deleted", "held_no_hash"):
        assert result[case]["conflict"] == 1 and result[case]["left"] == ["X"], (case, result)
    for case in ("created", "created_no_access"):
        assert result[case]["conflict"] == "none" and result[case]["left"] == ["X"], (case, result)
    for case in ("rekey", "old_generation", "not_taken", "created_rekey", "key"):
        assert result[case]["conflict"] is None and result[case]["left"] == ["X"], (case, result)
        assert result[case]["err"] and "X" in result[case]["err"], (case, result)


KEEP = r"""
globalThis.WEB_MAX_OBJECT_VERSION = 2147483647;
globalThis.withWebSyncLock = async (fn) => fn();
globalThis.retryAllWebDirtyObjects = async () => {};
const restored = [];
globalThis.restoreRefusedFoldersAbove = async (next) => { restored.push(next.id); return 0; };
const refusal = { id: 'N', version: null, payload_hash: null };
const keep = async (local, { server = refusal, refused = null, taken = null } = {}) => {
    state.syncObjects = taken ? { N: taken } : {};
    state.refusedCopies = refused ? { N: refused } : {};
    state.outbox = { N: local };
    state.syncConflicts = { N: { local_object: local, server_object: server, detected_at: 1 } };
    state.webPendingWrites = { N: { state: 'refused_by_team_log', reason: "sealed with another folder's team key" } };
    restored.length = 0;
    await keepWebConflictedChanges(['N']);
    const queued = state.outbox.N;
    const { base_version, base_payload_hash, ...rest } = queued;
    const { base_version: _v, base_payload_hash: _h, ...typed } = local;
    return {
        conflict: Boolean(state.syncConflicts.N), pending: Boolean(state.webPendingWrites.N), restored: [...restored],
        base: [base_version ?? null, base_payload_hash ?? null], as_typed: JSON.stringify(rest) === JSON.stringify(typed),
    };
};
const created = { id: 'N', object_type: 'entry', parent_ref: 'SUB', version: 1, payload: 'mine' };
const edited = { id: 'N', object_type: 'entry', parent_ref: 'SUB', version: 3, payload: 'mine', base_version: 2,
                 base_payload_hash: 'b'.repeat(64) };
const copyOf = (hash) => ({ id: 'N', object_type: 'entry', parent_ref: 'SUB', version: 2, payload: 'p',
                            payload_hash: hash.repeat(64) });
"""


def test_keep_builds_on_the_copy_the_page_holds_and_changes_nothing_else():
    """Review 1 B2, B3, B5, and package 3.2: Keep my changes seals nothing.

    The change stays as it was typed; the sender gives it its key and number.
    An edit is built on the copy the page holds of the id (the one the log
    refused, or the one taken), and on the question's own copy when it names a
    version. A new item keeps having no base. The folders the log refused
    above it are put back, and Keep clears the refusal the banner named."""
    result = _run(
        ["keepWebConflictedChanges", "webServerCopyOf"],
        STUBS + KEEP + """
        const out = {};
        out.created = await keep(created);
        // A new item whose id the server holds (a version named): built on that copy.
        out.created_versioned = await keep(created, { server: { ...copyOf('s'), version: 5 } });
        out.edit_refused = await keep(edited, { refused: { copy: copyOf('r'), byTeamLog: true }, taken: copyOf('t') });
        out.edit_held = await keep(edited, { refused: { copy: copyOf('r'), byTeamLog: false }, taken: copyOf('t') });
        // An edit with no copy anywhere: Retry only sends it again, on its own base.
        out.edit_no_copy = await keep(edited);
        out.edit_versioned = await keep(edited, { server: { ...copyOf('s'), version: 5 },
                                                  refused: { copy: copyOf('r'), byTeamLog: true } });
        return out;
        """,
    )
    bases = {"created": [None, None], "created_versioned": [5, "s" * 64], "edit_refused": [2, "r" * 64],
             "edit_held": [2, "t" * 64], "edit_no_copy": [2, "b" * 64], "edit_versioned": [5, "s" * 64]}
    for case, base in bases.items():
        assert result[case] == {"conflict": False, "pending": False, "restored": ["N"], "base": base,
                                "as_typed": True}, (case, result)
