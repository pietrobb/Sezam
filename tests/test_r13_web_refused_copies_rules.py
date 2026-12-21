"""web-p7: the rules of the two ways out, each guard with its case (the page's own functions).

tests/test_r13_web_refused_copies_apart.py runs the page against the real
server. Here:

* Keep my changes puts back, above a change, only a folder whose copy on the
  server the team log refused (state.refusedCopies, byTeamLog), as this page
  took it, one version above that copy and on its (version, hash), and only
  where the core's write rule lets this account write it; a copy refused for
  another reason (held for a folder that has not come, one a pull may still
  take) or one with no hash to build on is left as it is;
* Retry names a queued change the write rule still refuses after its pull a
  conflict with the copy the page took (Keep, "Use the server's version"),
  unless another device's re-key ends the refusal ('folder waits for a
  re-key', 'sealed with an old key generation'), or the page took no copy.
"""

from __future__ import annotations

from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_push_limits import STUBS, _run
from tests.test_web_queued_too_large_r5s2 import PUSH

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
        return out;
        """,
    )
    queued = result["refused"]["queued"]
    assert result["refused"]["n"] == 1, result
    # As this page took it: its parent, the key of a write there, one above
    # the refused copy, on that copy's (version, hash).
    assert queued["parent_ref"] == "FIN" and queued["dekId"] == "FIN_KEY", queued
    assert queued["version"] == 3 and queued["base_version"] == 2 and queued["base_payload_hash"] == "a" * 64, queued
    for case in ("rule", "held", "no_hash", "deleted", "unopened"):
        assert result[case] == {"n": 0, "queued": None}, (case, result)


RETRY = r"""
globalThis.WEB_MAX_OBJECT_VERSION = 2147483647;
globalThis.pendingWebRevocations = async () => [];
globalThis.pullAndBuildTree = async () => {};
globalThis.resealUnderFolderSuccessor = async (o) => o;
globalThis.webPushOrder = (objects) => objects;
let reason = '';
globalThis.assertTeamLogAllowsWrite = (o) => {
    if (o.id === 'X') throw teamLogRefusedError(reason);
};
const held = { id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 1, payload: 'x1',
               payload_hash: 'b'.repeat(64), is_deleted: 0 };
const retry = async (why, taken = held) => {
    reason = why;
    state.teamLogRefusal = null;
    state.syncConflicts = {};
    state.syncObjects = taken ? { X: taken } : {};
    state.outbox = { X: { ...obj('X', 10), id: 'X', object_type: 'entry', parent_ref: 'SUB', version: 2 } };
    const err = await attempt(() => retryAllWebDirtyObjects());
    const conflict = state.syncConflicts.X || null;
    return { err, conflict: conflict && conflict.server_object.version, left: Object.keys(state.outbox) };
};
"""


def test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it():
    result = _run(
        PUSH + ["retryAllWebDirtyObjects", "oversizedQueuedObjects", "teamLogRefusedError",
                "webNewestSeen", "webObjectVersion", "webHeldDecision"],
        STUBS + RETRY + """
        return {
            moved: await retry("sealed with another folder's team key"),
            no_access: await retry('team log gives no write access here'),
            rekey: await retry('folder waits for a re-key'),
            old_generation: await retry('sealed with an old key generation'),
            not_taken: await retry("sealed with another folder's team key", null),
        };
        """,
    )
    for case in ("moved", "no_access"):
        assert result[case]["conflict"] == 1 and result[case]["left"] == ["X"], (case, result)
    for case in ("rekey", "old_generation", "not_taken"):
        assert result[case]["conflict"] is None and result[case]["left"] == ["X"], (case, result)
        assert result[case]["err"] and "X" in result[case]["err"], (case, result)
