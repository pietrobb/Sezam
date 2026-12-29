"""web-p7 review 2 (B2, N1): the page's own functions, each guard with its case.

* Retry names a conflict only for the write rule's own verdict after its
  last pull (N1): a gate (the founder not confirmed here, the confirmed log not
  downloaded, the folder's current key not here) waits, named, and the next
  Retry sends it once the gate is gone; a refusal Retry's pull ends goes out
  at once (RY7), never a conflict whose "Use the server's version" drops it.
* Keep puts back no folder with a change of its own queued here (RY11: the
  rename stays), walks the tree the page took, never the refused copy's
  (RY15: no folder of the forged tree is put back), and a key the page cannot
  tell (the log refused, a key from the future) leaves the folder as it is
  instead of throwing out of Keep (RY17).
* An edit builds on a refused copy only when the team log refused it (RY10):
  a copy held for another reason (its folder has not come) is not the base.
"""

from __future__ import annotations

from tests.test_r13_web_refused_copies_rules import RESTORE, RETRY
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_push_limits import SEND, STUBS, _run

RETRY_FUNCTIONS = SEND + ["retryAllWebDirtyObjects", "teamLogRefusedError", "webNewestSeen", "webObjectVersion",
                          "webHeldDecision"]


def test_retry_names_a_conflict_only_for_the_write_rule_after_its_pull():
    result = _run(
        RETRY_FUNCTIONS,
        STUBS + RETRY + """
        const out = {};
        gate = true;
        out.founder = await retry('the founder is not confirmed on this device');
        out.confirmed_log = await retry('the externally confirmed team log is not downloaded');
        out.key_not_here = await retry("this browser does not hold the folder's current key");
        gate = false;
        endsOnPull = true;
        out.ended = await retry("sealed with another folder's team key");
        out.ended_created = await retry("sealed with another folder's team key", null, created);
        endsOnPull = false;
        out.rule = await retry("sealed with another folder's team key");
        return out;
        """,
    )
    for case in ("founder", "confirmed_log", "key_not_here"):
        assert result[case]["conflict"] is None and result[case]["left"] == ["X"], (case, result)
        assert result[case]["err"] and "X" in result[case]["err"], (case, result)
    for case in ("ended", "ended_created"):
        # Taken in the next round; only a pull that brings it back ends it (package 3.2).
        assert result[case] == {"err": None, "conflict": None, "left": ["X"]}, (case, result)
    assert result["rule"]["conflict"] == 1 and result["rule"]["left"] == ["X"], result


def test_keep_leaves_a_queued_folder_walks_the_tree_taken_and_survives_an_unknown_key():
    result = _run(
        ["restoreRefusedFoldersAbove"],
        STUBS + RESTORE + """
        const out = {};
        // RY11: a rename of SUB queued here stays as it is.
        setUp({ copy: carol, byTeamLog: true });
        const rename = { id: 'SUB', object_type: 'node', parent_ref: 'FIN', version: 2, payload: 'renamed' };
        state.outbox.SUB = rename;
        out.queued = await run();
        out.queued_kept = state.outbox.SUB === rename;
        // RY15: the walk goes up the copies taken (SUB in FIN), never through
        // the refused copy's parent (OPS, whose own copy is refused too).
        setUp({ copy: carol, byTeamLog: true });
        state.syncObjects.OPS = { id: 'OPS', object_type: 'node', parent_ref: null, version: 1, payload: 'o' };
        state.refusedCopies.OPS = { copy: { ...carol, id: 'OPS', parent_ref: 'SUB' }, byTeamLog: true };
        const resolve = globalThis.resolveWriteDekId;
        globalThis.resolveWriteDekId = () => 'FIN_KEY';
        out.walk = await run();
        out.walk_ops = Boolean(state.outbox.OPS);
        globalThis.resolveWriteDekId = resolve;
        // RY17: the key a write takes cannot be told: the folder is left.
        for (const [name, err] of [['log_refused', { teamLogRefused: true }],
                                   ['future_key', { folderKeyFromFuture: true }]]) {
            setUp({ copy: carol, byTeamLog: true });
            globalThis.resolveWriteDekId = () => { throw Object.assign(new Error(name), err); };
            out[name] = await attempt(async () => { out[name + '_n'] = (await run()).n; });
            globalThis.resolveWriteDekId = resolve;
        }
        setUp({ copy: carol, byTeamLog: true });
        globalThis.resolveWriteDekId = () => { throw new Error('a bug'); };
        out.other = await attempt(run);
        globalThis.resolveWriteDekId = resolve;
        return out;
        """,
    )
    assert result["queued"] == {"n": 0, "queued": result["queued"]["queued"]}, result
    assert result["queued_kept"] is True, result
    assert result["walk"]["n"] == 1 and result["walk_ops"] is False, result
    for case in ("log_refused", "future_key"):
        assert result[case] is None and result[case + "_n"] == 0, (case, result)
    assert result["other"] == "a bug", result


def test_an_edit_builds_on_a_refused_copy_only_when_the_team_log_refused_it():
    result = _run(
        ["webServerCopyOf", "webBase"],
        STUBS + """
        state.outbox = {};
        state.syncObjects = { X: { id: 'X', version: 1, payload_hash: 'b'.repeat(64) } };
        const carol = { id: 'X', version: 2, payload_hash: 'a'.repeat(64) };
        state.refusedCopies = { X: { copy: carol, byTeamLog: false } };
        const held = webBase('X');
        state.refusedCopies = { X: { copy: carol, byTeamLog: true } };
        const refused = webBase('X');
        return { held, refused };
        """,
    )
    assert result["held"] == {"version": 1, "payload_hash": "b" * 64}, result
    assert result["refused"] == {"version": 2, "payload_hash": "a" * 64}, result
