"""Review 9 W2 / R17-R9c (web): one conflict stopped the whole Retry.

retryAllWebDirtyObjects sent the queue in order and let the first sync
conflict leave the loop, so no change queued after a conflicted one went out
until the user settled it (head of line). The desktop's push goes on with the
rest. Now the conflicted change stays queued and named, and the rest is sent.
"""

from __future__ import annotations

from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_push_limits import STUBS, _run
from tests.test_web_queued_too_large_r5s2 import PUSH


def test_a_conflict_does_not_hold_back_the_rest_of_the_retry():
    result = _run(
        PUSH + ["retryAllWebDirtyObjects", "oversizedQueuedObjects"],
        STUBS + """
        globalThis.pendingWebRevocations = async () => [];
        globalThis.pullAndBuildTree = async () => {};
        globalThis.resealUnderFolderSuccessor = async (o) => o;
        globalThis.apiFetch = async (path, opts) => {
            const o = opts.body.objects[0];
            sent.push(o.id);
            if (o.id === 'A') {
                return { accepted: [], conflicts: [{ id: 'A', server_version: 5, server_payload_hash: 'ff' }] };
            }
            return { accepted: [{ id: o.id }], conflicts: [] };
        };
        state.outbox = { A: { ...obj('A', 10), version: 2 }, B: { ...obj('B', 10), version: 2 } };
        const err = await attempt(() => retryAllWebDirtyObjects());
        return { err, sent, left: Object.keys(state.outbox), conflicts: Object.keys(state.syncConflicts) };
        """,
    )
    assert result["sent"] == ["A", "B"], result
    assert result["left"] == ["A"], result
    assert result["conflicts"] == ["A"], result
    assert result["err"] and '"A"' in result["err"], result
