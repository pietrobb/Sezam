"""The page checks the whole list it pulls after a load (review d150605 #4).

After every load the page asks for everything and compares it with the note of
its last sync, its checkpoint: the same number must mean the same content, and
the server must not be behind that number. The server keeps the mark of every
deleted item, so the page need not excuse a list that has fewer of them, as it
did while servers threw marks away (until L1-6): a mark that is missing is a
server that went back, like a missing item.
"""

from __future__ import annotations

from tests.test_review_web import APP, _run, pytestmark  # noqa: F401

FUNCTIONS = ["checkPulledStateAgainstCheckpoint", "syncPositionAfter", "computeWebStateHash"]

SCRIPT = """
(async () => {
    const _sodium = sodium;
    const obj = (id, version, deleted, payload) => ({
        id: id.padEnd(26, '0'), version, is_deleted: deleted ? 1 : 0, object_type: 'node',
        payload: Buffer.from(payload).toString('base64'),
    });
    const map = (...objs) => Object.fromEntries(objs.map(o => [o.id, o]));
    async function checkpointOf(objects, seq) {
        return {
            state_v: 3,  // R11 part 3: an older checkpoint is refused
            last_sync_seq: seq,
            state_hash: await computeWebStateHash(objects, _sodium),
        };
    }
    async function attempt(checkpoint, objects, responseSeq) {
        const pulled = { responseSeq, stateHash: await computeWebStateHash(objects, _sodium) };
        try {
            checkPulledStateAgainstCheckpoint(checkpoint, pulled);
            return syncPositionAfter(0, pulled);
        } catch (err) {
            return err.message.split(':')[0];
        }
    }
    const A = obj('A', 1, false, 'a');
    const B = obj('B', 1, false, 'b');
    const T = obj('T', 2, true, 't');
    const live = await checkpointOf(map(A, B), 2);
    const marked = await checkpointOf(map(T, B), 2);
    return {
        same: await attempt(live, map(A, B), 2),
        more: await attempt(live, map(A, B, T), 3),
        hidden: await attempt(live, map(A), 1),
        changed: await attempt(live, map(A, obj('B', 1, false, 'x')), 2),
        lastMark: await attempt(await checkpointOf(map(A, T), 2), map(A), 1),
        otherMark: await attempt(marked, map(B), 2),
        withMarks: await attempt(marked, map(T, B), 2),
    };
})()
"""


def test_a_full_list_passes_only_with_all_the_page_has_seen():
    result = _run(FUNCTIONS, SCRIPT)
    assert (result["same"], result["withMarks"], result["more"]) == (2, 2, 3)  # and where the next pull starts
    assert result["hidden"] == result["lastMark"] == "ROLLBACK DETECTED"
    assert result["changed"] == result["otherMark"] == "STATE MISMATCH at seq 2"


def test_the_checkpoint_keeps_where_the_next_pull_starts():
    assert "last_sync_seq: syncPosition" in APP
