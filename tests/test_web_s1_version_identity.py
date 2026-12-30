"""Sync redesign S1 (docs/SYNC_SINGLE_SOURCE.md point 1), web client.

A folder or entry change names the server copy it was made on by version AND
payload hash; the server refuses a change naming none. The same number with
other content is a conflict, the very copy a change was made on is not.
"""

from __future__ import annotations

from tests.test_web_push_limits import SEND, STUBS, _run
from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401

ENTRY = """
globalThis.bodies = [];
apiFetch = async (path, opts) => {
    bodies.push(opts.body.objects[0]);
    return { accepted: [{ id: opts.body.objects[0].id }], conflicts: [] };
};
globalThis.webOutgoing = async row => row;  // under the key and number it lies under
globalThis.showQueuedWebChange = () => {};
const edit = (version, hash) => ({
    ...obj('E', 10), object_type: 'entry', version, is_deleted: 0, payload_hash: hash,
});
const based = o => [o.base_version ?? null, o.base_payload_hash ?? null];
"""


def test_each_edit_names_the_copy_it_was_made_on():
    result = _run(SEND, STUBS + ENTRY + """
        state.syncObjects = { E: { id: 'E', version: 1, payload_hash: 'h1' } };
        await push(edit(2, 'h2'));
        // Accepted, not pulled yet: that answer is no copy to build on (package
        // 3.2). The server refuses this one, the pull brings my own copy, and
        // the next round goes on top of it.
        await push(edit(3, 'h3'));
        pulled = () => { state.outbox.E = { ...state.outbox.E, base_version: 2, base_payload_hash: 'h2' }; };
        await sendWebUnsent(['E']);
        await push({ ...edit(1, 'n1'), id: 'NEW' });
        return bodies.map(o => [...based(o), o.version]);
    """)
    assert result == [[1, "h1", 2], [1, "h1", 3], [1, "h1", 3], [2, "h2", 3], [None, None, 1]]


def test_a_queued_change_keeps_its_base_when_edited_again():
    result = _run(SEND, STUBS + ENTRY + """
        state.syncObjects = { E: { id: 'E', version: 1, payload_hash: 'h1' } };
        apiFetch = async () => { throw new Error('offline'); };
        await attempt(() => push(edit(2, 'h2')));
        await attempt(() => push(edit(3, 'h3')));
        return based(state.outbox.E);
    """)
    assert result == [1, "h1"]


def test_a_pull_compares_the_pair():
    source = _function("syncCoreVersion") + _function("webDecideItem") + _function("reconcileWebDirtyState")
    result = _run_source(source, """(() => {
        const queued = { id: 'E', version: 2, payload_hash: 'h2', base_version: 1, base_payload_hash: 'h1' };
        const same = reconcileWebDirtyState([{ id: 'E', version: 1, payload_hash: 'h1' }], { E: queued }, {});
        const other = reconcileWebDirtyState([{ id: 'E', version: 1, payload_hash: 'x1' }], { E: queued }, {});
        return { same: Object.keys(same.conflicts), sameQueued: Object.keys(same.outbox),
                 other: Object.keys(other.conflicts) };
    })()""")
    assert result == {"same": [], "sameQueued": ["E"], "other": ["E"]}


def test_two_deletes_are_no_question_also_without_the_copy_mine_was_made_on():
    """Package 3.2: a delete is made on a living copy. The queue of another
    session comes back without that copy; the colleague's delete ends mine."""
    source = _function("syncCoreVersion") + _function("webDecideItem") + _function("reconcileWebDirtyState")
    result = _run_source(source, """(() => {
        const mine = { id: 'E', version: 2, payload_hash: 'h1', base_version: 1, base_payload_hash: 'h1', is_deleted: 1 };
        const met = theirs => reconcileWebDirtyState([{ id: 'E', version: 3, payload_hash: 'h3', ...theirs }], { E: mine }, {});
        return [met({ is_deleted: 1 }), met({})].map(({ outbox, conflicts }) => [Object.keys(outbox), Object.keys(conflicts)]);
    })()""")
    assert result == [[[], []], [["E"], ["E"]]]
