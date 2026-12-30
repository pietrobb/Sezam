"""Review d150605 S4 (web): an edit with the same version as the push out.

A save made while a push of the same object is out gets the same version
(the tree still shows the old one). isSameSyncVersion compared version and
the delete flag only, so when the first push was accepted the edit left the
queue - and its conflict entry was cleared too (version <= sent) - and was
lost. It compares the content as well; and since package 3.2 the answer ends
neither: the queue and the questions are the pull's.
"""

from __future__ import annotations

from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_push_limits import SEND, STUBS, _run

RACE = STUBS + """
let release;
const gate = new Promise(resolve => { release = resolve; });
let firstOut;
const firstSent = new Promise(resolve => { firstOut = resolve; });
const first = { ...obj('E', 10), version: 2, is_deleted: false };
const edit = { ...obj('E', 12), version: 2, is_deleted: false };  // same version, new content
"""


def test_an_edit_with_the_same_version_stays_queued():
    result = _run(SEND, RACE + """
        apiFetch = async (path, opts) => {
            const [o] = opts.body.objects;
            if (o.payload === first.payload) { firstOut(); await gate; }
            else throw new Error('offline');
            return { accepted: [{ id: o.id }], conflicts: [] };
        };
        const pushing = attempt(() => push(first));
        await firstSent;
        const err = await attempt(() => push(edit));
        release();
        await pushing;
        const left = state.outbox.E;
        return { err, kept: Boolean(left) && left.payload === edit.payload };
    """)
    assert result["err"] == "offline"
    assert result["kept"] is True


def test_a_question_about_it_is_not_cleared_by_the_accepted_push():
    """The pull that came meanwhile asks about the edit; the first push's answer leaves that alone."""
    result = _run(SEND, RACE + """
        apiFetch = async (path, opts) => {
            const [o] = opts.body.objects;
            if (o.payload === first.payload) { firstOut(); await gate;
                return { accepted: [{ id: o.id }], conflicts: [] }; }
            return { accepted: [], conflicts: [{ id: o.id, server_version: 2 }] };
        };
        const pushing = attempt(() => push(first));
        await firstSent;
        pulled = () => { state.syncConflicts.E ??= {
            local_object: state.outbox.E, server_object: { id: 'E', version: 2, payload_hash: 'theirs' } }; };
        const err = await attempt(() => push(edit));
        release();
        await pushing;
        const conflict = state.syncConflicts.E;
        return {
            asked: Boolean(err) && conflict?.server_object.payload_hash === 'theirs' &&
                conflict.local_object.payload === edit.payload,
            queued: state.outbox.E?.payload === edit.payload,
            sent: err.includes('Sync conflict'),
        };
    """)
    assert result == {"asked": True, "queued": True, "sent": True}


def test_what_is_typed_while_the_change_is_sealed_goes_in_the_next_round():
    """The request is made of the change as it lies when it goes, and nothing is written over what was typed since."""
    result = _run(SEND, STUBS + """
        const first = { ...obj('E', 10), version: 2, payload_hash: 'first' };
        const typed = { ...obj('E', 12), version: 2, payload_hash: 'typed' };
        const bodies = [];
        apiFetch = async (path, opts) => {
            bodies.push(opts.body.objects.map(o => o.payload_hash));
            return { accepted: opts.body.objects.map(o => ({ id: o.id })), conflicts: [] };
        };
        globalThis.webOutgoing = async row => {
            if (row.payload_hash === 'first') state.outbox.E = typed;
            return row;
        };
        const err = await attempt(() => push(first));
        return { err, bodies, kept: state.outbox.E.payload_hash };
    """)
    assert result == {"err": None, "bodies": [["typed"]], "kept": "typed"}


def test_what_lies_in_a_new_folder_that_stays_stays_too():
    result = _run(SEND + ["teamLogRefusedError"], STUBS + """
        const node = (id, parent_ref, extra) => ({ ...obj(id, 10), object_type: 'node', parent_ref, ...extra });
        const item = (id, parent_ref) => ({ ...obj(id, 10), object_type: 'entry', parent_ref });
        const bodies = [];
        apiFetch = async (path, opts) => {
            bodies.push(...opts.body.objects.map(o => o.id));
            return { accepted: opts.body.objects.map(o => ({ id: o.id })), conflicts: [] };
        };
        state.syncObjects = { OLD: { id: 'OLD', version: 1, payload_hash: 'h' } };
        globalThis.webOutgoing = async row => {
            if (['NEW', 'OLD'].includes(row.id)) throw webStays(`${row.id}: no key here`);
            return row;
        };
        globalThis.assertTeamLogAllowsWrite = () => {};
        state.outbox = { NEW: node('NEW', 'TOP'), OLD: node('OLD', 'TOP', { base_version: 1 }),
                         IN_NEW: item('IN_NEW', 'NEW'), IN_OLD: item('IN_OLD', 'OLD') };
        return { err: await attempt(() => sendWebUnsent()), bodies };
    """)
    assert result["bodies"] == ["IN_OLD"], result  # the server has the folder OLD, only its new name waits
    assert result["err"] == "NEW: no key here\nOLD: no key here\nIN_NEW: NEW: no key here", result
