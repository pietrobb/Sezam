"""Review 526419e #2 (web): an edit saved while a push was out left the queue.

The server's "accepted" of the version it was sent took the queued change out;
a newer version queued meanwhile (a Retry racing a new save) went with it: if
its own request then failed, the edit was neither on the server nor queued for
retry. Package 3.2: "accepted" takes nothing out at all, only the pull that
brings the change back does (tests/test_web_unsent_until_pulled.py).
"""

from __future__ import annotations

from tests.test_web_push_limits import SEND, STUBS, _run
from tests.test_review_web import pytestmark  # noqa: F401


def test_a_newer_version_queued_during_the_push_stays_queued():
    result = _run(SEND, STUBS + """
        let release;
        const gate = new Promise(resolve => { release = resolve; });
        let v2out;
        const v2sent = new Promise(resolve => { v2out = resolve; });
        apiFetch = async (path, opts) => {
            const [o] = opts.body.objects;
            if (o.version === 2) { v2out(); await gate; }   // v2 is out ...
            if (o.version === 3) throw new Error('offline'); // ... v3 fails to send
            return { accepted: [{ id: o.id }], conflicts: [] };
        };
        const v2 = attempt(() => push({ ...obj('E', 10), version: 2, is_deleted: false }));
        await v2sent;
        const v3err = await attempt(() => push({ ...obj('E', 11), version: 3, is_deleted: false }));
        release();
        await v2;
        const left = state.outbox.E;
        return { v3err, version: left ? left.version : null };
    """)
    assert result["v3err"] == "offline"
    assert result["version"] == 3


def test_the_answer_ends_nothing_and_the_same_bytes_go_once():
    """"Accepted" is one unsigned answer: the change stays until a pull brings it, with no error."""
    result = _run(SEND, STUBS + """
        const change = { ...obj('E', 10), version: 2, is_deleted: false };
        const err = await attempt(() => push(change));
        const kept = Object.keys(state.outbox);
        pulled = () => { delete state.outbox.E; };
        await sendWebUnsent();
        return { err, kept, sent, left: Object.keys(state.outbox) };
    """)
    assert result == {"err": None, "kept": ["E"], "sent": [1, 1], "left": []}
