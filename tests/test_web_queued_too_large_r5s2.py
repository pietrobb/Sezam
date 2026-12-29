"""Review d150605 S2 (web): an old queued object over 1 MiB blocked everything.

An older web version queued an item over the server's 1 MiB limit. Retry
pushed the queue in order and stopped at it (assertSyncObjectFits threw), so
no change queued after it was ever sent, and nothing offered to drop it.
Deleting the entry did not help either: its tombstone carried the same
content and was refused too. Now Retry sends the rest and names the oversized
change, the conflict bar offers to drop it, and its tombstone keeps only the
name and tags.
"""

from __future__ import annotations

from tests.test_review_web import APP, VENDOR, _function, pytestmark  # noqa: F401
from tests.test_web_push_limits import SEND, STUBS, _run


def test_retry_sends_the_rest_and_names_the_oversized_change():
    result = _run(
        SEND + ["retryAllWebDirtyObjects"],
        STUBS + """
        globalThis.pendingWebRevocations = async () => [];
        // The pull brings SMALL back: it has arrived.
        pulled = () => { if (sent.length) delete state.outbox.SMALL; };
        const big = obj('BIG', 1100 * 1024);
        const small = { ...obj('SMALL', 10), version: 2 };
        state.outbox = { BIG: big, SMALL: small };
        const err = await attempt(() => retryAllWebDirtyObjects());
        return { err, sent, left: Object.keys(state.outbox) };
        """,
    )
    assert result["err"] == "sync.queued_too_large"
    assert result["sent"] == [1]  # SMALL went out
    assert result["left"] == ["BIG"]  # stays until dropped, shortened or deleted


def test_the_bar_offers_to_drop_it_and_the_tombstone_fits():
    banner = _function("renderWebSyncConflicts")
    assert "oversizedQueuedObjects()" in banner
    assert "discardWebConflictedChanges(oversized.map(" in banner
    delete = _function("queueWebDeleteLocked")
    assert "webCarriedByDelete(madeFrom)" in delete  # package 3.2: the server's bytes, never the big ones
    i18n = (VENDOR.parent / "i18n.js").read_text(encoding="utf-8")
    for key in ("sync.queued_too_large", "sync.queued_object_too_large",
                "sync.drop_too_large", "sync.drop_too_large_confirm"):
        assert i18n.count(f"'{key}':") == 2, key


def test_deleting_an_oversized_entry_sends_a_tombstone_that_fits():
    """Package 3.2: the delete carries the copy the item was made on (the server
    took it, so it fits); one made here and never sent only leaves the queue."""
    result = _run(
        ["queueWebDeleteLocked", "webMadeFrom", "webChangeBaseCopy", "webCarriedByDelete", "webOnBase",
         "assertNotStackedOnConflict", "webAsks", "syncPayloadBytes", "assertSyncObjectFits", "isEncryptedEnvelope"],
        STUBS + """
        const big = Buffer.alloc(1100 * 1024).toString('base64');
        const hash = 'b'.repeat(64);
        const copy = { id: 'E', object_type: 'entry', version: 3, payload: 'AAAA', payload_hash: hash, parent_ref: 'F' };
        state.syncObjects = { E: copy };
        globalThis.webSignedRow = row => ({ ...row, signature: 'signed' });
        globalThis.showQueuedWebChange = async () => {};
        globalThis.loadWebDirtyState = async () => ({ objects: state.outbox });
        const pushed = [];
        globalThis.queueWebChangeLocked = async (o) => { assertSyncObjectFits(o); pushed.push(o); };
        state.outbox = { E: { ...copy, version: 4, payload: big, payload_hash: 'c'.repeat(64),
                              base_version: 3, base_payload_hash: hash } };
        await queueWebDeleteLocked({ id: 'E', version: 4, parent_ref: 'F' }, copy);
        state.syncObjects = {};
        state.outbox = { N: { id: 'N', object_type: 'entry', version: 1, payload: big, payload_hash: hash } };
        await queueWebDeleteLocked({ id: 'N', version: 1 }, null);
        return { pushed, left: Object.keys(state.outbox) };
        """,
    )
    (gone,) = result["pushed"]
    assert gone["is_deleted"] == 1 and gone["version"] == 5 and gone["signature"] == "signed"
    assert gone["payload"] == "AAAA" and gone["base_version"] == 3 and gone["base_payload_hash"] == "b" * 64
    assert result["left"] == []
