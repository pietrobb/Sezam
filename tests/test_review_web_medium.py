"""Regressions for code review HEAD 2c7e809, medium web items W2-W3.

W1 (clipboard clear without readText) lives in test_crypto.TestWebClipboardSafety,
W4 (exact CDN files in CSP) in test_server_spec.
"""

from __future__ import annotations

from tests.test_review_web import APP, _function, _run, pytestmark  # noqa: F401


# ── W2 / sync redesign S2: no ETag, the checkpoint is the only pull state ──


def test_web_keeps_no_etag_and_never_takes_a_304():
    # A stored ETag was a second copy of the checkpoint: one past what a pull
    # brought answered every later pull with 304 (docs/SYNC_SINGLE_SOURCE.md).
    for gone in ("lastETag", "lastResponseETag", "If-None-Match", "status === 304"):
        assert gone not in APP, gone
    pull = _function("pullAndBuildTreeLocked")
    assert "throw new Error('Invalid sync response')" in pull


# ── W3: an edit may not be stacked on top of an unresolved conflict ──


def test_an_edit_on_an_open_question_is_blocked_and_one_on_a_refusal_is_not():
    """Package 3.2: a question is a copy of the server my change was not made on.
    An entry that names the copy it was made on (or none) is a refusal: Retry
    sends that change again, and typing on in it is allowed."""
    script = """
      globalThis.t = key => key;
      const mine = { id: 'OBJ', version: 4, base_version: 3, base_payload_hash: 'h3' };
      const outcome = (id, server) => {
        state.outbox = { OBJ: mine };
        state.syncConflicts = server ? { OBJ: { local_object: mine, server_object: server } } : {};
        try { assertNotStackedOnConflict({ id }); return 'ok'; }
        catch (err) { return err.isSyncConflict ? 'blocked' : String(err); }
      };
      ({
        anothersCopy: outcome('OBJ', { version: 5, payload_hash: 'h5' }),
        sameNumberOtherCopy: outcome('OBJ', { version: 3, payload_hash: 'x3' }),
        refusedOnItsBase: outcome('OBJ', { version: 3, payload_hash: 'h3' }),
        refusedAndNoCopyThere: outcome('OBJ', { version: null, payload_hash: null }),
        unrelatedObject: outcome('OTHER', { version: 5, payload_hash: 'h5' }),
        noConflicts: outcome('OBJ', null),
      })
    """
    result = _run(["assertNotStackedOnConflict", "webAsks"], script)
    assert result == {
        "anothersCopy": "blocked",
        "sameNumberOtherCopy": "blocked",
        "refusedOnItsBase": "ok",
        "refusedAndNoCopyThere": "ok",
        "unrelatedObject": "ok",
        "noConflicts": "ok",
    }


def test_every_push_goes_through_the_conflict_guard():
    queue = _function("queueWebChangeLocked")
    assert queue.index("assertNotStackedOnConflict(vaultObj)") < queue.index("state.outbox[id] = vaultObj")
    send = _function("sendWebChangeLocked")
    assert send.index("rows.find(row => webAsks(row.id))") < send.index("await postWebObjects(")
