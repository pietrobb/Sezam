"""A request that names one id twice is refused before anything is written.

The second copy went over the first one inside the same request: one of two
texts was gone, no device ever had it, and nobody was asked. With numbers that
are times (SPEC G6) both could look right. The page's queue of items whose keys
went without them can hold one item from two removals; it sends the last one.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

from tests.test_numbers_server import ITEM, OTHER, _hash, _item, _row, alice  # noqa: F401  (fixture)
from tests.test_r13_rekey_net_page import _journal
from tests.test_review8_member_push_h7 import ALICE, _push
from tests.test_server_spec import _create_jwt, app_client, mock_db  # noqa: F401  (fixtures)

BATCH = "BATCH000000000000000000001"


async def _staged(client, first: list[dict], last: list[dict]):
    headers = {"Authorization": f"Bearer {_create_jwt(ALICE, 'alice', False)}"}
    part = await client.post(
        "/api/sync/stage", json={"batch_id": BATCH, "start": 0, "objects": first}, headers=headers)
    assert part.status_code == 200, part.text
    return await client.post("/api/sync", json={
        "objects": last, "atomic_batch": True, "staged_batch_id": BATCH, "staged_count": len(first),
    }, headers=headers)


@pytest.mark.parametrize("how", ["one request", "all or nothing", "one copy in an uploaded part"])
@pytest.mark.parametrize("second", ["a later text", "the same bytes", "deleted"])
@pytest.mark.asyncio
async def test_one_id_twice_writes_nothing(app_client, mock_db, alice, how, second):  # noqa: F811
    sk, folder = alice
    assert (await _push(app_client, [_item(sk, ITEM, folder, 1, b"on the server")])).json()["accepted"]
    base = (1, _hash(b"on the server"))
    one = _item(sk, ITEM, folder, 2, b"typed first", base)
    two = {
        "a later text": _item(sk, ITEM, folder, 3, b"typed later", (2, _hash(b"typed first"))),
        "the same bytes": one,
        "deleted": _item(sk, ITEM, folder, 3, b"typed first", (2, _hash(b"typed first")), deleted=1),
    }[second]
    new = _item(sk, OTHER, folder, 1, b"beside it")
    before = [dict(row) for row in mock_db._storage["vault_objects"]]
    if how == "one copy in an uploaded part":
        answer = await _staged(app_client, [new, one], [two])
    else:
        answer = await _push(app_client, [new, one, two], atomic=how == "all or nothing")
    assert answer.status_code == 400, answer.text
    assert "names one thing twice; nothing was stored" in answer.json()["detail"]
    assert mock_db._storage["vault_objects"] == before
    # Each of them alone goes, as before.
    taken = await _push(app_client, [new, one])
    assert len(taken.json()["accepted"]) == 2, taken.text
    assert _row(mock_db, ITEM)["payload_hash"] == hashlib.sha256(base64.b64decode(one["payload"])).hexdigest()


def test_the_page_sends_an_item_two_removals_left_once():
    out = _journal("""
        const sent = [];
        globalThis.resealUnderFolderSuccessor = async (item, version) => ({ version, payload: item.payload });
        globalThis.apiFetch = async (path, opts) => {
            sent.push(opts.body.objects.map(o => [o.id, o.payload]));
            return { accepted: opts.body.objects };
        };
        const item = (id, payload) => ({ kind: 'item', objects: [
            { id, object_type: 'entry', version: 4, base_version: 3, base_payload_hash: 'h3', payload }] });
        state.syncObjects = {};
        state.outboxOps = [item('I', 'first removal'), item('J', 'alone'), item('I', 'second removal')];
        const count = await sendItemsAfterTheirKeys({});
        return { sent, count, left: state.outboxOps };
    """)
    assert out == {"sent": [[["I", "second removal"], ["J", "alone"]]], "count": 2, "left": []}
