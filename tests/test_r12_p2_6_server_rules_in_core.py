"""Review 12 of d70aba5, P2-6: the server's folder-move cycle check
(sync.py _is_below) and the rotation's vouched check (_require_vouched)
were still its own, a second copy of rules the core holds for every client.
One copy now: core/src/server.rs is_below and unvouched, on the shared
vectors tests/vectors/server_rules.json (the server's rule on d70aba5).
The server only reads its rows, verifies the retired key's signatures and
answers as the core does, through the core.
"""

from __future__ import annotations

import asyncio
import inspect
import json

import pytest
from nacl.signing import SigningKey

from server.app import key_vouchers, personal_tree, team_log
from server.app.errors import ApiError
from server.app.routers import sync
from sezam.vault import sync_core
from tests.server_rule_vectors import VECTORS_PATH

VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
M = "01JF00000000000000000000MM"


def _input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect")}


def test_the_core_judges_moves_and_rotations_as_the_server_did():
    assert len(VECTORS["is_below"]) >= 20 and len(VECTORS["unvouched"]) >= 200
    for case in VECTORS["is_below"]:
        assert sync_core.call("server_is_below", **_input(case)) == case["expect"], case["name"]
    for case in VECTORS["unvouched"]:
        assert sync_core.call("server_rotation_unvouched", **_input(case)) == case["expect"], case["name"]


@pytest.fixture
def asked(monkeypatch):
    out = []
    real = team_log.core_rule
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: out.append(op) or real(op, **kw))
    return out


def test_the_server_asks_the_core_whether_a_move_closes_a_cycle(asked, monkeypatch):
    for case in VECTORS["is_below"]:
        reads = []

        async def node_row(cur, node_id, cache, case=case, reads=reads):
            reads.append(node_id)
            row = case["nodes"].get(node_id)
            return tuple(row) if row else None

        monkeypatch.setattr(personal_tree, "node_row", node_row)
        got = asyncio.run(sync._is_below(None, case["node_id"], case["ancestor_id"], {}))
        assert got is case["expect"], case["name"]
        assert len(reads) <= sync._MAX_MOVE_CHECK_DEPTH
    assert set(asked) == {"server_is_below"}


def test_a_core_that_says_below_refuses_the_move(monkeypatch):
    async def node_row(cur, node_id, cache):
        return ("o", None)

    monkeypatch.setattr(personal_tree, "node_row", node_row)
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: True)
    assert asyncio.run(sync._is_below(None, "f000", "zz", {})) is True
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: "yes")
    with pytest.raises(ValueError, match="not a verdict"):
        asyncio.run(sync._is_below(None, "f000", "zz", {}))


class _Cur:
    def __init__(self, rows):
        self.rows = rows

    async def execute(self, *_):
        pass

    async def fetchall(self):
        return self.rows


def _oid(n: int) -> str:
    return f"01JF0000000000000000000{n:03d}"


def _row(old: SigningKey, n: int, *, parent=None, version=1, signed_by=None, unsigned=False):
    fields = {"id": _oid(n), "object_type": "entry", "parent_ref": parent, "target_user_id": None,
              "is_deleted": 0, "version": version, "payload_hash": f"{n:064x}"}
    message = key_vouchers.core.signed_message(**fields)
    signature = None if unsigned else (signed_by or old).sign(message).signature
    return fields, (fields["id"], "entry", parent, None, 0, version, fields["payload_hash"], signature)


def _entry(old: SigningKey, fields: dict):
    return key_vouchers.core.object_entry(fields, M, bytes(old.verify_key))


def test_the_server_asks_the_core_what_a_rotation_leaves_out(asked):
    old, other = SigningKey(bytes([7]) * 32), SigningKey(bytes([8]) * 32)
    pk = bytes(old.verify_key)
    vouched_obj, vouched_row = _row(old, 1)
    moved_obj, moved_row = _row(old, 2, parent=_oid(900))
    foreign_obj, foreign_row = _row(old, 3, signed_by=other)
    _, unsigned_row = _row(old, 4, unsigned=True)
    vouched = {_entry(old, vouched_obj), _entry(old, {**moved_obj, "parent_ref": _oid(901)})}

    # Vouched, signed by another key, unsigned: nothing left out.
    asyncio.run(sync._require_vouched(_Cur([vouched_row, foreign_row, unsigned_row]), M, pk, vouched))
    # The vouched version under another parent is not the one the old key signed.
    with pytest.raises(ApiError) as refused:
        asyncio.run(sync._require_vouched(_Cur([vouched_row, moved_row, unsigned_row]), M, pk, vouched))
    assert refused.value.status_code == 409 and _oid(2) in str(refused.value.detail)
    asyncio.run(sync._require_vouched(_Cur([moved_row]), M, pk, vouched | {_entry(old, moved_obj)}))
    assert set(asked) == {"server_rotation_unvouched"}


def test_a_core_that_leaves_an_object_out_refuses_the_rotation(monkeypatch):
    old = SigningKey(bytes([7]) * 32)
    fields, row = _row(old, 1)
    message = key_vouchers.core.signed_message(**fields).hex()
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: [{"index": 0, "message": message}])
    with pytest.raises(ApiError):
        asyncio.run(sync._require_vouched(_Cur([row]), M, bytes(old.verify_key), {_entry(old, fields)}))
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: None)
    with pytest.raises(ValueError, match="not a list"):
        asyncio.run(sync._require_vouched(_Cur([row]), M, bytes(old.verify_key), set()))


def test_the_server_s_copies_are_gone():
    below = inspect.getsource(sync._is_below)
    assert "server_is_below" in below and "return True" not in below and "seen" not in below
    vouched = inspect.getsource(sync._require_vouched)
    assert "server_rotation_unvouched" in vouched and "object_entry" not in vouched and ") in vouched" not in vouched
