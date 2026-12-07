"""Review 11 (de4a8891) part 5, S3, R11-P2-1c: the server's decisions around
a restored log and personal trees are the core's.

server/app/team_log.py walked a member's own rotations (_own_rotations,
_after) and judged the restored keys (_refuse_restored_keys) and the restore
uploader's team admin (_uploader_team_admin) itself; server/app/personal_tree.py
walked to a folder's top and judged its owner (tree_owner). One copy now:
core/src/server.rs, on the shared vectors tests/vectors/server_rules.json
(tests/server_rule_vectors.py, the server's rule on 7db7425). The server is
run on the vectors and must answer as the core does, through the core.
"""

from __future__ import annotations

import asyncio
import inspect
import json

import pytest

from server.app import personal_tree, team_log
from sezam import teamlog
from sezam.vault import sync_core
from tests.server_rule_vectors import VECTORS_PATH, build_vectors, dump

VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_the_vectors_are_the_ones_the_generator_writes():
    assert VECTORS_PATH.read_text(encoding="utf-8") == dump(build_vectors())


def _input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect")}


def _teams(case: dict) -> dict:
    return {side: VECTORS["teams"][case[side]] if case[side] is not None else None
            for side in ("before", "current")}


def test_the_core_makes_the_server_s_rules():
    for case in VECTORS["restored_keys"]:
        assert sync_core.call("server_restored_keys_refusal", **_input(case)) == case["expect"], case["name"]
    for case in VECTORS["uploader_admin"]:
        given = {**_input(case), **_teams(case)}
        assert sync_core.call("server_uploader_team_admin", **given) == case["expect"], case["name"]
    for case in VECTORS["tree_owner"]:
        assert sync_core.call("server_tree_owner", **_input(case)) == case["expect"], case["name"]


@pytest.fixture
def asked(monkeypatch):
    out = []
    real = team_log.core_rule
    monkeypatch.setattr(team_log, "core_rule", lambda op, **kw: out.append(op) or real(op, **kw))
    return out


def _state(member_id: str, keys, role: str, active: bool) -> teamlog.TeamState:
    return teamlog.TeamState(members={member_id: teamlog.Member(member_id, keys[0], keys[1], role, active)})


def test_the_server_asks_the_core_about_restored_keys(asked):
    for case in VECTORS["restored_keys"]:
        b, a, m = case["before"], case["account"], case["member_id"]
        before = _state(m, (b["signing_pk"], b["encryption_pk"]), "admin" if b["admin"] else "member", True) \
            if b else teamlog.TeamState()
        current = _state(m, case["current_keys"], "member", case["current_active"])
        row = None if a is None else (
            "active" if a["active"] else "disabled", False,
            None if a["signing_pk"] is None else bytes.fromhex(a["signing_pk"]),
            None if a["encryption_pk"] is None else bytes.fromhex(a["encryption_pk"]),
        )
        got = team_log.restored_keys_refusal(
            m, before, case["bodies"], [{"admin": s} for s in case["step_admin"]], row, current,
            locked=case["locked"], uploader_team_admin=case["uploader_team_admin"])
        assert got == case["expect"], case["name"]
    assert set(asked) == {"server_restored_keys_refusal"}


def test_the_server_asks_the_core_about_the_restore_uploader(asked):
    teams = {name: teamlog.TeamState.from_core(t) for name, t in VECTORS["teams"].items()}
    for case in VECTORS["uploader_admin"]:
        u = case["uploader"]
        row = None if u is None else ("active" if u["active"] else "disabled", u["cached_admin"])
        before = teams[case["before"]] if case["before"] is not None else None
        got = team_log._uploader_team_admin(row, before, teams[case["current"]], case["user_id"])
        assert got is case["expect"], case["name"]
    assert set(asked) == {"server_uploader_team_admin"}


def test_the_server_asks_the_core_whose_personal_tree_it_is(asked, monkeypatch):
    for case in VECTORS["tree_owner"]:
        reads = []

        async def node_row(cur, node_id, cache, case=case, reads=reads):
            reads.append(node_id)
            row = case["nodes"].get(node_id)
            return tuple(row) if row else None

        async def ever_admin(cur, owner_id, cache, case=case):
            return case["ever_admin"].get(owner_id, True)

        monkeypatch.setattr(personal_tree, "node_row", node_row)
        monkeypatch.setattr(personal_tree, "ever_admin", ever_admin)
        got = asyncio.run(personal_tree.tree_owner(None, case["node_id"], {}))
        assert got == case["expect"], case["name"]
        assert len(reads) <= personal_tree._MAX_DEPTH
    assert set(asked) == {"server_tree_owner"}


def test_the_server_s_copies_are_gone():
    assert not hasattr(team_log, "_own_rotations") and not hasattr(team_log, "_after")
    keys = inspect.getsource(team_log._refuse_restored_keys)
    assert "restored_keys_refusal(" in keys and "_after(" not in keys and "keys <=" not in keys
    uploader = inspect.getsource(team_log._uploader_team_admin)
    assert "server_uploader_team_admin" in uploader and "admin_by(" not in uploader and "is_admin(" not in uploader
    # R12-INV2 (capability run 907): who may put back a revoked author's records.
    revoked = inspect.getsource(team_log._refuse_revoked_authors) + inspect.getsource(team_log.revoked_author_refusal)
    assert "revoked_author_refusal(" in revoked and "server_revoked_author_refusal" in revoked
    assert "admin_by(" not in revoked and "is_admin" not in revoked and "uploader[1]" not in revoked.split("core_rule(")[0]
    owner = inspect.getsource(personal_tree.tree_owner)
    assert "server_tree_owner" in owner and "is_personal_root" not in owner and "return owner" not in owner
