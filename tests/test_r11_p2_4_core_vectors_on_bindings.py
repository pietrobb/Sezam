"""Review 11 R11-P2-4: the core's mutants run against the Python and web
vector tests too, not only cargo test.

Built into the Python binding and the web module, T1 and P2 (tombstones,
asked of the core only by core/tests/authority_tombstone.rs) and P1 (a
personal root sealed with a team key: the desktop's walk skips team keys,
the page passes none) survived: no vector reached them through either
binding. These run the same vectors through both, as the clients load them.
"""

from __future__ import annotations

import json
from pathlib import Path

from sezam.vault import sync_core
from tests.authority_tombstone_vectors import VECTORS_PATH as TOMBSTONE_PATH
from tests.authority_tombstone_vectors import build_vectors, dump
from tests.test_review_web import _run_source, pytestmark  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
TOMBSTONES = json.loads(TOMBSTONE_PATH.read_text(encoding="utf-8"))["cases"]
PERSONAL_TREES = json.loads((ROOT / "tests" / "vectors" / "personal_tree.json").read_text(encoding="utf-8"))["cases"]


def _personal_input(case: dict) -> dict:
    return {"objects": case["objects"], "own_user_id": case["own_user_id"], "team_keys": case["team_keys"]}


def _on_the_page(calls: list[tuple[str, dict]]) -> list:
    script = "(() => %s.map(([op, args]) => SezamSyncCore.call(op, args)))()" % json.dumps(calls)
    return _run_source("", script)


def test_the_builder_still_produces_the_stored_tombstone_vectors():
    assert dump(build_vectors()) == TOMBSTONE_PATH.read_text(encoding="utf-8")


def test_the_python_binding_answers_the_tombstone_vectors():
    for case in TOMBSTONES:
        out = sync_core.call("authority_unauthorized_writes", **case["input"])
        assert out[case["field"]] == case["expect"], case["name"]


def test_the_web_module_answers_the_tombstone_vectors():
    got = _on_the_page([("authority_unauthorized_writes", c["input"]) for c in TOMBSTONES])
    for case, out in zip(TOMBSTONES, got, strict=True):
        assert out[case["field"]] == case["expect"], case["name"]


def test_the_python_binding_answers_the_personal_tree_vectors():
    assert any(c["team_keys"] for c in PERSONAL_TREES)
    for case in PERSONAL_TREES:
        assert sync_core.call("authority_personal_tree", **_personal_input(case)) == case["expect"], case["name"]


def test_the_web_module_answers_the_personal_tree_vectors():
    got = _on_the_page([("authority_personal_tree", _personal_input(c)) for c in PERSONAL_TREES])
    for case, out in zip(PERSONAL_TREES, got, strict=True):
        assert out == case["expect"], case["name"]
