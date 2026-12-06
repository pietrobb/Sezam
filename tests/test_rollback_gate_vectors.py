"""R11-P0-4: tests/vectors/rollback_gate.json (and review 12's next_cursor.json)
through the core as the desktop asks it, and through the page's WASM core."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sezam.vault import sync_core
from tests.node_support import node_problem
from tests.test_review_web import _run_source
from tests.test_team_log_web_pull import TEAMLOG_JS

PATH = Path(__file__).parent / "vectors" / "rollback_gate.json"
CASES = json.loads(PATH.read_text(encoding="utf-8"))["cases"]


def _input(case):
    return {k: case[k] for k in ("checkpoint", "reply", "rollback_pending", "recheck")}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_case(case):
    assert sync_core.call("gate", **_input(case)) == case["expect"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page's core")
def test_the_page_gives_each_case():
    got = _run_source(TEAMLOG_JS, """(async () => {
        const out = {};
        for (const c of %s) {
            out[c.name] = globalThis.SezamSyncCore.call('gate', {
                checkpoint: c.checkpoint, reply: c.reply,
                rollback_pending: c.rollback_pending, recheck: c.recheck,
            });
        }
        return out;
    })()""" % json.dumps(CASES))
    assert got == {c["name"]: c["expect"] for c in CASES}


CURSOR = json.loads((PATH.parent / "next_cursor.json").read_text(encoding="utf-8"))["cases"]


def _cursor_input(case):
    return {k: case[k] for k in ("last_seq", "max_commit_seq", "gc_floor_seq", "head_commit_seq")}


@pytest.mark.parametrize("case", CURSOR, ids=lambda c: c["name"])
def test_each_cursor_case(case):
    assert sync_core.call("next_cursor", **_cursor_input(case)) == case["expect"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page's core")
def test_the_page_gives_each_cursor_case():
    got = _run_source(TEAMLOG_JS, """(async () => {
        const out = {};
        for (const c of %s) out[c.name] = globalThis.SezamSyncCore.call('next_cursor', c.input);
        return out;
    })()""" % json.dumps([{"name": c["name"], "input": _cursor_input(c)} for c in CURSOR]))
    assert got == {c["name"]: c["expect"] for c in CURSOR}
