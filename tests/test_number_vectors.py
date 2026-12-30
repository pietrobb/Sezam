"""tests/vectors/numbers.json: the numbers of SPEC G6 and which of two login
records counts, through the core as the desktop and the server ask it, and
through the page's WASM core. core/tests/number_vectors.rs runs them too, and
what the rules promise with a million random values."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sezam.vault import sync_core
from tests.node_support import node_problem
from tests.test_review_web import _run_source
from tests.test_team_log_web_pull import TEAMLOG_JS

NUMBERS = json.loads((Path(__file__).parent / "vectors" / "numbers.json").read_text(encoding="utf-8"))
CASES = [(op, case) for op in ("next_number", "number_allowed", "login_step") for case in NUMBERS[op]]


def _input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "line", "expect")}


@pytest.mark.parametrize(("op", "case"), CASES, ids=[f"{op}-{case['name']}" for op, case in CASES])
def test_each_case(op, case):
    assert sync_core.call(op, **_input(case)) == case["expect"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for teamlog.js")
def test_the_page_gives_each_case():
    got = _run_source(TEAMLOG_JS, """(async () => %s.map(
        ([op, input]) => globalThis.SezamSyncCore.call(op, input)))()""" % json.dumps(
            [[op, _input(case)] for op, case in CASES]))
    assert got == [case["expect"] for _, case in CASES]
