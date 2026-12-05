"""R11-P0-1: tests/vectors/lost_by_server.json through the core as the desktop
asks it, and through the page's WASM core, which saves what a restored server
lost (saveWebServerTakeover)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sezam.vault import sync_core
from tests.node_support import node_problem
from tests.test_review_web import _run_source
from tests.test_team_log_web_pull import TEAMLOG_JS

PATH = Path(__file__).parent / "vectors" / "lost_by_server.json"
CASES = json.loads(PATH.read_text(encoding="utf-8"))["cases"]
APP_JS = PATH.parents[2] / "web" / "static" / "js" / "app.js"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_case(case):
    assert sync_core.call("lost_by_server", held=case["held"], served=case["served"]) == case["expect"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page's core")
def test_the_page_gives_each_case():
    got = _run_source(TEAMLOG_JS, """(async () => {
        const out = {};
        for (const c of %s) {
            out[c.name] = globalThis.SezamSyncCore.call('lost_by_server', { held: c.held, served: c.served });
        }
        return out;
    })()""" % json.dumps(CASES))
    assert got == {c["name"]: c["expect"] for c in CASES}


def test_the_page_has_no_rule_of_its_own():
    # Review 12 N3: the page's function (lostByServer) runs on these vectors
    # in tests/test_core_differential.py; the takeover asks it.
    text = APP_JS.read_text(encoding="utf-8")

    def body(head: str) -> str:
        start = text.index(head)
        return text[start:text.index("\n}\n", start)]

    assert "lostByServer(" in body("async function saveWebServerTakeover(")
    rule = body("function lostByServer(")
    assert "'lost_by_server'" in rule
    for copy in ("version <", "version >", ".version) <", ".version) >", "hash ==", "hash !="):
        assert copy not in rule, copy
