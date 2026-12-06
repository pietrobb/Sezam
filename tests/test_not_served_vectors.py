"""R12-N1: tests/vectors/not_served.json through the core as the desktop asks
it (sync_orphans.not_served, from its own rows). What an unsigned list from 0
left out is kept and named; the desktop keeps no rule of its own."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from sezam.vault import sync_core, sync_orphans
from tests.node_support import node_problem
from tests.test_review_web import _run_source

PATH = Path(__file__).parent / "vectors" / "not_served.json"
CASES = json.loads(PATH.read_text(encoding="utf-8"))["cases"]


def desktop_rows(held: list[dict]) -> list[dict]:
    """A case's held objects as the desktop's query gives them (SQLite ints)."""
    return [
        {
            "id": h["id"],
            "object_type": h["object_type"],
            "queued": int(h["queued"]),
            "is_deleted": int(h["is_deleted"]),
            "confirmed": int(h["confirmed"]),
        }
        for h in held
    ]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_case(case):
    assert (
        sync_core.call("not_served", held=case["held"], served=case["served"])
        == case["expect"]
    )


@pytest.mark.skipif(
    node_problem() is not None, reason="node is needed for the page's core"
)
def test_the_page_module_gives_each_case():
    """The core the page loads answers the same; a core mutant must die here too."""
    got = _run_source(
        "",
        "(() => %s.map(c => SezamSyncCore.call('not_served', {held: c.held, served: c.served})))()"
        % json.dumps(CASES),
    )
    assert got == [c["expect"] for c in CASES]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_the_desktop_gives_each_case(case):
    assert (
        sync_orphans.not_served(desktop_rows(case["held"]), set(case["served"]))
        == case["expect"]
    )


def test_the_desktop_has_no_rule_of_its_own():
    body = inspect.getsource(sync_orphans.not_served) + inspect.getsource(
        sync_orphans.OrphansMixin._mark_not_served
    )
    assert 'sync_core.call("not_served"' in body
    for copy in ("not in served", "is_deleted = 0", "is_deleted == 0", "not_queued"):
        assert copy not in body, copy
