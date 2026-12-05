"""Review 11 R11-P1-6: arithmetic in the core that overflowed.

A padded size past u64, push chunk sizes summing past u64, a folder's next
version past i64 and a team log state at the highest seq wrapped silently in
the release core every client runs (a padded size of 0, one push request
past the limit, a revive at the lowest version, a next record numbered
below the first) and panicked in a debug build. Each is refused now, or
answered without wrapping (tests/vectors/core_overflow.json, also
core/tests/overflow_vectors.rs).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import sezam_sync_core

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "tests" / "vectors" / "core_overflow.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_the_core_does_not_wrap(case):
    out = json.loads(sezam_sync_core.call(case["op"], case["input"]))
    if case.get("refused"):
        assert "error" in out and out["error"] != "internal", out
    else:
        assert out == {"ok": case["ok"]}
