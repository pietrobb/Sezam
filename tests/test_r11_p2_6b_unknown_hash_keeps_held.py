"""Review 11 R11-P2-6b: an empty hash at the version held is "not known".

core/src/pull.rs against_held answered Same when either hash was empty, and
the page and the phone store the pulled copy again on Same: another copy of
the version held, served without a hash, replaced it. Not known keeps the
copy held (keep_held); it proves no equivocation, so nothing is reported."""
from __future__ import annotations

import pytest

from sezam.vault import sync_core


def _decide(held_hash: str, pulled_hash: str) -> str:
    return sync_core.call(
        "against_held", gc_floor_seq=0,
        items=[{"held": {"version": 3, "hash": held_hash, "is_deleted": False, "queued": False, "commit_seq": 9},
                "pulled": {"version": 3, "hash": pulled_hash}}],
    )[0]


@pytest.mark.parametrize("held_hash, pulled_hash", [("", "c"), ("c", ""), ("", "")])
def test_a_copy_whose_hash_is_not_known_leaves_the_held_one(held_hash, pulled_hash):
    assert _decide(held_hash, pulled_hash) == "keep_held"


def test_known_hashes_decide_as_before():
    assert _decide("c", "c") == "same"
    assert _decide("c", "d") == "equivocation"
