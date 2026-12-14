"""R1 (plan WP2): tests/vectors/key_store.json through the core as the desktop
asks it (key_store.held_key_use); the desktop keeps no rule of its own."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sezam.vault import key_store
from tests.key_store_vectors import vectors

PATH = Path(__file__).parent / "vectors" / "key_store.json"
VECTORS = json.loads(PATH.read_text(encoding="utf-8"))


def test_the_file_is_what_the_builder_writes():
    assert VECTORS == vectors(), "run python -m tests.key_store_vectors"


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_each_case(case):
    assert key_store.held_key_use(case["entry"], case["named"], case["user"]) == case["expect"]


@pytest.mark.parametrize("case", VECTORS["refused"], ids=lambda c: c["name"])
def test_what_the_core_cannot_read_is_refused(case):
    with pytest.raises(ValueError):
        key_store.held_key_use(case["entry"], case["named"], case["user"])
