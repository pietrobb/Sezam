"""CI run 48555357438 (PR #33): cargo audit refused serde_json 1.0.154 in the
core's lock (RUSTSEC-2026-0649, -0650, -0659: a RawValue from a map skips
validation, untrusted JSON can overflow the stack; fixed in 1.0.157), and
serde 1.0.229 is yanked. Every lock of the core pins a fixed version."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ("core/Cargo.lock", "core/ffi/Cargo.lock", "core/py/Cargo.lock")
FLOOR = {"serde_json": (1, 0, 157), "serde": (1, 0, 230)}


def _versions(lock: str) -> dict[str, tuple[int, ...]]:
    text = (ROOT / lock).read_text(encoding="utf-8")
    found = re.findall(r'^name = "([\w-]+)"\r?\nversion = "(\d+)\.(\d+)\.(\d+)"', text, re.M)
    return {name: tuple(map(int, parts)) for name, *parts in found}


@pytest.mark.parametrize("lock", LOCKS)
def test_the_core_locks_no_serde_json_with_a_known_advisory(lock):
    versions = _versions(lock)
    for name, floor in FLOOR.items():
        assert versions[name] >= floor, (lock, name, versions[name])
