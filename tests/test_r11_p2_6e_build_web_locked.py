"""Review 11 part 5.6 (R11-P2-6e): core/build_web.py builds the web module
with ``cargo build --locked``. Without it cargo was free to resolve newer
crates than core/Cargo.lock names, so the committed module could come from
dependencies nobody reviewed and CI's rebuild could differ from it."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

BUILD_WEB = Path(__file__).resolve().parents[1] / "core" / "build_web.py"


class _Stop(Exception):
    pass


def test_the_web_module_is_built_from_the_lock_file(monkeypatch):
    spec = importlib.util.spec_from_file_location("build_web", BUILD_WEB)
    build_web = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build_web)
    ran: list[list[str]] = []

    def run(argv, **_kwargs):
        ran.append(list(argv))
        raise _Stop

    monkeypatch.setattr(build_web.subprocess, "run", run)
    with pytest.raises(_Stop):
        build_web.main()
    assert ran[0][:2] == ["cargo", "build"], ran
    assert "--locked" in ran[0], ran
