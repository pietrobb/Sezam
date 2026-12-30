"""Tooling regressions for code review HEAD 2c7e809, section 4 (T1, T6)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _pins(lines) -> dict[str, str]:
    pins = {}
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)(\[[^\]]+\])?==(\S+)", line)
        assert match, f"unpinned requirement: {line!r}"
        pins[match.group(1).lower()] = match.group(3)
    return pins


def test_t1_dev_extras_cover_everything_the_test_suite_imports():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev = _pins(project["project"]["dependencies"])
    dev.update(_pins(project["project"]["optional-dependencies"]["dev"]))

    for tool in ("pytest", "pytest-asyncio", "httpx", "ruff"):
        assert tool in dev, tool
    server = _pins((ROOT / "server" / "requirements.in").read_text(encoding="utf-8").splitlines())
    for name, version in server.items():
        assert dev.get(name) == version, f"{name}: dev={dev.get(name)} server={version}"


def test_the_package_pins_the_core_it_is_built_with():
    """CI run 46138332361: the core went to 0.3.0 (core/py) while the package
    still pinned 0.2.0, so `pip install -e .` after `pip install ./core/py`
    looked for 0.2.0 on PyPI and every Python job stopped before a test."""
    from sezam.teamlog import CORE_VERSION

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    binding = tomllib.loads((ROOT / "core" / "py" / "pyproject.toml").read_text(encoding="utf-8"))
    pinned = _pins(project["project"]["dependencies"])["sezam-sync-core"]
    assert pinned == binding["project"]["version"] == CORE_VERSION


def test_t6_ruff_is_configured_and_clean():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "S110" in project["tool"]["ruff"]["lint"]["select"]

    ruff = [sys.executable, "-m", "ruff"]
    if subprocess.run([*ruff, "--version"], capture_output=True).returncode != 0:
        if not shutil.which("ruff"):
            pytest.skip("ruff is not installed (pip install -e .[dev])")
        ruff = ["ruff"]
    result = subprocess.run(
        [*ruff, "check", "--no-cache", "--output-format", "concise"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# ── AI broker TODO section 11 (O4): CI ──

WORKFLOW = ROOT / ".github" / "workflows" / "tests.yml"


def _web_scripts() -> list[Path]:
    return sorted(
        p for p in (ROOT / "web").rglob("*.js") if "vendor" not in p.relative_to(ROOT).parts
    )


def test_o4_ci_runs_ruff_pytest_node_check_and_flutter():
    steps = [line.strip() for line in WORKFLOW.read_text(encoding="utf-8").splitlines()]
    runs = [s.removeprefix("- ").removeprefix("run: ") for s in steps if s.startswith(("- run: ", "run: "))]
    assert "python -m ruff check" in runs
    # Two halves that are the whole suite: tests/test_r17_ci_hygiene.py.
    assert "python -m pytest -q tests/test_r13_*.py" in runs
    assert "python -m pytest -q --ignore-glob='tests/test_r13_*.py'" in runs
    assert "flutter analyze --no-fatal-infos" in runs and "flutter test" in runs
    node = [r for r in runs if "node --check" in r]
    assert node == ["git ls-files 'web/*.js' ':!:web/static/js/vendor/*' | xargs -n1 node --check"]


def _job(name: str) -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(f"\n  {name}:\n")
    following = re.search(r"\n  [a-z][a-z-]*:\n", text[start + 1:])
    return text[start:start + 1 + following.start()] if following else text[start:]


def test_the_commit_check_has_flutter_for_phone_red_lines():
    """CI run 45584285599: the red line of 7bd91ce (SM22c) runs a phone test
    through `flutter test`; the commits job had no flutter, so the test skipped,
    pytest exited 0 and the check reported a red line that passes."""
    commits, python = _job("commits"), _job("python-half")
    version = re.search(r"flutter-version: (\S+)", python).group(1)
    assert "uses: subosito/flutter-action@" in commits
    assert f"flutter-version: {version}" in commits
    assert "libsodium-dev libsqlite3-dev" in commits  # the phone harness loads them directly


def test_only_the_push_run_gates_a_release():
    """RC1 (operator 2026-12-03): the long random runs are informational;
    what stays open of their failures is listed in docs/ZNAME_OBMEDZENIA.md."""
    for name in ("stateful-deep", "stateful-phone", "mutants"):
        assert "continue-on-error: true" in _job(name), name
    for name in ("commits", "python", "host", "docker", "core", "mobile", "mutants-pr"):
        assert "continue-on-error" not in _job(name), name
    assert (ROOT / "docs" / "ZNAME_OBMEDZENIA.md").exists()


def test_the_everyday_scenarios_named_for_a_release_exist():
    """RC1 #527: every file and scenario docs/ZNAME_OBMEDZENIA.md names as a
    release's everyday scenario exists, and the push run may not skip them."""
    from tests import acceptance

    doc = (ROOT / "docs" / "ZNAME_OBMEDZENIA.md").read_text(encoding="utf-8")
    table = doc[doc.index("## Bežné scenáre"):doc.index("## Obnova servera")]
    named = set(re.findall(r"`([a-z0-9_]+(?:\.py)?)`", table))
    files = {n for n in named if n.endswith(".py")}
    assert files == set(acceptance.EVERYDAY)
    for name in files:
        assert (ROOT / "tests" / name).exists(), name
    for name in named - files:
        assert (ROOT / "tests" / "conformance" / f"{name}.json").exists(), name
    assert 'SEZAM_REQUIRE_ACCEPTANCE: "1"' in _job("python-half")


def test_o4_web_scripts_pass_node_check():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    scripts = _web_scripts()
    assert any(p.name == "app.js" for p in scripts)
    for script in scripts:
        result = subprocess.run([node, "--check", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"{script}: {result.stderr}"
