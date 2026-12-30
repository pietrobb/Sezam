"""Review 10 section 7 point 7: Docker smoke and the kill switch's acceptance
tests on every push.

The docker job built what compose deploys only since N2; the kill switch's
tests ran with the rest but a missing dependency skipped them silently
(importorskip of PySide6, OpenSSL, pyftpdlib). tests/acceptance.py names
them; with SEZAM_REQUIRE_ACCEPTANCE=1, set in the CI python job, their skips
fail, except a skipif marker's choice of platform.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")


def _acceptance():
    from tests import acceptance

    return acceptance


def _job(name: str) -> str:
    return WORKFLOW.split(f"\n  {name}:\n", 1)[1].split("\n\n  ", 1)[0]


def test_the_docker_smoke_runs_on_every_push():
    job = _job("docker")
    assert "if: github.event_name != 'schedule'" in job
    assert "docker compose up -d --build --wait" in job
    assert "curl -fsS http://127.0.0.1:8000/api/meta" in job


def test_the_python_job_requires_the_acceptance_tests():
    job = _job("python-half")
    assert "if: github.event_name != 'schedule'" in job
    assert 'SEZAM_REQUIRE_ACCEPTANCE: "1"' in job
    for name in _acceptance().KILL_SWITCH:
        assert (ROOT / "tests" / name).is_file(), name


PROBE = """import sys

import pytest


def test_missing_dependency():
    pytest.importorskip("sezam_no_such_module")


@pytest.mark.skipif(sys.platform != "nowhere", reason="the other platform")
def test_other_platform():
    pass
"""


def _run(tmp_path, required: bool) -> str:
    (tmp_path / "conftest.py").write_text(
        "from tests.conftest import pytest_make_collect_report, pytest_runtest_makereport  # noqa: F401\n",
        encoding="utf-8",
    )
    (tmp_path / "test_ai_s1a_kill_switch.py").write_text(PROBE, encoding="utf-8")
    (tmp_path / "test_ai_s1c_status.py").write_text(
        'import pytest\n\npytest.importorskip("sezam_no_such_module")\n', encoding="utf-8")
    (tmp_path / "test_other.py").write_text(PROBE, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")]))
    env.pop("SEZAM_REQUIRE_ACCEPTANCE", None)
    if required:
        env["SEZAM_REQUIRE_ACCEPTANCE"] = "1"
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "--continue-on-collection-errors", str(tmp_path)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120,
    )
    return done.stdout.strip().splitlines()[-1]


def test_a_skipped_acceptance_test_fails_when_required(tmp_path):
    summary = _run(tmp_path, required=True)
    # the runtime skip and the skipped file fail; the platform's skipif and
    # every skip outside the list stay skips
    assert "1 failed" in summary and "1 error" in summary and "3 skipped" in summary, summary


def test_without_the_setting_they_are_skips(tmp_path):
    summary = _run(tmp_path, required=False)
    assert "failed" not in summary and "error" not in summary and "5 skipped" in summary, summary
