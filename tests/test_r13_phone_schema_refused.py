"""Review 13 (06c2adf) item 2 / recommendation 1, the phone: a vault database
of an older Sezam was shown as an unlock error under the password field; the
unlock now names the refusal and the lock screen opens a page of its own.

Runs mobile/test/r13_schema_refused_screen_test.dart.
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.test_cross_client_password_change import MOBILE, _mobile_build_lock

PHONE_TESTS = ["test/r13_schema_refused_screen_test.dart"]


def test_the_phone_refuses_an_older_vault_on_a_page_of_its_own():
    flutter = shutil.which("flutter")
    if flutter is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    with _mobile_build_lock():
        proc = subprocess.run(
            [flutter, "test", "--reporter", "expanded", *PHONE_TESTS],
            cwd=MOBILE, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
        )
    output = proc.stdout + proc.stderr
    failed = [line for line in output.splitlines() if "[E]" in line][:5]
    assert proc.returncode == 0, "\n".join(failed) + "\n" + output[-3000:]
    assert "All tests passed" in output, output[-2000:]
