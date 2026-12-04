"""R11-P0-4 (review 11 of de4a8891), phone: taking a restored server's state
set the unsent work aside on one tap. The account password confirms it now.

Runs mobile/test/r11_full_resync_password_test.dart.
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.test_cross_client_password_change import MOBILE, _mobile_build_lock

PHONE_TEST = "test/r11_full_resync_password_test.dart"


def test_the_phone_takes_the_servers_state_only_with_the_password():
    flutter = shutil.which("flutter")
    if flutter is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    with _mobile_build_lock():
        proc = subprocess.run(
            [flutter, "test", "--reporter", "expanded", PHONE_TEST],
            cwd=MOBILE, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
        )
    output = proc.stdout + proc.stderr
    failed = [line for line in output.splitlines() if "[E]" in line][:5]
    assert proc.returncode == 0, "\n".join(failed) + "\n" + output[-3000:]
    assert "All tests passed" in output, output[-2000:]
