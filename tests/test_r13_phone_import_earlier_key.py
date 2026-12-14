"""Review 13 (06c2adf) recommendation 4, the phone: a file of unsent changes
saved before the account rotated its identity imported nothing, each row
checked only against today's signing key. An earlier key of this account (the
verified key ring or the trusted team log) now counts; a stranger's does not.

Runs mobile/test/r13_import_earlier_key_test.dart.
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.test_cross_client_password_change import MOBILE, _mobile_build_lock

PHONE_TESTS = ["test/r13_import_earlier_key_test.dart"]


def test_the_phone_imports_a_file_signed_by_an_earlier_key():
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
