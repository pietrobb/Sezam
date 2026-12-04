"""INV-7 rule 3 with S6 (cd1157b): while the team log is refused the phone
keeps its personal tree, also what it wrote before the vault was connected
(owner 'local', no verified signer). The core judges those rows as this
account's; without a log another account's would not show.

Runs mobile/test/inv7_trust_records_test.dart and
inv7_unlock_never_blocked_test.dart (each creates an entry in the personal
root after an unlock with a refused log).
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tests.test_cross_client_password_change import MOBILE, _mobile_build_lock

PHONE_TESTS = ["test/inv7_trust_records_test.dart", "test/inv7_unlock_never_blocked_test.dart"]


def test_a_refused_log_keeps_the_phones_own_rows_from_before_it_was_connected():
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
