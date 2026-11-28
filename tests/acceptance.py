"""Acceptance tests that must run on every push (review 10 section 7 point 7).

The kill switch's: `sezam ai off` and the GUI switch end the agent's access
whatever the vault, the lock or the broker is doing. With
SEZAM_REQUIRE_ACCEPTANCE=1 (the CI python job) a skip in one of these files
fails, unless a skipif marker on the test chose it (the other platform's
variant); a missing dependency (importorskip) no longer hides them. The
other half, the Docker smoke, is the docker job of .github/workflows/tests.yml.
"""
from __future__ import annotations

import os
from pathlib import Path

KILL_SWITCH = (
    "test_ai_s1a_kill_switch.py",
    "test_ai_s1b_control.py",
    "test_ai_s1c_status.py",
    "test_ai_s1d_gui_switch.py",
    "test_r17_n3_brake_under_held_lock.py",
    "test_r17_a1_locked_brake_anchored.py",
    "test_r17_ai_no_dialog_after_off.py",
    "test_r17_ai_off_ends_agent_logins.py",
    "test_review6_ai_off_agent_logins.py",
    "test_review6_ai_switch_mac.py",
    "test_review7_ai_switch_replay_h6.py",
    "test_review9_ai_off_other_process_connect.py",
    "test_review9_ai_snapshot_switch.py",
    "test_review13_ai_switch_anchor.py",
)


def required(path) -> bool:
    """A skip in this file fails the run."""
    return os.environ.get("SEZAM_REQUIRE_ACCEPTANCE") == "1" and Path(str(path)).name in KILL_SWITCH
