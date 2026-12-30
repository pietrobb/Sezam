"""No test file that stays takes anything from a test file that goes.

Package X takes the old recovery after a loss out of the programs step by step
(docs/SIMPLIFICATION.md, step 4). These test files have no other subject and are
deleted whole, each in the commit that deletes what it tests, and not before.
Whoever deletes one must not break a living test with it: what several files
need lives in support files (``restored_team``, ``keys_changed_elsewhere``,
``honest_team_log``, ``story_of_a_handover``, ``page_left_a_log``,
``old_copies_served``, ``a_team``).

A name stays in the list after its file is gone, so that nobody brings it back
as something others need. The commit that ends package X deletes this test.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# tests/test_<name>.py. 3 of the 73 files the design counts were gone before this
# list was made: gc_revival_not_equivocation_sm8,
# r13_i19_held_delete_the_server_collected, r13_i25_member_holds_a_collected_delete.
GOES = set("""
    inv1_restore_admin_from_log inv2_restore_within_append inv8_forget_acts_only_on_lost
    lost_log_put_back_over_two_rotations_sm21 r11_p1_2_cheap_refusals_first r12_cursor_never_past_the_head
    r12_full_resync_keeps_keys_the_log_names r12_inv2_revoked_author_restore
    r12_seed120504_off_waits_for_the_sibling_rotation r12_seed120504_rejoin_after_a_queued_removal
    r12_tl2_rejoin_equivocation r13_d13_sae1_saved_copy_holds_it r13_d15_sa_lost_rekey_record
    r13_d26_sa_reseed_behind_the_log r13_f1114_rejoin_resumes r13_fork_given_up_follow_server
    r13_fork_over_passed_rotations r13_fork_role_handed_after_restore r13_i10_reseed_without_the_founder
    r13_i18_member_the_backup_does_not_know r13_int9_web_lost_rekey_refused_apart
    r13_one_way_handover_after_restore r13_passed_rotations_rule r13_phone_follow_server_after_restore
    r13_phone_sign_in_waits_for_a_rotation r13_refused_grant_of_a_removed_member
    r13_rekey_without_absent_members r13_remade_grant_waits_in_the_queue r13_restore_item_under_lost_key
    r13_restore_meets_grant_key r13_restore_phone_next_key r13_restore_requeued_rekey r13_rotated_and_back
    r13_sa3_rejoin_drops_lost_servers_holds r13_stale_reseeder_keeps_removals r13_token_from_before_the_account
    r13_web_follow_server_after_restore r13_web_follow_server_only_for_lost_changes
    r13_web_set_aside_held_not_lost r13_x1_rejoin_replaced_copy_saved r15_restore_within_append
    r15_web_forget_with_queue r17_l_phone_settings_judge r17_l_restore_parts r17_l_web_forget_keeps_personal
    r17_n8_fork_removal r18_deep_reseed_after_rotation r18_deep_reseed_pending_rotation r18_h1_sibling_fork
    r18_l6_withdrawn_per_device r18_l9_invite_after_lost_log r18_m7_reseed_unknown_target
    r18_m9_resync_retired_key_envelope r18_reseed_identity_archives r19_audit_signer_not_rejoined
    reseal_after_archive_pruned reseed_sends_every_named_key restore_keeps_rekey_dek_sm50
    restore_resends_lost_keys restore_resends_no_envelope_to_a_removed_member review10_readmit
    review10_rejoin_phone review10_restore_before_member review11_rejoin_name_taken review13_forget_pin_web
    review13_phone_forget_pin review6_dek_lost_by_restore_resent_sm87 review8_reseed_after_rollback
    rotation_reply_lost_then_log_lost_sm19 team_log_fork_follow_vectors
""".split())
# mobile/test/<name>_test.dart
GOES_PHONE = set("""
    phone_rejoin_after_restore review11_phone_rejoin_name_taken r13_phone_follow_server
    r13_phone_fork_way_out_named r16_fork_following review13_phone_forget_pin team_log_forget_acts_vectors
    r17_l_restore_parts r17_n9_remake_kept team_log_fork_follow_vectors team_log_passed_rotations_vectors
    r17_l_settings_judge_no_write r11_team_log_required
""".split())


def _takes_from(source: str) -> set[str]:
    """The modules of ``tests`` this file imports, or changes for a while by
    their name in a text (``monkeypatch.setattr("tests.test_x.y", ...)``)."""
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            names |= {f"{node.module}.{alias.name}" for alias in node.names}
        elif isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            names.add(node.value)
    return {found.group(1) for name in names if (found := re.match(r"tests\.test_(\w+)", name))}


def test_no_living_file_takes_from_one_that_goes():
    needed = {}
    for folder in ("tests", "scripts"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            if path.stem.removeprefix("test_") in GOES:
                continue
            if taken := _takes_from(path.read_text(encoding="utf-8-sig")) & GOES:
                needed[path.relative_to(ROOT).as_posix()] = sorted(taken)
    assert not needed, "move what they need into a support file first"


def test_no_living_file_of_the_phone_takes_from_one_that_goes():
    needed = {}
    for path in sorted((ROOT / "mobile" / "test").rglob("*.dart")):
        if path.stem.removesuffix("_test") in GOES_PHONE:
            continue
        imports = re.findall(r"^(?:import|part|export) '([^']+)'", path.read_text(encoding="utf-8"), re.M)
        if taken := {Path(name).stem.removesuffix("_test") for name in imports} & GOES_PHONE:
            needed[path.name] = sorted(taken)
    assert not needed


def test_the_test_sees_each_way_to_take_something():
    """A check that finds nothing must be able to find something."""
    for line in ("from tests.test_x import a", "import tests.test_x as m", "from tests import test_x",
                 'def f():\n    from tests.test_x import a', 'patch("tests.test_x.a", None)'):
        assert _takes_from(line) == {"x"}, line
    assert _takes_from("from tests.x import a  # tests.test_y") == set()
