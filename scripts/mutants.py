"""Mutation check (review e443cbc P2): every mutant here must be killed.

The review's agent reverted reported fixes and planted similar faults in a copy
of the code; its mutants never reached the repo, so they are rebuilt here from
its description: ``revert`` undoes a fix of a reported finding, ``open`` turns
a refusal into "allow when unsure", ``branch`` breaks the same rule in another
branch of the same code (the other client, append vs restore).

Each mutant replaces one exact piece of code (it must occur once, else the
mutant no longer fits the code and the check fails) and names the tests that
must fail on it. A mutant is killed only when pytest fails (exit 1); passing
tests, a run past the timeout, or an error that is not a test failure, fail the
check. A test for a hang must bound it itself (test_r15_rotation_cycle.py).

    python scripts/mutants.py                 # all, in a scratch worktree of HEAD
    python scripts/mutants.py --only R1 R2    # some
    python scripts/mutants.py --pr            # the pull request subset (PR)
    python scripts/mutants.py --push          # the push subset (PUSH, the python-half job)
    python scripts/mutants.py --list
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Mutant:
    name: str
    kind: str  # revert | open | branch
    path: str
    old: str
    new: str
    tests: tuple[str, ...]
    why: str
    # Review 11 R11-P2-4: a core mutant is killed on each side, not only by
    # cargo test: these pytest tests run on the Python binding built from
    # the mutated core, and on the web module built from it, and fail too.
    py: tuple[str, ...] = ()
    web: tuple[str, ...] = ()


SERVER = "server/app/team_log.py"
KC = "src/sezam/vault/key_change.py"
KCO = "src/sezam/vault/org_recovery_server.py"
KCS = "src/sezam/vault/sync_client.py"
KCT = "tests/test_key_change_cut_everywhere.py::"
KCKEEP = "tests/test_key_change_keeps_the_last_copy.py::"
KCL = "tests/test_lost_key_change_goes_out_again.py::"
KCR = "tests/test_org_recovery_in_one_request.py::"
KCV = "tests/test_key_change_in_one_request_server.py::"
KCP = "tests/test_page_password_change.py::"
KCPS = "tests/test_page_printed_shares.py::"
KCJ = "web/static/js/app.js"
UKT = "tests/test_unknown_fields_are_kept.py::"
DPT = "tests/test_decide_pulled_vectors.py::"
OTT = "tests/test_own_unsent_text_opens.py::"
KCD = "tests/test_phone_password_change.py::"
KCDS = "mobile/lib/services/sync_service.dart"
KCDA = "mobile/lib/services/auth_service.dart"
KCDK = "mobile/lib/services/key_rotation.dart"
DOKF = "tests/test_dead_own_key_shuts_nothing.py::"
DOKP = "tests/test_page_dead_own_key.py::"
DOKD = "tests/test_phone_dead_own_key.py::"
PHONE_ASKS_FOR_ALL = ("tests/test_phone_list_from_0_names_what_it_leaves_out.py::"
                      "test_what_was_typed_and_not_sent_stays_when_the_phone_asks_for_the_whole_list")
SEAL = "tests/test_a_public_key_nothing_can_be_sealed_to.py::"
DATABASE = "server/app/database.py"
WHOLE = "server/app/whole.py"
S1W = "tests/test_s1_whole_database.py"
S1U = "tests/test_s1_upgrade.py"
# The team log's rules are the Rust core's, once for every side
# (docs/CORE_UNIFICATION.md); its mutants are killed by its cargo tests.
REPLAY = "core/src/teamlog/replay.rs"
# The server's restore rules (R11-P2-1c): run by the server alone, so their
# mutants have no web side.
SERVER_CORE = "core/src/server.rs"
SERVER_VECTORS = ("server_rules_vectors",)
RULES = "core/src/teamlog/rules.rs"
NUMBER = "core/src/number.rs"
NUMBER_VECTORS = ("number_vectors",)
NUV = "tests/test_number_vectors.py::"
NUS = "tests/test_numbers_server.py::"
CORE_VECTORS = ("team_log_vectors",)
# The restore reverts are checked by the INV-2 property test alone: at the
# per-push setting it has to find each of them (the review: 1 of 4); R6 only
# with its scripted tests.
INV2 = ("tests/test_inv2_restore_within_append.py",)
TEAM_LOG_SM = ("tests/test_sync_state_machine.py::test_sync_state_machine_team_log",)
WEB = ("tests/test_team_log_web.py",)
# The server's own team log tests: the INV-2 property asks the append path
# itself, so a fault in a check both paths share needs these too.
SERVER_TL = (
    "tests/test_team_log_server.py", "tests/test_team_log_server_push.py",
    "tests/test_r15_restore_within_append.py", "tests/test_review13_team_log_restore_admin_only.py",
    "tests/test_review14_team_log_restore_forged_genesis.py", "tests/test_review9_team_log_restore.py",
)

SAT = "tests/test_r13_web_set_aside_held_not_lost.py"
I16C = "tests/test_r13_i16_imported_conflict_is_the_users.py"
I16S = "tests/test_r13_i16_lying_server_takes_the_queue.py"
RWT = "tests/test_r13_sign_in_waits_for_a_rotation.py"
WOT = "tests/test_r13_waiting_rotation_over_a_restored_server.py"
PWL = "tests/test_r13_phone_sign_in_waits_for_the_log.py"
PWR = "tests/test_r13_phone_sign_in_waits_for_a_rotation.py"
TWR = "tests/test_r13_passed_rotations_rule.py"
EK = "tests/test_r13_i22_envelope_of_a_replaced_key.py::"
STORY = "tests/model/replay.py::test_the_program_follows_the_rules"
PLANTED = "tests/model/replay.py::test_a_planted_mistake_turns_the_replay_red"
MBT = "tests/test_r13_i18_member_the_backup_does_not_know.py"
WRT = "tests/test_r13_i21_queued_removal.py"
GLT = "tests/test_r13_i23_grant_changed_before_it_went_out.py"
DEMOTED = "tests/test_r13_demoted_writer_keeps_her_items.py"
MOVED = "tests/test_r13_demoted_writer_moved_item.py"
MOVE_RULE = "tests/test_r13_demoted_writer_move_rule_bindings.py"
HELD_SIGNER = "tests/test_r13_demoted_writer_held_signer.py"
REBASE = "tests/test_r13_web_rebase_over_rekey.py"
REBASE_RULES = "tests/test_r13_web_rebase_over_rekey_rules.py"
KEEP_LIES = "tests/test_r13_web_keep_over_a_lied_version.py"
REBASE_MOVE = "tests/test_r13_web_rebase_over_a_move.py"
REBASE_FORGED_MOVE = "tests/test_r13_web_rebase_over_a_forged_move.py"
TRIALS = "tests/test_r13_web_rebase_trials_throw_page_faults.py"
# web-p7 (web-rebase review 9 N1, P7 and P5): refused copies kept apart.
APART = "tests/test_r13_web_refused_copies_apart.py"
APART_RULES = "tests/test_r13_web_refused_copies_rules.py"
# web-p7 review 1: the takeover, the new item in a moved folder, the desktop under P7.
APART_R1 = "tests/test_r13_web_refused_copies_review1.py"
DESK_BELOW_REFUSED = "tests/test_r13_desktop_conflict_below_refused_folder.py"
KEEP_RULES = f"{APART_RULES}::test_keep_builds_on_the_copy_the_page_holds_and_changes_nothing_else"
RESTORE_RULES = f"{APART_RULES}::test_keep_puts_back_only_a_folder_the_log_refused_and_the_rule_lets_it_write"
RETRY_RULES = f"{APART_RULES}::test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it"
# R1 on the phone (review C11): the real server case and the store's rules.
PHONE_KEY_STORE = ("tests/test_r13_phone_key_store.py::"
                   "test_the_phone_keeps_a_team_key_through_a_full_resync_and_a_password_change")
PHONE_KEY_STORE_RULES = "tests/test_r13_phone_key_store.py::test_the_phone_key_store_rules"
PHONE_KEY_STORE_GUARDS = "tests/test_r13_phone_key_store.py::test_the_phone_key_store_guards"
PHONE_KEY_STORE_TAKEOVER = ("tests/test_r13_phone_key_store.py::"
                            "test_the_phone_takes_over_a_password_changed_elsewhere_with_its_kept_keys")
PHONE_KEY_STORE_KEK_MOVE = ("tests/test_r13_phone_key_store.py::"
                            "test_the_phone_moves_its_kept_keys_with_every_kek_move")
# web-p7 review 2: the phone under P7 (B1), the guards no test killed (B2), the gates (N1).
APART_R2 = "tests/test_r13_web_refused_copies_review2.py"
APART_R2_RULES = "tests/test_r13_web_refused_copies_review2_rules.py"
DESK_BELOW_REFUSED_R2 = "tests/test_r13_desktop_below_refused_review2.py"
PHONE_BELOW_REFUSED = "tests/test_r13_phone_conflict_below_refused_folder.py"
PHONE_BELOW_REFUSED_RULES = f"{PHONE_BELOW_REFUSED}::test_the_phone_below_refused_rules"
PHONE_KEEP = f"{PHONE_BELOW_REFUSED}::test_keep_mine_puts_the_folder_back_and_the_edit_ends_saved_in_fin"
# web-p7 review 3: the phone's state hash (B2), Keep and Use server (B1, B3-B5).
PHONE_STATE_HASH = "tests/test_r13_phone_state_hash_queued_change.py"
PHONE_USUAL_ORDER = f"{PHONE_STATE_HASH}::test_the_usual_order_forgery_pulled_before_the_edit_ends_saved_in_fin"
PHONE_R3 = "tests/test_r13_phone_keep_below_refused_review3.py"
# web-p7 review 4: a forged chain deeper than a pass bound (B1, B2); the phone's delete guards (B3).
WEB_DEEP_CHAIN = "tests/test_r13_web_forged_deep_chain.py"
PHONE_DEEP_CHAIN = "tests/test_r13_phone_forged_deep_chain.py"
DESK_DEEP_CHAIN = "tests/test_r13_desktop_forged_deep_chain.py"
# web-p7 review 5: the desktop's audit and a copy it never applied (B1); held-back moves (B2).
DESK_AUDIT_NOT_HELD = "tests/test_r13_desktop_audit_copy_not_held.py"
PHONE_DELETE_R4 = "tests/test_r13_phone_delete_keep_review4.py"
# web-p7 review 7: a member who may not write the tree a forged move put her folder in (B1-B3).
DESK_DROP = "tests/test_r13_desktop_member_drops_refused_change.py"
PHONE_DROP = "tests/test_r13_phone_member_drops_refused_change.py"
# web-p7 review 8: the resync's put-back guards (B2); the drop follows the change's base (B1).
DESK_RESYNC_UNPUSHED = "tests/test_r13_desktop_resync_unpushed_below_refused.py"
DESK_FOLLOWS = "tests/test_r13_desktop_drop_follows_base.py"
# web-p7 review 9 B1, B2, N2: guards of the drop no test pinned (AM1, AM7, AM10).
DESK_GUARDS9 = "tests/test_r13_desktop_drop_guards_review9.py"
# R13 int9-fix: d15-sa's lost re-key's copies with web-p7's refused copies kept apart.
INT9 = "tests/test_r13_int9_web_lost_rekey_refused_apart.py"
# R13 int9-fix review 1 B1, B2: the re-key over a copy the pull refused and kept apart.
INT9R = "tests/test_r13_int9_rekey_over_a_refused_copy.py"
# R13 int9-fix review 2 B1: the re-key leaves a member's real move a lost log refuses.
INT9RM = "tests/test_r13_int9_rekey_leaves_a_real_move.py"
# R13 phone-check: a member's phone in a folder shared with them.
PHONE_SHARED = "tests/test_r13_phone_member_shared_folder.py"
LOST_ITEM = "tests/test_r13_restore_item_under_lost_key.py"
NEXT_KEY = "tests/test_r13_restore_phone_next_key.py"
OWN_WRITES = "tests/test_r13_phone_own_writes_rekey.py"
OWN_SEALS = f"{OWN_WRITES}::test_what_the_phone_seals_again"
BELOW_RULES = "tests/test_r13_phone_conflict_below_refused_folder.py::test_the_phone_below_refused_rules"
UE = "tests/test_phone_unsent_edit.py::"
PHONE_RULES = UE + "test_the_phones_rules[phone_unsent_edit]"
FORM_RULES = UE + "test_the_phones_rules[stale_form_keeps_text]"
TOLD_NOTHING = "tests/test_page_told_it_has_nothing.py"
PHONE_PUSH_RULES = UE + "test_the_phones_rules[push_edit_during_push]"
PHONE_REVIEW13 = UE + "test_the_phones_rules[review13_phone_sync]"

RESTORE_REKEY = "tests/test_r13_restore_requeued_rekey.py"
ABSENT = "tests/test_r13_rekey_without_absent_members.py"
FORK_FOLLOWING = "tests/test_r16_fork_following.py"
RL_R1 = "tests/test_r13_r2_launder_review1.py"
RL_R2 = "tests/test_r13_r2_launder_review2.py"
RL_R3 = "tests/test_r13_r2_launder_review3.py"
EV = "tests/test_r13_edit_vs_move.py"

I9 = "tests/test_r13_i9_reseed_leaves_a_folder_out.py::"

MUTANTS = (
    # Reverts of reported fixes: restore (INV-2) ---------------------------
    Mutant(
        "R1", "revert", SERVER,
        '        if index not in unnamed:\n            await _check_against_users(cur, body, None, step, history=True)\n',
        "",
        INV2, "4503b79 (H3): a restore runs the append's checks on the history it puts back",
    ),
    Mutant(
        "R2", "revert", SERVER,
        "        _refuse_rules_beyond_appends(bodies, steps)\n",
        "        pass\n",
        INV2, "4503b79 (H3): a restore holds the rules an append holds and a replay does not",
    ),
    Mutant(
        "R3", "revert", SERVER_CORE,
        "    if !keys.iter().all(linked) || !ends.contains(r.current_keys) {\n",
        "    if false {\n",
        SERVER_VECTORS, "0e96ca2: a restored log ends every member it names on the keys the account signs in with",
        py=INV2,
    ),
    Mutant(
        "R4", "revert", SERVER,
        'b["data"]["user_id"] for b in bodies if b["type"] in ("genesis", "member.add", "member.keys")',
        'b["data"]["user_id"] for b in bodies if b["type"] in ("member.add", "member.keys")',
        INV2, "7a57501: a restored genesis counts only on its founder's own keys",
    ),
    Mutant(
        "R5", "revert", SERVER,
        "    for first, last in _append_ends(bodies):\n",
        "    for first, last in [span for span in _append_ends(bodies) if span[0] == span[1]]:\n",
        INV2, "200d5e8: the one-admin rule wherever an append has to end, not only at an author change",
    ),
    Mutant(
        "R6", "revert", SERVER_CORE,
        "    if !later.is_empty() && !r.uploader_team_admin {\n",
        "    if false {\n",
        SERVER_VECTORS, "c78fd19 #2: only the team admin puts back a member's rotation the server lost",
        py=INV2 + ("tests/test_review9_team_log_restore.py", "tests/test_review9_retired_key_after_restore.py"),
    ),
    # Reverts: rotation walk (H1), one admin per organisation, org recovery --
    Mutant(
        "R7", "revert", SERVER_CORE,
        "        if seen.contains(next) {\n            break;\n        }\n",
        "        if seen.contains(next) {\n            continue;\n        }\n",
        ("server_walk_cycle",), "5ef3ac1 (H1): the server's rotation walk visits each key once",
        # The walk spins: only the tests that bound it (a thread, a child process).
        py=("tests/test_r15_rotation_cycle.py::test_the_cores_restore_check_over_a_rotation_cycle_finishes",),
    ),
    Mutant(
        "R8", "revert", REPLAY,
        'if kind != "member.keys" && signer.role != "admin" {',
        'if false && kind != "member.keys" && signer.role != "admin" {',
        CORE_VECTORS, "not_admin: only the admin signs records other than its own member.keys",
        py=("tests/test_core_team_log.py::test_every_vector_with_libsodium_checking_the_signatures",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "R9", "revert", SERVER,
        "    if blob_pk != pk:\n",
        "    if False:\n",
        ("tests/test_review13_org_recovery_queued_record.py",),
        "215a6ce: an org.recovery naming another key than the admin's stored blob is refused",
    ),
    Mutant(
        "R11", "revert", "server/app/dependencies.py",
        '    payload["is_admin"] = admin\n',
        '    payload["is_admin"] = bool(current_user[1])\n',
        ("tests/test_inv1_admin_from_log.py",),
        "R15-F1-S2: a request's admin is the team log's, not the users row's",
    ),
    Mutant(
        "R12", "revert", SERVER_CORE,
        "    let held = before.filter(|b| !b.members.is_empty()).unwrap_or(current);\n",
        "    let held = before.unwrap_or(current);\n",
        SERVER_VECTORS, "capability run 453: after a lost log, the restored log's admin, not the users row's",
        py=("tests/test_inv1_restore_admin_from_log.py",),
    ),
    # Reverts: R17-N1, a proof of a copy covers every signed field ---------
    Mutant(
        "R13", "revert", "core/src/vouchers.rs",
        "    Some((id, version, to_hex(&hasher.finalize())))\n",
        '    Some((id, version, obj.get("payload_hash")?.as_str()?.to_ascii_lowercase()))\n',
        ("key_vouchers_vectors",),
        "R17-N1: a voucher entry names the whole signed message, signer and key, not the payload hash",
        py=("tests/test_key_vouchers_vectors.py",),
        web=("tests/test_key_vouchers_web.py::test_web_reproduces_the_key_voucher_vectors",),
    ),
    Mutant(
        "R14", "revert", "src/sezam/vault/sync_apply.py",
        "            return (entry[2] if entry[2] in held else min(held)), entry[2]\n",
        "            return local_hash, payload_hash\n",
        ("tests/test_r17_n1_voucher_binds_signed_fields.py",),
        "R17-N1: against_held compares the held copy's whole signed message, not its payload",
    ),
    # R15 (R17 #501, hold_own_envelope) removed with its mechanism in plan
    # WP3 review 1 B2: key_store keeps the withdrawn key (R1, sync_apply
    # keep_opened at receipt), so the hold no longer changed any outcome.
    Mutant(
        "R16", "revert", "src/sezam/vault/sync_client.py",
        "            if self._server_lost_own_rotation(server_keypair, vault.keypair):\n",
        "            if False:\n",
        ("tests/test_lost_key_change_goes_out_again.py",),
        "capability run 277 (#513): the takeover sends a rotation the server lost again, "
        "or the devices waiting for it wait for good",
    ),
    Mutant(
        "R17", "revert", "src/sezam/vault/sync_pull.py",
        "                    if not signed_by_a_retired_key(obj, signer):\n",
        "                    if True:\n",
        ("tests/test_sync_state_machine.py::test_a_member_pull_holds_back_only_what_a_retired_key_signed",),
        "capability run 792 (#513): a pull holds back only what a key the log retired signed, "
        "or one such object refuses a member's whole pull and its rejoin",
    ),
    Mutant(
        "R18", "revert", "src/sezam/vault/sync_resync.py",
        "            for kind in (outbox.WRITE, outbox.ENVELOPE, outbox.AUDIT, outbox.TEAM_GRANT):\n",
        "            for kind in ():\n",
        ("tests/test_sync_state_machine.py::"
         "test_sync_state_machine_rekey_below_a_folder_deleted_elsewhere_survives_a_full_resync",),
        "RC1 #528 rule (b): a full resync sends again what the device had not sent "
        "instead of leaving it in the saved copy",
    ),
    Mutant(
        "B5", "branch", SERVER_CORE,
        "    let by_held = if held.members.is_empty() {\n",
        "    let by_held = if cached_admin || held.members.is_empty() {\n",
        # R11-P2-1c moved the uploader's admin into the core (server.rs
        # uploader_team_admin); authority.admin_by keeps no caller that gives
        # it both a held log and the users row's answer (a restored genesis
        # continues an empty head; team_admin passes False).
        SERVER_VECTORS, "the cache as a second source of admin next to the log",
        py=("tests/test_inv1_restore_admin_from_log.py",),
    ),
    Mutant(
        "R10", "revert", "src/sezam/vault/oplock.py",
        "    if path is not None and not holds_sync(path):\n",  # held_here before ac7f4a2 (R16-M3)
        "    if False:\n",
        ("tests/test_review14_oplock_coverage.py",),
        "7500919 (INV-6): pending sync state is written only under the vault lock",
    ),
    # Similar faults: allow when unsure --------------------------------------
    Mutant(
        "O1", "open", SERVER_CORE,
        "    let (Some(s), Some(e)) = (&account.signing_pk, &account.encryption_pk) else {\n        return Some(\"keys\");\n",
        "    let (Some(s), Some(e)) = (&account.signing_pk, &account.encryption_pk) else {\n        return None;\n",
        SERVER_VECTORS, "an account without keys on the server is taken as fine for a restored member",
        py=INV2,
    ),
    Mutant(
        "R12a", "open", SERVER_CORE,
        "    /// null: no such account; left out: no answer (review 12).\n    #[serde(deserialize_with = \"crate::present\")]\n",
        "    /// null: no such account; left out: no answer (review 12).\n    #[serde(default)]\n",
        SERVER_VECTORS, "R12: a restore that leaves the account out is refused nothing",
        py=("tests/test_r12_core_missing_inputs.py",),
    ),
    Mutant(
        "R12o", "open", SERVER_CORE,
        "                    .ok_or_else(|| format!(\"whether {owner} was the admin was not asked\"))?;\n"
        "                return Ok((!admin).then(|| owner.clone()));\n",
        "                    .unwrap_or(&true);\n"
        "                return Ok((!admin).then(|| owner.clone()));\n",
        SERVER_VECTORS, "R12: a top-level owner nobody asked about counts as the admin, no personal root",
        py=("tests/test_r12_core_missing_inputs.py",),
    ),
    Mutant(
        "R12f", "open", SERVER_CORE,
        "        let row = nodes\n            .get(&current)\n            .ok_or_else(|| format!(\"folder {current} not read\"))?;\n",
        "        let row = nodes.get(&current).unwrap_or(&None);\n",
        SERVER_VECTORS, "R12: a folder the caller did not read counts as missing, no personal root",
        py=("tests/test_r12_core_missing_inputs.py",),
    ),
    Mutant(
        "R12b", "open", SERVER_CORE,
        "        if current == ancestor_id || seen.len() >= MAX_MOVE_CHECK_DEPTH {\n",
        "        if current == ancestor_id {\n",
        SERVER_VECTORS, "R12 P2-6: a folder chain deeper than the move check is taken as not below",
        py=("tests/test_r12_p2_6_server_rules_in_core.py",),
    ),
    Mutant(
        "R12x", "open", SERVER_CORE,
        "        if entry.is_some_and(|e| vouched.contains(&e)) {\n",
        "        if entry.is_some_and(|e| vouched.iter().any(|v| v.0 == e.0 && v.1 == e.1)) {\n",
        SERVER_VECTORS, "R12 P2-6: a vouched version under another parent or key counts as vouched",
        py=("tests/test_r12_p2_6_server_rules_in_core.py",),
    ),
    Mutant(
        "O2", "open", SERVER,
        "            if not (material and material[0]):\n",
        "            if material is None:\n",
        # Review 10 section 6: it survived (no test had a revoked account whose
        # row is there but its key material empty).
        INV2 + SERVER_TL + ("tests/test_r17_proc_o2_readd_without_material.py",),
        "a revoked account re-added by a restore with empty key material",
    ),
    Mutant(
        "O3", "open", SERVER,
        # R13 i10: this branch alone decides it now (_check_against_users
        # refused every such genesis, the admin's reseed too).
        "    if uploader_admin and core.is_admin(current, user_id):\n",
        "    if row is None or uploader_admin and core.is_admin(current, user_id):\n",
        INV2 + SERVER_TL, "a restored genesis whose founder has no account here",
    ),
    Mutant(
        "O4", "open", SERVER_CORE,
        "    let Some((active, cached_admin)) = uploader else {\n        return false;\n",
        "    let Some((active, cached_admin)) = uploader else {\n        return true;\n",
        SERVER_VECTORS, "an uploader without a users row counts as the team admin",
        py=INV2 + SERVER_TL,
    ),
    Mutant(
        "O5", "open", SERVER,
        "        if not (_keys_match(row, data) or pending_identity == new):\n",
        "        if not (_keys_match(row, data) or pending_identity is None or pending_identity == new):\n",
        INV2 + SERVER_TL, "a member.keys append without a pending identity is not checked against the account",
    ),
    Mutant(
        "O6", "open", "server/app/team_log.py",
        # Review 12 of d70aba5 part 3: no re-seal of a grant from before the log.
        "        if target_id != user_id:\n            return ANOTHER_ACCOUNT_NEEDS_ACCESS_SET\n",
        "        if target_id != user_id and False:\n            return ANOTHER_ACCOUNT_NEEDS_ACCESS_SET\n",
        ("tests/test_team_log_server_push.py", "tests/test_r12_write_acl_only_from_log.py"),
        "b5050d8: a key outside the log goes to another account without an access.set",
    ),
    Mutant(
        "O7", "open", "src/sezam/vault/outbox.py",
        "LOCKED = frozenset({REKEY, REVOKE})",
        "LOCKED = frozenset({REKEY})",
        ("tests/test_review14_oplock_coverage.py", "tests/test_sync_s3_outbox.py"),
        "a queued removal written without the vault lock",
    ),
    # Similar faults: the same rule broken in another branch -----------------
    Mutant(
        "B1", "branch", RULES,
        '    (admins > 1).then_some("more than one admin")\n',
        '    (admins > 2).then_some("more than one admin")\n',
        CORE_VECTORS, "the one-admin rule (TL7) of the shared core: server append and every client",
        py=("tests/test_core_team_log.py::test_every_vector_with_libsodium_checking_the_signatures",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    # The web's and the phone's copies of these rules are gone; the same rule
    # in another branch of the core instead: the last admin in a role change
    # and in a removal.
    Mutant(
        "B2", "branch", REPLAY,
        '            if member.role == "admin" && active_admins(new) == 1 {\n'
        '                return err("last_admin");\n'
        '            }\n'
        '            if member.role == "admin" {\n',
        '            if false {\n'
        '                return err("last_admin");\n'
        '            }\n'
        '            if member.role == "admin" {\n',
        CORE_VECTORS, "last_admin: the last admin does not hand the role away",
        py=("tests/test_core_team_log.py::test_every_vector_with_libsodium_checking_the_signatures",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "B3", "branch", REPLAY,
        '            if member.role == "admin" && active_admins(new) == 1 {\n'
        '                return err("last_admin");\n'
        '            }\n'
        '            if let Some(m) = new.members.get_mut(user_id) {\n'
        '                m.active = false;\n',
        '            if false {\n'
        '                return err("last_admin");\n'
        '            }\n'
        '            if let Some(m) = new.members.get_mut(user_id) {\n'
        '                m.active = false;\n',
        CORE_VECTORS, "last_admin: the last admin is not removed",
        py=("tests/test_core_team_log.py::test_every_vector_with_libsodium_checking_the_signatures",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "B4", "branch", SERVER,
        '        if any(b.get("author") != user_id for b in bodies):\n',
        '        if all(b.get("author") != user_id for b in bodies):\n',
        ("tests/test_team_log_server.py", "tests/test_r15_append_own_records.py"),
        "an append mixing the uploader's records with another author's",
    ),
    # Review 10 section 7 point 5: the web's identity, the core's tombstone,
    # the personal tree's rules ---------------------------------------------
    Mutant(
        "W1", "revert", "web/static/js/app.js",
        "    if (!authResp || !keypairUserId || authResp.user_id !== keypairUserId) {\n"
        "        throw new Error(t('error.identity_mismatch'));\n"
        "    }\n"
        "    return keypairUserId;\n",
        "    if (!authResp || !keypairUserId) {\n"
        "        throw new Error(t('error.identity_mismatch'));\n"
        "    }\n"
        "    return authResp.user_id;\n",
        ("tests/test_inv3_web_verify_user_id.py",),
        "83daa9e (R15-F1-S4): the web takes its identity from its keys, not the verify reply",
    ),
    Mutant(
        "T1", "revert", "core/src/authority.rs",
        "        let held = if rec.is_deleted { copy } else { held };\n",
        "        let held = held;\n",
        ("authority_tombstone",),
        "f30b363 (U9): a tombstone over one held deleted is judged by that copy's key",
        py=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_python_binding_answers_the_tombstone_vectors",),
        web=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_web_module_answers_the_tombstone_vectors",),
    ),
    Mutant(
        "P1", "open", "core/src/authority.rs",
        "            && o.dek_id.as_ref().is_some_and(|k| !team_keys.contains(k))\n",
        "            && o.dek_id.is_some()\n",
        ("personal_tree_vectors",),
        "a top-level folder sealed with a team key counts as a personal root",
        py=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_python_binding_answers_the_personal_tree_vectors",),
        web=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_web_module_answers_the_personal_tree_vectors",),
    ),
    Mutant(
        "D1", "open", "core/src/authority.rs",
        "        if too_deep {\n            j.refusals.insert(rec.id.clone(), TOO_DEEP.to_string());\n            return true;\n",
        "        if too_deep {\n            j.refusals.insert(rec.id.clone(), TOO_DEEP.to_string());\n            return false;\n",
        ("authority_vectors",),
        "R11-P1-1: past 64 folders (or in a cycle) a folder or item is let through",
        py=("tests/test_authority_vectors.py::test_the_desktop_gives_the_vectors_answers",),
        web=("tests/test_authority_vectors.py::test_the_web_gives_the_vectors_answers",),
    ),
    Mutant(
        "P2", "open", "core/src/authority.rs",
        "rec.is_deleted && (self.team.is_none() || author.as_deref() == Some(owner));\n",
        "rec.is_deleted;\n",
        ("authority_tombstone",),
        "with a log, another member removes from a member's personal tree",
        py=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_python_binding_answers_the_tombstone_vectors",),
        web=("tests/test_r11_p2_4_core_vectors_on_bindings.py::test_the_web_module_answers_the_tombstone_vectors",),
    ),
    Mutant(
        "K1", "revert", "src/sezam/vault/ai_access.py",
        "    with _meta_db(vault) as db, db.brake():\n        # Write lock before",
        "    with _meta_db(vault) as db, oplock.exclusive(db.path):\n        # Write lock before",
        ("tests/test_sync_state_machine.py::test_sync_state_machine_ai_kill_switch_under_any_condition",),
        "R17-N3: the AI kill switch waits for the write lock another program holds",
    ),
    Mutant(
        "S1", "revert", "server/app/authority.py",
        "    return all(row[0] == user_id for row in await cur.fetchall())\n",
        "    return True\n",
        ("tests/test_r17_s6_no_log_lone_account.py",),
        "R17-S6.3: without a log the cache names the admin only for the lone account",
    ),
    # Review 11 (de4a8891) R11-P0-1: rule (b) on the web saves before it takes.
    Mutant(
        "RB1", "revert", "web/static/js/app.js",
        "    if (objects.length) await exportWebDirtyObjects(objects);\n"
        "    if (queued.length || conflicts.length)",
        "    if (queued.length || conflicts.length)",
        ("tests/test_r11_web_restore_export.py",),
        "R11-P0-1: an accepted server restore on the web takes the server's state with no file",
    ),
    Mutant(
        "RB2", "revert", "web/static/js/app.js",
        "    for (const { id, base } of lost) {\n",
        "    for (const { id, base } of []) {\n",
        ("tests/test_r11_web_restore_export.py",),
        "R11-P0-1: the web saves its queue alone; what it sent and the restored server lost is gone",
    ),
    Mutant(
        "FK1", "revert", "web/static/js/app.js",
        "    return webPushOrder([...bundle.values()]);\n",
        "    return [vaultObj];\n",
        ("tests/test_r11_web_folder_key_atomic.py",),
        "R11-P0-2: a folder or item goes out without the queued key it is sealed under",
    ),
    Mutant(
        "KX1", "revert", "mobile/lib/services/sync_service.dart",
        "        keys: wrapped,\n        held: held.map(_exportedRow).toList(),\n",
        "        held: held.map(_exportedRow).toList(),\n",
        ("tests/test_r11_phone_export_keys.py",),
        "R11-P0-3: the phone's export holds no key; after the next sync its items cannot be read",
    ),
    Mutant(
        "KX2", "revert", "mobile/lib/services/sync_service.dart",
        "      await _rewrapExportKeys(oldKek, newKek, kekDekId);\n",
        "",
        ("tests/test_r11_phone_export_keys.py",),
        "R11-P0-3: a password change leaves the keys in the phone's export files under the old KEK",
    ),
    Mutant(
        "KX3", "revert", "mobile/lib/services/vault_service.dart",
        "          await _keepKey(await _db.database, dekId, dek, 'import', team);\n",
        "",
        (PHONE_RULES,),
        "R11-P0-3: a key the restored server lost, brought back by an import, is gone at the next load, and what is not in the file shuts again",
    ),
    # R13 phone-check: a member's phone in a folder shared with them.
    Mutant(
        "PC1", "revert", "mobile/lib/services/vault_service.dart",
        '      if (teamFolder != null) break;\n',
        '',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: a member's phone writes in no shared folder (the owner's tree above it is sealed)",
    ),
    Mutant(
        "PC2", "open", "mobile/lib/services/vault_service.dart",
        '      if (teamFolder != null) break;\n',
        '      break;\n',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: an item put below a folder this phone cannot read is sealed for the member alone",
    ),
    Mutant(
        "PC3", "revert", "mobile/lib/services/vault_service.dart",
        "      ...nodeRows,\n    ]..sort((a, b)",
        "      ...nodeRows.take(0),\n    ]..sort((a, b)",
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: a shared folder does not show, only its items",
    ),
    Mutant(
        "PC4", "open", "mobile/lib/services/vault_service.dart",
        '          unauthorized.contains(id) ||\n          !own && !_folderDekIds',
        '          !own && !_folderDekIds',
        (f"{PHONE_SHARED}::test_a_folder_copy_the_log_refuses_is_not_shown",),
        "phone-check: a folder copy the log refuses shows and takes writes this phone then hides",
    ),
    Mutant(
        "PC5", "open", "mobile/lib/services/vault_service.dart",
        '          !own && !_folderDekIds.containsKey(id)) {\n        continue;',
        '          false) {\n        continue;',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: a folder whose key the account does not hold shows",
    ),
    Mutant(
        "PC6", "open", "mobile/lib/services/vault_service.dart",
        '      if (_nodes.containsKey(id) ||\n          unauthorized',
        '      if (unauthorized',
        (f"{PHONE_SHARED}::test_an_admins_phone_makes_no_second_root[False]",),
        "phone-check: every folder with a key of its own loses its name",
    ),
    Mutant(
        "PC7", "revert", "mobile/lib/services/vault_service.dart",
        '                          : !_nodes.containsKey(n.parentRef)))),\n',
        '                          : false))),\n',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: the folder bar leaves shared folders out",
    ),
    Mutant(
        "PC8", "open", "mobile/lib/services/vault_service.dart",
        '                          : !_nodes.containsKey(n.parentRef)))),\n',
        '                          : true))),\n',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[desktop]",),
        "phone-check: the folder bar lists every folder at the top",
    ),
    Mutant(
        "PC9", "revert", "mobile/lib/services/vault_service.dart",
        "      current = (await _db.getObject(current))?['parent_ref'] as String?;\n",
        '      current = _nodes[current]?.parentRef;\n',
        (f"{PHONE_SHARED}::test_the_phone_counts_the_folders_above_a_shared_one",),
        "phone-check: the phone makes what every other device refuses as too deep",
    ),
    Mutant(
        "PC10", "revert", "mobile/lib/services/vault_service.dart",
        '    if (_isMember && _rootNodeId == null) await _makeRoot();\n',
        '',
        (f"{PHONE_SHARED}::test_a_members_phone_writes_in_a_folder_shared_with_them[page]",),
        "phone-check: the phone of a member who registered on the page cannot join",
    ),
    Mutant(
        "PC11", "open", "mobile/lib/services/vault_service.dart",
        '  bool get _isMember => teamLog != null && !isAdmin;\n',
        '  bool get _isMember => teamLog != null;\n',
        (f"{PHONE_SHARED}::test_an_admins_phone_makes_no_second_root[True]",),
        "phone-check: an admin's phone makes a second root while the server withholds the first",
    ),
    Mutant(
        "PC12", "open", "mobile/lib/services/vault_service.dart",
        '  bool get _isMember => teamLog != null && !isAdmin;\n',
        '  bool get _isMember => !isAdmin;\n',
        (f"{PHONE_SHARED}::test_an_admins_phone_makes_no_second_root[False]",),
        "phone-check: a lone account's phone makes a second root while the server withholds the first",
    ),
    Mutant(
        "PC13", "revert", "mobile/lib/services/sync_service.dart",
        '      if (_vault.allNodes.every((n) => n.id != _vault.rootNodeId)) {\n',
        '      if (false) {\n',
        (f"{PHONE_SHARED}::test_a_restored_server_leaves_her_phone_its_root",),
        "phone-check: a full resync from a server without the account's root leaves a phone that writes nothing",
    ),
    Mutant(
        "PC14", "open", "mobile/lib/services/sync_service.dart",
        '      if (_vault.allNodes.every((n) => n.id != _vault.rootNodeId)) {\n',
        '      if (true) {\n',
        (f"{PHONE_SHARED}::test_a_restored_server_leaves_her_phone_its_root",),
        "phone-check: every full resync queues the root the server already holds",
    ),
    Mutant(
        "PC15", "open", "mobile/lib/services/sync_service.dart",
        "          if (row['id'] != root && row['id'] != rootKey) continue;\n",
        '',
        (f"{PHONE_SHARED}::test_a_restored_server_leaves_her_phone_its_root",),
        "phone-check: a full resync puts back more than the root",
    ),
    Mutant(
        "PC16", "revert", "src/sezam/vault/sync_pull.py",
        '        joined = (server_root is not None and server_root["dek_id"] in foreign) or (\n',
        '        joined = (server_root["dek_id"] in foreign) if server_root else (\n',
        (f"{PHONE_SHARED}::test_a_laptop_filled_before_joining_syncs_after_another_device",),
        "phone-check: a laptop filled before joining never sends its items once another device made the root",
    ),
    Mutant(
        "PC17", "revert", "mobile/lib/services/sync_service.dart",
        '    if (await _vault.rootIsUnsent()) {\n',
        '    if (false) {\n',
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-True]",),
        "phone-check: the phone sends its root beside the one another device made meanwhile",
    ),
    Mutant(
        "PC18", "revert", "mobile/lib/services/vault_service.dart",
        "    if (roots.isEmpty) return await _db.getSetting(fullResyncSetting) != null;\n",
        "    if (roots.isEmpty) return false;\n",
        (f"{PHONE_SHARED}::test_a_root_the_phone_puts_back_gives_way_to_another_devices[True]",),
        "phone-check: a phone killed in a full resync before its root was back writes nothing again",
    ),
    Mutant(
        "PC19", "open", "mobile/lib/services/vault_service.dart",
        "    return roots.any((r) => r['base_version'] == null);\n",
        "    return roots.every((r) => r['base_version'] == null);\n",
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-False]",),
        "phone-check: a phone that pulled the other device's root still sends its own",
    ),
    Mutant(
        "PC20", "open", "mobile/lib/services/vault_service.dart",
        "    if (roots.every((r) => r['base_version'] == null)) return;\n",
        '',
        (f"{PHONE_SHARED}::test_a_restored_server_leaves_her_phone_its_root",),
        "phone-check: the account's only root goes before it was sent",
    ),
    Mutant(
        "PC21", "open", "mobile/lib/services/vault_service.dart",
        "      if (held.every((r) => r['parent_ref'] != id)) {\n",
        '      if (true) {\n',
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-True]",),
        "phone-check: a root that gives way takes the member's folders and items along",
    ),
    Mutant(
        "PC22", "branch", "mobile/lib/services/vault_service.dart",
        "      if (held.every((r) => r['parent_ref'] != id)) {\n",
        '      if (false) {\n',
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-False]",),
        "phone-check: an empty root that gives way stays as an empty folder 'Personal'",
    ),
    Mutant(
        "PC23", "branch", "mobile/lib/services/vault_service.dart",
        '        await _db.dropUnsent([id, dekId]);\n',
        '        await _db.dropUnsent([id]);\n',
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-False]",),
        "phone-check: the key of a dropped root goes to the server and seals nothing",
    ),
    Mutant(
        "PC24", "open", "mobile/lib/services/vault_service.dart",
        "        {'name': 'Personal', 'personal': true},\n",
        "        {'name': 'Personal'},\n",
        (f"{PHONE_SHARED}::test_a_root_the_phone_has_not_sent_gives_way_to_another_devices[page-True]",),
        "phone-check: the root that gives way stays a second root",
    ),
    Mutant(
        "PC25", "open", "mobile/lib/services/vault_service.dart",
        '        if (isOwnRow(row, _userId)) row,\n',
        '        row,\n',
        (f"{PHONE_SHARED}::test_a_root_of_another_account_is_not_hers",),
        "phone-check: another account's root this phone reads counts as the member's own",
    ),
    Mutant(
        "PC26", "revert", "src/sezam/vault/sync_push.py",
        '        take_root_made_meanwhile(self)\n',
        '',
        (f"{PHONE_SHARED}::test_a_root_the_laptop_has_not_sent_gives_way_to_the_phones",),
        "phone-check: the laptop sends its root beside the one the phone made meanwhile",
    ),
    Mutant(
        "PC27", "revert", "src/sezam/vault/sync_resync.py",
        '            if adopted is not None and own_root is not None:\n',
        '            if adopted is not None and own_root is not None and not own_root_sent:\n',
        (f"{PHONE_SHARED}::test_a_root_the_server_lost_gives_way_to_the_phones[last]",),
        "phone-check: a full resync sends the empty root a restore lost again, beside the one another device made since",
    ),
    Mutant(
        "PC28", "open", "src/sezam/vault/sync_pull.py",
        '            team is not None and not teamlog.is_admin(team, self._user_id)\n        )\n',
        '            team is not None\n        )\n',
        (f"{PHONE_SHARED}::test_an_admins_laptop_filled_before_connecting_keeps_its_root",),
        "phone-check: an admin's root becomes a personal folder",
    ),
    Mutant(
        "PC29", "open", "src/sezam/vault/personal_root.py",
        ' and client._signer_id(obj) == client._user_id\n',
        '\n',
        (f"{PHONE_SHARED}::test_a_push_pulls_first_only_for_a_folder_that_is_not_here",),
        "phone-check: another member's root makes the push pull first, and what that pull reports is lost",
    ),
    Mutant(
        "PC30", "open", "src/sezam/vault/personal_root.py",
        '        and not db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (obj["id"],))\n',
        '',
        (f"{PHONE_SHARED}::test_a_push_pulls_first_only_for_a_folder_that_is_not_here",),
        "phone-check: a personal folder already here makes the push pull first",
    ),
    Mutant(
        "PC31", "revert", "mobile/lib/services/sync_service.dart",
        "        conflicts: [\n          for (final c in await _db.getSyncConflicts()) PullConflict.fromMap(c),\n        ],\n",
        "        conflicts: const [],\n",
        (f"{PHONE_SHARED}::test_the_phone_names_a_conflict_the_pull_before_its_root_met",),
        "phone-check: a conflict met by the pull before the root goes out is never shown",
    ),
    Mutant(
        "PC32", "open", "src/sezam/vault/personal_root.py",
        "    if client.team_state() is not None and outbox.has_write(",
        "    if outbox.has_write(",
        ("tests/test_dek_push_retry.py",),
        "phone-check: an account outside a team log asks for the server's whole list before its first push",
    ),
    Mutant(
        "PC33", "open", "mobile/lib/services/vault_service.dart",
        "    if (roots.isEmpty) return await _db.getSetting(fullResyncSetting) != null;\n",
        "    if (roots.isEmpty) return true;\n",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_names_the_way_out",),
        "phone-check: every sync of a phone that never held a root makes one, and its own write hides a refused log",
    ),
    Mutant(
        "PC34", "revert", "mobile/lib/services/sync_service.dart",
        "    await _db.setSetting(VaultService.fullResyncSetting, '1');\n",
        "",
        (f"{PHONE_SHARED}::test_a_root_the_phone_puts_back_gives_way_to_another_devices[True]",),
        "phone-check: a phone does not know that a full resync took its root",
    ),
    Mutant(
        "PC35", "revert", "mobile/lib/services/vault_service.dart",
        "      if (_nodes[row['id']] case VaultNode(parentRef: null, personal: false))\n",
        "      if (_nodes[row['id']] case VaultNode(parentRef: null))\n",
        (f"{PHONE_SHARED}::test_a_personal_folder_not_sent_yet_is_no_root",),
        "phone-check review 2 N2: a personal folder made on the phone and not sent yet is deleted by its sync, or renamed 'Personal'",
    ),
    Mutant(
        "PC36", "revert", "src/sezam/vault/sync_resync.py",
        "            if local_root and not is_personal_root(self._db, self._dek_mgr, local_root) and self._db.fetchone(\n",
        "            if local_root and self._db.fetchone(\n",
        (f"{PHONE_SHARED}::test_a_root_that_became_a_personal_folder_is_no_root_of_the_laptops",),
        "phone-check review 2 N1: a laptop keeps the folder 'Personal' as its root and never shows what is in the account's",
    ),
    # R13 I8: the phone's unsent delete after a removal.
    Mutant(
        "UD10", "revert", "mobile/lib/services/crypto_service.dart",
        "      for (var v = version - 2; v > version - 256; v--) v,\n",
        "",
        (PHONE_RULES,),
        "a deleted item whose number was raised by two or more does not open: its folder cannot come back, its delete never leaves",
    ),
    # R11-P0-4: one unsigned reply is no rollback; taking one needs the password.
    Mutant(
        "RG1", "revert", "core/src/gate.rs",
        "        Some(_) if !recheck && !rollback_pending => Gate::Recheck,\n",
        "",
        ("rollback_gate_vectors",),
        "R11-P0-4: one reply with a lower head sets the lasting rollback flag",
        py=("tests/test_rollback_gate_vectors.py::test_each_case",),
        web=("tests/test_rollback_gate_vectors.py::test_the_page_gives_each_case",),
    ),
    Mutant(
        "RG2", "revert", "src/sezam/vault/sync_push.py",
        "        if self._db.get_meta(SERVER_ROLLBACK_META) is not None:\n            # R11-P0-4",
        "        if False:\n            # R11-P0-4",
        ("tests/test_r11_rollback_one_reply.py",),
        "R11-P0-4: the desktop pushes to a server that went back",
    ),
    Mutant(
        "RG3", "revert", "src/sezam/cli.py",
        '            if not vault.verify_password(_get_password("Master password to confirm the full resync: ")):\n',
        "            if False:\n",
        ("tests/test_r11_rollback_one_reply.py",),
        "R11-P0-4: 'sezam pull --full-resync --yes' takes the server's state without the password",
    ),
    Mutant(
        "RG5", "revert", "web/static/js/app.js",
        "    if (!(await currentPasswordProof(password))) throw new Error(`${detail}. ${t('sync.rollback_wrong_password')}`);\n",
        "",
        ("tests/test_r11_web_rollback_one_reply.py",),
        "R11-P0-4: the web takes a restored server's state with any password",
    ),
    Mutant(
        "RG6", "revert", "mobile/lib/services/sync_recovery.dart",
        "  if (!await passwordOk(password)) {\n",
        "  if (false) {\n",
        ("tests/test_r11_phone_full_resync_password.py",),
        "R11-P0-4: the phone takes a restored server's state with any password",
    ),
    Mutant(
        "RG7", "revert", "src/sezam/vault/snapshots.py",
        "        _forget_server_that_went_back(staged)\n",
        "",
        ("tests/test_r11_rollback_one_reply.py",),
        "R11-P0-4: a restored copy from before the full resync asks for the same full resync again",
    ),
    # R12-N1: what a list from 0 leaves out is kept and named, never deleted.
    Mutant(
        "N1a", "revert", "src/sezam/vault/sync_orphans.py",
        "            pending_states.note_not_served(self._db, missing)\n",
        '            [self._db.execute(f"DELETE FROM {t} WHERE id = ?", (i,)) for t in ("entries", "nodes") for i in missing]\n',
        ("tests/test_a_list_from_0_names_what_it_leaves_out.py",
         "tests/test_sync_state_machine.py::test_sync_state_machine_from_zero_list_leaves_out_held_objects"),
        "R12-N1: an unsigned list from 0 that leaves out held objects deletes them on the desktop",
    ),
    Mutant(
        "N1b", "revert", "mobile/lib/services/sync_service.dart",
        "        ? notServedRows(await _db.getAllObjects(), servedIds)\n",
        "        ? const <String>{}\n",
        ("tests/test_phone_list_from_0_names_what_it_leaves_out.py",),
        "R12-N1: the phone does not name what a list from 0 left out",
    ),
    Mutant(
        "N1e", "revert", "src/sezam/vault/sync_pull.py",
        '            pending_states.served_again(self._db, {obj.get("id") for obj in resp.get("objects", [])})\n',
        "",
        ("tests/test_a_list_from_0_names_what_it_leaves_out.py",),
        "R12-N1: 'sezam status' goes on naming an item as left out after the server sent it again",
    ),
    # L1-6: what is typed on the phone and not sent, when the phone asks for the whole list by itself.
    Mutant(
        "N1f", "open", "mobile/lib/services/sync_service.dart",
        "    final stillNotServed = await _noteNotServed(notServed, servedIds);\n",
        "    for (final row in ownKeysToo ? await _db.getAllObjects() : const <Map<String, dynamic>>[]) {\n"
        "      if (row['queued'] == 1 && !servedIds.contains(row['id'])) {\n"
        "        await (await _db.database).delete('vault_objects', where: 'id = ?', whereArgs: [row['id']]);\n"
        "      }\n"
        "    }\n"
        "    final stillNotServed = await _noteNotServed(notServed, servedIds);\n",
        (PHONE_ASKS_FOR_ALL,),
        "text lost: the phone deletes what was never sent because the server's whole list does not name it",
    ),
    Mutant(
        "N1g", "open", "mobile/lib/services/database_service.dart",
        "        if (decision == 'keep_unsent') {\n          continue; // The unsent edit builds on this copy.\n        }\n",
        "",
        (PHONE_ASKS_FOR_ALL,),
        "text lost: the server's copy comes over the unsent edit that was made on it",
    ),
    # SM64, SM59: a key whose folder this device does not have.
    Mutant(
        "OF1", "revert", "src/sezam/vault/sync_orphans.py",
        "            self._db.set_meta_json(DETACHED_DEKS_META, detached)\n",
        "",
        ("tests/test_landed_change_of_detached_dek_sm64.py",),
        "SM64: a key without its folder does not remember which folder it is for",
    ),
    Mutant(
        "OF2", "revert", KC,
        "    detached = db.get_meta_json(DETACHED_DEKS_META) or {}\n",
        "    detached = {}\n",
        ("tests/test_landed_change_of_detached_dek_sm64.py",),
        "SM64: a password change sends a key without its folder under no folder",
    ),
    Mutant(
        "OF3", "revert", "src/sezam/vault/sync_apply.py",
        "                if folder == obj_id and self._db.fetchone(\n",
        "                if False and self._db.fetchone(\n",
        ("tests/test_landed_change_of_detached_dek_sm64.py",),
        "SM59: a folder that comes back does not get its key back",
    ),
    Mutant(
        "OF5", "revert", "src/sezam/vault/sync_send.py",
        "                dek = self._dek_mgr.unlock_dek(lies)\n            except NOT_OPENED:\n                pass\n",
        "                dek = self._dek_mgr.unlock_dek(lies)\n            except NOT_OPENED:\n                raise\n",
        ("tests/test_handover_rekey_deleted_folder_in_the_trash_sm18.py::"
         "test_a_new_admin_without_the_parents_key_keeps_a_delete",),
        "a new admin who lacks the key of the folder above cannot keep his delete: the push ends in an error",
    ),
    Mutant(
        "OF4", "revert", "src/sezam/vault/sync_orphans.py",
        "            elif folder is not None and (row[\"is_deleted\"] or not folder[\"is_deleted\"]):\n",
        "            elif False:\n",
        ("tests/test_tombstone_gc_orphans_r5k1.py",),
        "SM51: an item shown below the root stays there on this device after its folder came",
    ),
    # SM18, SM22: a folder of the crossed or deleted kind stops no push.
    Mutant(
        "SF1", "revert", "src/sezam/vault/sync_pull.py",
        "                if deleted and self._successor_targets([(dek_id, folder_id)]).get((dek_id, folder_id)) is None:\n",
        "                if False:\n",
        ("tests/test_handover_rekey_deleted_folder_in_the_trash_sm18.py::"
         "test_a_delete_above_a_refused_copy_stops_no_push",),
        "SM18: a deleted folder whose name this account cannot read ends every push",
    ),
    Mutant(
        "SF2", "revert", "src/sezam/vault/sync_push.py",
        "                            move_back_refused(self, folder, parent)\n",
        "",
        ("tests/test_crossed_moves_devices_sm22.py::test_the_folder_goes_back_in_a_re_key_too",),
        "SM22: a crossed folder move in a re-key is refused on every push, and the member keeps the key",
    ),
    Mutant(
        "N1c", "revert", "core/src/pull.rs",
        "        .filter(|h| h.confirmed && !h.queued && !h.is_deleted && !served.contains(h.id.as_str()))\n",
        "        .filter(|h| h.confirmed && !h.is_deleted && !served.contains(h.id.as_str()))\n",
        ("not_served_vectors",),
        "R12-N1: the core names an unsent write a list from 0 left out",
        py=("tests/test_not_served_vectors.py::test_each_case",),
        web=("tests/test_not_served_vectors.py::test_the_page_module_gives_each_case",),
    ),
    # R12-N3: other content at the version held is a conflict, not "no loss".
    Mutant(
        "N3a", "revert", "core/src/pull.rs",
        "                Some(s) if s.version == h.version && !h.hash.is_empty() && s.hash == h.hash => {\n",
        "                Some(s) if s.version >= h.version => {\n",
        ("lost_by_server_vectors",),
        "R12-N3: a server copy at the version held or newer is no loss whatever it holds",
        py=("tests/test_lost_by_server_vectors.py::test_each_case",
            "tests/test_r12_n3_other_content_same_version.py"),
        web=("tests/test_lost_by_server_vectors.py::test_the_page_gives_each_case",),
    ),
    Mutant(
        "N3b", "revert", "src/sezam/vault/sync_common.py",
        '         "own": True, "hash": row["payload_hash"] or ""}\n',
        '         "own": True, "hash": ""}\n',
        ("tests/test_core_differential.py::test_each_client_function_answers_as_the_core_through_the_core",),
        "R12-N3: the desktop sends no hash of its copy (every same version a conflict)",
    ),
    # R12-N5: the page saves its own copies by their verified signer.
    Mutant(
        "N5a", "revert", "web/static/js/app.js",
        "own = obj => obj.signer === state.userId;\n",
        "own = obj => obj.owner_id === state.userId;\n",
        ("tests/test_r12_n5_web_export_own.py",),
        "R12-N5: the page tells its own copies by the owner, not the verified signer",
    ),
    # R12-N4: an import after a password change sends no item under a key the server lacks.
    Mutant(
        "N4a", "revert", "web/static/js/app.js",
        "        const former = formerKeks.find(kek => kekOpensKey(object, kek, _sodium));\n",
        "        const former = null;\n",
        ("tests/test_r12_n4_web_import_after_password_change.py",),
        "R12-N4: the page does not re-wrap a key of the former password",
    ),
    Mutant(
        "N4b", "revert", "web/static/js/app.js",
        "                keysLeft.has(object.id) || keyFolders.has(object.id) ||\n"
        "                (object.object_type !== 'dek' && keysLeft.has(sealingDekId(object))) ||\n",
        "                keysLeft.has(object.id) ||\n",
        ("tests/test_r12_n4_web_import_after_password_change.py",),
        "R12-N4: the page queues what is sealed under a key it left out",
    ),
    # Review 12 (web, low): M5 survived it; the others undo this round's fixes.
    Mutant(
        "M5", "revert", "web/static/js/app.js",
        "    if (password === null) return false;\n"
        "    if (!(await currentPasswordProof(password)))",
        "    if (password === null) return true;\n"
        "    if (!(await currentPasswordProof(password)))",
        ("tests/test_r12_web_lock_during_password_dialog.py",),
        "R12 web: a cancelled password dialog takes the server's state",
    ),
    Mutant(
        "W12a", "revert", "web/static/js/app.js",
        "        if (!restoredDetail && !stateRechecked && !older) return pullAndBuildTreeLocked(session, true);\n",
        "",
        ("tests/test_r12_web_low_max_seq_one_reply.py",),
        "R12 web: one reply with a low max_commit_seq asks to take the server's state",
    ),
    Mutant(
        "W12b", "revert", "web/static/js/app.js",
        "    _openPasswordDialog?.(null);\n    // Stop JWT refresh timer\n",
        "    // Stop JWT refresh timer\n",
        ("tests/test_r12_web_lock_during_password_dialog.py",),
        "R12 web: a lock leaves the password dialog open under the sync lock",
    ),
    Mutant(
        "W12c", "revert", "web/static/js/app.js",
        "        if (!base || (Number(object.version) > base.version &&\n",
        "        if (!base || (true &&\n",
        ("tests/test_r12_web_import_unsigned_base.py",),
        "R12 web: the import queues a copy not above the server's by the file's unsigned base_*",
    ),
    Mutant(
        "N6a", "revert", "src/sezam/vault/snapshots.py",
        "        if info.reason == UNSENT_COPY and not unsent:\n            continue\n",
        "",
        ("tests/test_r12_n6_password_change_keeps_unsent_copy.py",),
        "R12-N6: a password change deletes the only copy of the work the server lost",
    ),
    Mutant(
        "N6b", "revert", "src/sezam/vault/crud.py",
        "        self._reseal_unsent_copies(old_kek)\n        old_kek[:]",
        "        old_kek[:]",
        ("tests/test_r12_n6_password_change_keeps_unsent_copy.py",),
        "R12-N6: the copy of the unsent work stays under the old password",
    ),
    Mutant(
        "N6c", "revert", "src/sezam/cli.py",
        "        unsent = unsent_copies(vault.db.path.parent)\n",
        "        unsent = []\n",
        ("tests/test_r12_n6_password_change_keeps_unsent_copy.py",),
        "R12-N6: 'sezam status' does not name the copy of the unsent work",
    ),
    Mutant(
        "N7c", "revert", "mobile/lib/services/vault_service.dart",
        "        for (final kek in former) {\n          dek ??=",
        "        for (final kek in const <Uint8List>[]) {\n          dek ??=",
        ("tests/test_r11_phone_export_keys.py",),
        "R12-N7: the phone's import does not try the KEKs before a password change",
    ),
    Mutant(
        "N7d", "revert", "mobile/lib/services/sync_service.dart",
        "      if (former != null) {\n",
        "      if (false && former != null) {\n",
        ("tests/test_r11_phone_export_keys.py",),
        "R12-N7: the phone's password change keeps no former KEK",
    ),
    Mutant(
        "N7e", "revert", "mobile/lib/services/sync_service.dart",
        "      held: held,\n",
        "      held: const [],\n",
        ("tests/test_r12_n7_phone_resync_crash.py",),
        "R12-N7: the full resync holds its own copies only in memory over the pull",
    ),
    Mutant(
        "N7f", "revert", "mobile/lib/services/sync_service.dart",
        "    if (!fullResync) await _finishInterruptedResyncExports();\n",
        "",
        ("tests/test_r12_n7_phone_resync_crash.py",),
        "R12-N7: no sync finishes the file a crash left mid full resync",
    ),
    Mutant(
        "R409a", "revert", "src/sezam/vault/sync_resync.py",
        "            pulled = self.pull()\n",
        "            self._db.set_meta(SERVER_ROLLBACK_META, str(anchor_seq))\n"
        "            pulled = {}\n",
        ("tests/test_r12_one_409_no_rollback_flag.py",),
        "R12 (desktop): one 409 history_changed marks the server as gone back",
    ),
    Mutant(
        "R409b", "revert", "mobile/lib/services/sync_service.dart",
        "        _toTell(await _pull(fullResync: false));\n        throw const SyncException(",
        "        await _db.setSetting(serverRollbackSetting, '$checkSeq');\n        throw const SyncException(",
        ("tests/test_r11_phone_rollback_one_reply.py",),
        "R12 (phone): one 409 history_changed marks the server as gone back",
    ),
    Mutant(
        "N7h", "revert", "src/sezam/vault/revocation.py",
        "        if not pinned_before:\n",
        "        if not vault.db.fetchone(\"SELECT 1 FROM known_keys WHERE user_id = ?\", (user_id,)):\n",
        ("tests/test_sync_state_machine.py::test_sync_state_machine_refused_fingerprint_pinned_by_the_grants_pull",),
        "R12-N7f: a refused fingerprint the grant's own pull pinned stays pinned",
    ),
    Mutant(
        "N8", "revert", "server/app/team_log.py",
        "        bodies=[body for body, _ in own],\n        step_admin=[bool(step[\"admin\"]) for _, step in own],\n",
        "        bodies=bodies,\n        step_admin=[bool(step[\"admin\"]) for step in steps],\n",
        ("tests/test_r12_n8_restore_sends_each_body_once.py::test_the_core_gets_only_the_member_s_records_and_their_steps",),
        "R12-N8: every body of the restore goes to the core for every member it names",
    ),
    Mutant(
        "R12v", "revert", "server/app/team_log.py",
        "        if refusal is None:\n            continue\n",
        "        if refusal not in (\"keys\", \"admin_only\"):\n            continue\n",
        ("tests/test_r12_unknown_core_verdict_refuses.py::test_a_restore_with_an_unknown_verdict_is_refused",),
        "R12: a restore with a core verdict the server does not know goes through",
    ),
    Mutant(
        "R12u", "revert", "server/app/team_log.py",
        "    ) is True  # review 12: any other answer is not \"the admin\"\n",
        "    )\n",
        ("tests/test_r12_unknown_core_verdict_refuses.py::test_only_true_makes_the_uploader_the_team_admin",),
        "R12: any truthy core answer makes the uploader the team admin",
    ),
    Mutant(
        "R12d", "revert", "src/sezam/vault/crud.py",
        "        if above + below >= MAX_FOLDERS_ABOVE:\n            raise Refused(\n",
        "        if above + below > MAX_FOLDERS_ABOVE:\n            raise Refused(\n",
        ("tests/test_r12_own_folders_past_the_depth_limit.py",),
        "R12: the desktop keeps a folder with 64 folders above it, which the other devices refuse",
    ),
    Mutant(
        "R12m", "revert", "src/sezam/vault/crud.py",
        "        self._require_within_depth(new_parent_id, self._levels_below(node_id))\n",
        "        self._require_within_depth(new_parent_id)\n",
        ("tests/test_r12_own_folders_past_the_depth_limit.py::test_a_subtree_is_not_moved_past_the_limit",),
        "R12: a folder's subtree is moved past the limit, only the folder itself is counted",
    ),
    Mutant(
        "R12p", "revert", "mobile/lib/services/vault_service.dart",
        "    if (above >= maxFoldersAbove) {\n",
        "    if (above > maxFoldersAbove) {\n",
        ("tests/test_r12_own_folders_past_the_depth_limit.py::test_the_phone_creates_nothing_the_laptop_refuses_as_too_deep",),
        "R12: the phone keeps a folder with 64 folders above it, which the other devices refuse",
    ),
    Mutant(
        "R12w", "revert", "web/static/js/app.js",
        "        else if (existingNode.parent_ref !== parentRef) webRequireWithinDepth(parentRef, webLevelsBelow(id));\n",
        "        else if (existingNode.parent_ref !== parentRef) webRequireWithinDepth(parentRef);\n",
        ("tests/test_r12_web_depth_limit.py",),
        "R12: the browser moves a folder's subtree past the limit, only the folder itself is counted",
    ),
    Mutant(
        "N9", "revert", "server/app/database.py",
        "                    pass  # the first error is raised below\n",
        "                    raise\n",
        ("tests/test_r12_n9_rollback_keeps_cancellation.py",),
        "R12-N9: a failed rollback's error replaces the cancellation, shutdown waits for SIGKILL",
    ),
    Mutant(
        "R12q", "revert", "src/sezam/mcp/approval.py",
        "    return (\"user\", peer) if peer is not None else _OWNER\n",
        "    return (\"user\", peer) if peer is not None else (\"connection\", _connection.get())\n",
        ("tests/test_r12_approval_cap_l1_global.py",),
        "R12: the owner's own agents get MAX_WAITING_PER_USER questions per connection",
    ),
    Mutant(
        "R12l", "revert", "src/sezam/mcp/server.py",
        "            with oplock.patience(AI_LOCK_WAIT):\n",
        "            with oplock.patience(oplock.capped(3600)):\n",
        ("tests/test_r12_ai_refusal_under_lock.py",),
        "R12: an agent's call waits the vault's full lock time (5 s SQLite, 120 s write lock)",
    ),
    Mutant(
        "R12s", "revert", "src/sezam/mcp/broker.py",
        "                raise  # review 12: a busy vault is not \"nothing found\"\n",
        "                continue\n",
        ("tests/test_r12_ai_refusal_under_lock.py",),
        "R12: a search under another program's lock answers 'nothing found'",
    ),
    Mutant(
        "R12g", "revert", "server/app/auth.py",
        "    return _signature_ok(message, signature, signing_pk)\n",
        "    return _signature_ok(message, signature, signing_pk) or _signature_ok(challenge, signature, signing_pk)\n",
        ("tests/test_r12_bare_signature_login_gone.py",),
        "R12 part 3: a bare challenge signature logs in again",
    ),
    Mutant(
        "R12h", "revert", "src/sezam/vault/org_recovery_server.py",
        "    signature = signing_key.sign(auth_challenge_message(challenge)).signature.hex()\n",
        "    signature = signing_key.sign(bytes.fromhex(challenge)).signature.hex()\n",
        ("tests/test_r12_bare_signature_login_gone.py",),
        "R12 part 3: the desktop signs the org recovery challenge bare",
    ),
    Mutant(
        "R12c", "revert", "web/static/js/app.js",
        "            if (!isEncryptedEnvelope(payloadBytes)) throw new Error('Folder is not sealed');\n",
        "            if (!isEncryptedEnvelope(payloadBytes)) { decryptedNodes.push({ ...JSON.parse(atob(obj.payload)), "
        "...signedFields(obj), personal: false }); continue; }\n",
        ("tests/test_r12_web_no_legacy_readers.py",),
        "R12 part 3: the page reads a plaintext folder again",
    ),
    Mutant(
        "R12k", "revert", "server/app/database.py",
        "                lacking.append(f\"{table}.{column}\")\n",
        "                pass\n",
        ("tests/test_r12_one_current_schema.py",),
        "R12 part 3: a database an older version created, lacking a column, starts",
    ),
    Mutant(
        "R12y", "revert", "server/app/database.py",
        "            elif have != wanted:\n",
        "            elif False:\n",
        ("tests/test_r12_one_current_schema.py",),
        "R12 part 3 (capability review 858): a column of an older type starts",
    ),
    # Capability run 871: the state machine's step 4 after a restore shares
    # again only what the restore took; the oracle still kills a revocation
    # queued on a former admin after a restore (0653e21, seed 120506 @73).
    Mutant(
        "SA73", "revert", "src/sezam/vault/sync_common.py",
        "    if team is None or not teamlog.is_admin(team, user_id):\n",
        "    if team is None:\n",
        ("tests/test_r12_former_admin_queues_no_revocation.py",),
        "R12 seed 120506 @73: a former admin queues no withdrawal it cannot run",
    ),
    # R12 seed 120504 SA-a: the oracle counts what a full resync replaced as
    # exported; it relies on the copy the resync saves first.
    Mutant(
        "SA77", "open", "src/sezam/vault/sync_resync.py",
        "        self._db.backup(exported)\n",
        "",
        ("tests/test_r12_seed120504_resync_exports_a_move_back.py",),
        "RC1 #528 rule (b): a full resync takes the server's state without saving this device's copy",
    ),
    # R12 seed 120504 TL2: the 'ai off' oracle takes a refusal as retired
    # while a sibling holds the rotation; it relies on the wait ending.
    Mutant(
        "TL2", "open", "src/sezam/vault/sync_client.py",
        "                raise KeyEpochStale() from exc\n            if server_error(exc, 401):\n",
        "                raise\n            if server_error(exc, 401):\n",
        ("tests/test_identity_rotation.py::test_another_desktop_of_the_account_takes_the_new_identity_over",),
        "a device whose key a sibling's rotation retired is not told to take the keys over",
    ),
    # R12 seed 120504 TL-f: the oracle excuses a refused rejoin only for a
    # member the signed log removed; it relies on the server refusing those.
    Mutant(
        "TL3", "open", "server/app/routers/auth.py",
        "        member is not None and member.active\n",
        "        member is not None\n",
        ("tests/test_r12_seed120504_rejoin_after_a_queued_removal.py",),
        "a member the signed log removed rejoins the reseeded server",
    ),
    # Review 12 of d70aba5, process: three holes of commit discipline and
    # recommendation 2.
    Mutant(
        "P12a", "revert", "scripts/commit_discipline.py",
        "            if probes_only_names(done.stdout, _rule_before(commit, repo)):\n",
        "            if False:\n",
        ("tests/test_r12_commit_discipline_holes.py",),
        "R12 process: a red failing only on hasattr counts as red",
    ),
    Mutant(
        "P12b", "revert", "scripts/commit_discipline.py",
        "    if ORACLE_HELPERS in before:\n",
        "    if False:\n",
        ("tests/test_r12_commit_discipline_holes.py",),
        "R12 process: an assert removed from an oracle helper is no loosening",
    ),
    Mutant(
        "P12c", "revert", "scripts/commit_discipline.py",
        "    if changed := product_paths(paths):\n",
        "    if changed := []:\n",
        ("tests/test_r12_commit_discipline_holes.py",),
        "R12 process: 'No fix:' may change product code",
    ),
    Mutant(
        "P12d", "revert", "scripts/commit_discipline.py",
        "        if not attacked:\n",
        "        if False:\n",
        ("tests/test_r12_commit_discipline_holes.py",),
        "R12 process: a narrowed oracle needs no attacking test",
    ),
    Mutant(
        "P12e", "revert", "scripts/core_calls.py",
        "        if have < allowed:\n",
        "        if False:\n",
        ("tests/test_r12_core_rule_copies.py",),
        "R12 process: a client's core call may go (a rule decided in the client)",
    ),
    Mutant(
        "P12f", "revert", "scripts/core_calls.py",
        "            if not asks:\n",
        "            if False:\n",
        ("tests/test_r12_core_rule_copies.py",),
        "R12 process: a client function under a core rule's name may decide it",
    ),
    Mutant(
        "P12g", "revert", "scripts/commit_discipline.py",
        "        changed = [path for path in changed if path not in oracle]\n",
        "",
        ("tests/test_commit_discipline.py::test_a_commit_without_product_code_runs_its_red_on_the_parents_oracle[False]",),
        "Capability run 871: a red of a commit without product code runs on its own oracle",
    ),
    Mutant(
        "P12h", "revert", "scripts/commit_discipline.py",
        '        if _core_tree(full, repo) and _core_tree(full, repo) != _core_tree("HEAD", repo):\n',
        "        if False:\n",
        ("tests/test_commit_discipline.py::test_a_red_line_runs_on_its_own_trees_core_though_a_later_commit_changes_it",),
        "CI of 49e1fe4: an old commit's red runs with the head's sync core, which refuses what the old code sends",
    ),
    Mutant(
        "CI1", "revert", ".github/workflows/tests.yml",
        "    if: always() && github.event_name != 'schedule'\n",
        "    if: github.event_name != 'schedule'\n",
        ("tests/test_r17_ci_hygiene.py::test_the_check_main_requires_is_green_only_when_both_halves_are",),
        "the check main requires is skipped when half of the suite failed, and a skipped check counts as passed",
    ),
    Mutant(
        "CI2", "revert", ".github/workflows/tests.yml",
        "        run: python -m pytest -q --ignore-glob='tests/test_r13_*.py'\n",
        "        run: python -m pytest -q --ignore-glob='tests/test_r1*.py'\n",
        ("tests/test_r17_ci_hygiene.py::test_the_two_halves_of_the_python_suite_are_the_whole_suite",),
        "test files that neither half of the python suite runs",
    ),
    Mutant(
        "RG11", "revert", "src/sezam/vault/sync_resync.py",
        "            self._restore_own_dek_wraps(own_wraps, objects)\n",
        "            pass\n",
        ("tests/test_sync_state_machine.py::test_sync_state_machine_full_resync_lies",),
        "R11-P0-4 oracle: a lying full resync must not take DEK wraps the KEK no longer opens",
    ),
    # R11-P0-5: the AI 'off' does not depend on SQLite.
    Mutant(
        "KS1", "revert", "src/sezam/vault/ai_access.py",
        "            if marked_off(vault.db.path):\n                return _marked_state(state)\n",
        "",
        ("tests/test_r11_ai_off_without_sqlite.py",),
        "R11-P0-5: a restarted broker reads only the vault rows another program keeps from the 'off'",
    ),
    Mutant(
        "KS2", "revert", "src/sezam/cli.py",
        "        vault.unlock_with_kek(kek, settle=False)\n",
        "        vault.unlock_with_kek(kek)\n",
        ("tests/test_r11_ai_off_without_sqlite.py",),
        "R11-P0-5: the unlock after the brake writes and waits for another program",
    ),
    Mutant(
        "KS3", "revert", "src/sezam/mcp/agent_sessions.py",
        "        entry = vault.read_entry(login.entry_id, audit=False)\n",
        "        entry = vault.read_entry(login.entry_id)\n",
        ("tests/test_r11_ai_off_without_sqlite.py",),
        "R11-P0-5: ending the agent's logins writes an audit record and waits",
    ),
    Mutant(
        "KS4", "revert", "src/sezam/vault/ai_access.py",
        "        if later is not None and later != seen:\n",
        "        if False:\n",
        ("tests/test_r11_ai_off_without_sqlite.py",),
        "R11-P0-5: 'ai on' removes an 'off' marked while it ran",
    ),
    Mutant(
        "KS5", "revert", "src/sezam/gui/ai_switch.py",
        '        braking = kind == "off"\n',
        "        braking = False\n",
        ("tests/test_r11_ai_off_without_sqlite.py",),
        "R11-P0-5: the GUI brake waits behind another switch job",
    ),
    Mutant(
        "G1", "open", "src/sezam/vault/revocation.py",
        "        node_id, user_id, bytes.fromhex(member.encryption_pk), access_level, relevel=relevel\n",
        "        node_id, user_id,\n"
        "        bytes.fromhex(client._request(\"GET\", f\"/api/users/{user_id}/keys\", auth=True)[\"encryption_pk\"]),\n"
        "        access_level, relevel=relevel\n",
        ("tests/test_sync_state_machine.py::test_sync_state_machine_swapped_member_key",),
        "INV-3 (7c10379, S6.1): a grant seals for the team log's member key, not /api/users' answer",
    ),
    # R11-close-4: the handover oracle compares with the log the admin holds.
    Mutant(
        "HO1", "revert", "src/sezam/vault/team_migration.py",
        '        ("member.role", {"user_id": user_id, "role": "admin"}),\n',
        '        *[("access.set", {"folder": f, "user_id": user_id, "level": "write"}) for f in sorted(state.folders)],\n'
        '        ("member.role", {"user_id": user_id, "role": "admin"}),\n',
        ("tests/test_sync_state_machine.py::test_sync_state_machine_team_log_hands_the_role_over_and_back",),
        "INV-1 (8bc70f7 M1): a handover grants the new admin no access, the role holds the keys",
    ),
    # R11-close-5: an 'off' a device with stale keys cannot anchor says why.
    Mutant(
        "AO1", "revert", "src/sezam/mcp/control.py",
        "        return str(exc) or type(exc).__name__\n    return None\n",
        "        return None\n    return None\n",
        ("tests/test_review14_ai_off_anchored.py::test_an_unreachable_server_does_not_hold_back_the_brake",),
        "INV-7 (R11-P0-5): an 'off' the server did not take is reported, never silently dropped",
    ),
    # Review 11 R11-P2-4: the review's mutants no test killed at de4a8891.
    Mutant(
        "O12w", "open", "web/static/js/app.js",
        "        if (err.teamLogCause) return err;\n        throw err;\n",
        "        return Object.assign(err, { teamLogCause: 'log_gone', teamLogLost: true });\n",
        ("tests/test_r11_p2_4_web_refusal_and_cached_identity.py",),
        "webTeamLogRefusal makes any error of the team log pull a lost log (log_gone)",
    ),
    Mutant(
        "N7b", "revert", "web/static/js/app.js",
        "        if (authResp.key_material_hash === cachedHash) return { authResp, keypairBytes: null, userId: opened.keypairUserId };\n",
        "        if (authResp.key_material_hash === cachedHash) return { authResp, keypairBytes: null, userId: authResp.user_id };\n",
        ("tests/test_r11_p2_4_web_refusal_and_cached_identity.py",),
        "a sign-in through the cached keypair takes its identity from the verify reply",
    ),
    # N1: any active member's voucher list counts. The rule is the core's
    # (R11-P2-1b); N1 breaks it there and must die on every side, N1d/N1w put
    # the review's copy back beside the core in the desktop and the page.
    Mutant(
        "N1", "open", "core/src/trust.rs",
        "            if crate::teamlog::rules::is_admin(team, id) {\n",
        "            if member.active {\n",
        ("team_log_trust_vectors",),
        "R11-P2-1b: an active member who is not an admin vouches for a retired key's objects",
        py=("tests/test_r11_p2_1a_trust_in_core.py::test_the_core_names_whose_voucher_lists_count",),
        web=("tests/test_r11_p2_1a_trust_in_core.py::test_the_page_asks_the_core_whose_lists_count",),
    ),
    Mutant(
        "N1d", "open", "src/sezam/vault/sync_vouchers.py",
        "            out |= self._lists_of(poster, bytes.fromhex(key))\n",
        "            out |= self._lists_of(poster, bytes.fromhex(key))\n"
        "        for member_id, member in (state.members.items() if state is not None else ()):\n"
        "            if member.active:\n"
        "                out |= self._lists_of(member_id, bytes.fromhex(member.signing_pk))\n",
        ("tests/test_r11_p2_1a_trust_in_core.py", "tests/test_r17_l_voucher_admins_trusted_log.py"),
        "the desktop counts any active member's voucher list beside the core's posters",
    ),
    Mutant(
        "N1w", "open", "web/static/js/app.js",
        "                const posters = webVoucherPosters(signerId, state.voucherKeys[signerId], teamLog?.team, voucherTrusted);\n",
        "                const posters = webVoucherPosters(signerId, state.voucherKeys[signerId], teamLog?.team, voucherTrusted);\n"
        "                for (const [id, m] of Object.entries(teamLog?.team?.members || {})) "
        "if (m.active) posters.push([id, m.signingPk]);\n",
        ("tests/test_r11_p2_1a_trust_in_core.py", "tests/test_key_vouchers_web.py"),
        "the page counts any active member's voucher list beside the core's posters",
    ),
    # R13 deep run 48956113530 (sa0, sa2).
    Mutant(
        "PM1", "revert", "src/sezam/vault/sync_apply.py",
        "            if not is_deleted and existing[\"parent\"] != parent_ref:\n"
        "                self._pulled_moves.append(obj_id)\n",
        "",
        ("tests/test_r13_pulled_move_takes_target_key.py",),
        "R13 sa0: a folder another device moved stays on its former key here",
    ),
    Mutant(
        "PM1w", "revert", "web/static/js/app.js",
        "        if (rec.object_type === 'node' && !rec.is_deleted && rec.id !== id && !objects[rec.id]) {\n",
        "        if (false) {\n",
        ("tests/test_r13_web_item_in_queued_folder.py",),
        "R13 sa2: the page's write rule does not know the folders it queued offline",
    ),
    Mutant(
        "WR1", "open", "web/static/js/app.js",
        "    if (refusal) throw Object.assign(teamLogRefusedError(refusal), { writeRule: true });\n",
        "    if (refusal && refusal !== 'folder waits for a re-key') throw Object.assign(teamLogRefusedError(refusal), "
        "{ writeRule: true });\n",
        ("tests/test_r13_restore_sends_what_does_not_wait.py",),
        "R16-N26: the page sends a write into a team folder that waits for a re-key",
    ),
    # R13 tl4: the oracle no longer calls forged the record a forger signed
    # with the admin's stolen key once a device of the admin signed it too.
    # A server that takes the forger's history, and an oracle that counts the
    # forger's signatures as a device's, are still caught.
    Mutant(
        "FG1", "open", SERVER,
        "            spans.append((index - 1, index - 1))\n            rotated, named = None, {}\n",
        "            rotated, named = None, {}\n",
        ("tests/test_r13_handover_signs_the_record_a_forger_signed.py",),
        "INV-2: a restore takes a second admin on the way where the author changes (the stolen-key history)",
    ),
    Mutant(
        "FG1o", "open", "tests/test_sync_state_machine.py",
        "            return records + [_FORGER_SIGNS(body, key)]\n",
        "            return records + [teamlog.sign_record(body, key)]\n",
        ("tests/test_r13_handover_signs_the_record_a_forger_signed.py",),
        "INV-2 oracle: what a forger signs counts as signed by a device (no forged history is forged)",
    ),
    # R13 deep run d9 (sa91): "The queued team changes were refused again and again".
    Mutant(
        "TQ1", "revert", "src/sezam/vault/team_log_local.py",
        "        if own is not None and own.signing_pk != signing_key.verify_key.encode().hex():\n",
        "        if self._log_names_another_own_key(state):\n",
        ("tests/test_r13_stale_team_change_while_rotation_waits.py",),
        "R13 sa91: the queue is judged by nobody while this device's own identity rotation waits",
    ),
    # R13 deep run d9 (sa93): an identity rotation after the server lost its team log.
    Mutant(
        "RU1", "revert", KC,
        "        if team is not None and row[\"dek_id\"] not in team.dek_index:\n",
        "        if False:\n",
        ("tests/test_r13_rotation_meets_a_key_the_log_lost.py",),
        "R13 sa93: the change of the keys names an envelope on a key the team log does not know",
    ),
    Mutant(
        "RU2", "revert", "src/sezam/vault/sync_pull.py",
        "            self._seal_again_what_the_log_keys_do_not_open()\n",
        "            pass\n",
        ("tests/test_r13_rotation_meets_a_key_the_log_lost.py",),
        "R13 sa93: an envelope sealed under a retired identity is never sealed again for its reader",
    ),
    # R13 deep run 48915015061 (sa3).
    Mutant(
        "LS1", "revert", "src/sezam/vault/pending_states.py",
        "    if not int(db.get_meta(\"last_known_commit_seq\") or \"0\"):\n"
        "        return {}\n"
        "    held = db.get_meta_json(KEY_CHANGE_HELD_META) or {}\n",
        "    held = db.get_meta_json(KEY_CHANGE_HELD_META) or {}\n",
        ("tests/test_full_resync_ends_a_hold.py::test_a_saved_copy_brought_back_asks_the_server_too",),
        "R13 sa3: a pull from checkpoint 0 judges again the unverified copies another server state had served",
    ),
    Mutant(
        "LS1r", "revert", "src/sezam/vault/sync_resync.py",
        "            self._db.set_meta_json(pending_states.KEY_CHANGE_HELD_META, {})\n",
        "",
        ("tests/test_full_resync_ends_a_hold.py::test_after_the_servers_state_nothing_comes_out_of_the_corner",),
        "R13 sa3: a full resync keeps what waited for a key change though the server no longer serves it",
    ),
    Mutant(
        "PH5a", "revert", "src/sezam/vault/sync_apply.py",
        "                if decision != \"apply\" and still_left:\n",
        "                if False:\n",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "R13 ph5: unsent work a full resync left in place of a held-back copy outranks the server's copy",
    ),
    Mutant(
        "PH5b", "revert", "src/sezam/vault/sync_vouchers.py",
        "        dropped = self._asked_again = self._db.get_meta_json(pending_states.DROPPED_HELD_META) or {}\n",
        "        dropped = self._asked_again = {}\n",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "R13 ph5: nothing asks again for the copy a dropped hold stood in for",
    ),
    Mutant(
        "PH5c", "open", "src/sezam/vault/sync_apply.py",
        "            from_base_on = version > base_version or (\n",
        "            from_base_on = True or (\n",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "INV-4: the row a full resync left takes a copy older than the one its work was made on",
    ),
    Mutant(
        "PH5d", "branch", "src/sezam/vault/sync_vouchers.py",
        "            and str(obj.get(\"signature\") or obj.get(\"client_signature\") or \"\").lower() != dropped[obj[\"id\"]]\n",
        "",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "R11-P1-5: the copy 'pull --drop-held' dropped is held back again by the pull that asks again",
    ),
    Mutant(
        "PH5e", "open", "src/sezam/vault/sync_apply.py",
        "                version == base_version and pulled_hash == base_hash and self._held_as_verified(obj_id, version))\n",
        "                version == base_version and pulled_hash == base_hash)\n",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "R17-N1: the row a full resync left takes its base version signed again as deleted",
    ),
    Mutant(
        "PH5f", "revert", "src/sezam/vault/sync_state.py",
        "            for table in (\"nodes\", \"entries\"):\n                rebased += self._db.execute(\n",
        "            for table in ():\n                rebased += self._db.execute(\n",
        ("tests/test_r13_resync_hold_gives_way_to_servers_copy.py",),
        "R13 ph5: a change made on a row a full resync left is sent on a base no server held",
    ),
    Mutant(
        "RA1", "revert", "src/sezam/vault/sync_pull.py",
        "        if asked_for is not None:\n            since = 0\n",
        "        if False:\n            since = 0\n",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: a pull never asks the list from 0 for a copy behind its cursor",
    ),
    Mutant(
        "RA2", "branch", "src/sezam/vault/sync_reask.py",
        "    held = {i: s for i, s in _held_not_asked(db).items() if i not in served}\n",
        "    held = {}\n",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: a copy held back for a retired key is never asked for again",
    ),
    Mutant(
        "RA3", "branch", "src/sezam/vault/sync_reask.py",
        "    return held if held or conflict else None\n",
        "    return held if held else None\n",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: a push conflict no delta explains is never asked for",
    ),
    Mutant(
        "RA4", "open", "src/sezam/vault/sync_reask.py",
        "        object_id: [version, payload_hash, bool(asked or from_zero)]\n",
        "        object_id: [version, payload_hash, False]\n",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: a server that leaves the copy out gets every pull to ask its list from 0",
    ),
    Mutant(
        "RA5", "revert", "src/sezam/vault/sync_pull.py",
        "served=bool(served) and not asked_at_rest)\n",
        "served=bool(served))\n",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: unsent work reads as a server that went back when a pull asks the list from 0",
    ),
    Mutant(
        "RA6", "open", "src/sezam/vault/sync_pull.py",
        "        asked_at_rest = asked_for is not None and not resp[\"objects\"]",
        "        asked_at_rest = asked_for is not None",
        ("tests/test_r13_x2_push_conflict_no_pull_explains.py",),
        "R13 x2: a delta with objects at an unchanged cursor is taken when a list from 0 is asked after it",
    ),
    Mutant(
        "EH1", "revert", "src/sezam/vault/sync_apply.py",
        "                    not_taken[obj_id] = obj\n",
        "                    pass\n",
        ("tests/test_r13_refused_envelope_waits_for_the_log.py",),
        "r12 sa: an envelope the log refuses for a grant the server lost is forgotten, not held",
    ),
    Mutant(
        "FQ1", "revert", "src/sezam/vault/team_log_fork.py",
        "        if requeued:\n"
        "            _set_queued_changes(db, requeued + queued_changes(db))\n",
        "",
        ("tests/test_r13_remade_grant_waits_in_the_queue.py",),
        "r12 sa: a followed fork does not queue this account's lost grant again (its envelope stays alone)",
    ),
    Mutant(
        "EH2", "revert", "src/sezam/vault/sync_writers.py",
        "            and (to_removed(obj) or (target := team.members.get(obj.get(\"target_user_id\") or \"\")) is not None\n",
        "            and ((target := team.members.get(obj.get(\"target_user_id\") or \"\")) is not None\n",
        ("tests/test_guard_removals.py::test_a_share_a_stand_in_never_saw_is_taken_back",),
        "r12 sa: a kept envelope of this account's is not judged again once the log removed its member",
    ),
    Mutant(
        "EH3", "branch", "src/sezam/vault/sync_writers.py",
        "            or teamlog.current_key(team, found[0]) == obj.get(\"parent_ref\") or to_removed(obj)\n",
        "            or teamlog.current_key(team, found[0]) == obj.get(\"parent_ref\")\n",
        ("tests/test_guard_removals.py::test_a_share_a_stand_in_never_saw_is_taken_back",),
        "r12 sa: a removed member's kept envelope is dropped, not withdrawn, once another account re-keyed its folder",
    ),
    Mutant(
        "EH4", "revert", "src/sezam/vault/revocation.py",
        "        _queue_refused_grants(vault, client, user_id)\n",
        "",
        ("tests/test_r13_refused_grant_of_a_removed_member.py",),
        "r12 sa: a removal made where the grant's envelope was refused re-keys nothing itself",
    ),
    # R13 deep run 48930588678 (sa4).
    Mutant(
        "UR1", "revert", "src/sezam/vault/sync_resync.py",
        "            if adopted is not None and own_root is not None:\n",
        "            if False:\n",
        ("tests/test_r13_full_resync_drops_the_unsent_root.py",),
        "R13 sa4: a full resync that adopts the account's root keeps the device's own unsent root, queued",
    ),
    Mutant(
        "UR2", "revert", "src/sezam/vault/sync_resync.py",
        "            adopted = served_root_to_adopt(self._db, self._dek_mgr, served_rows)\n",
        "            adopted = served_rows[0] if served_rows else None\n",
        ("tests/test_r13_full_resync_drops_the_unsent_root.py",),
        "R13 sa4: a full resync gives the root mark to the first top-level node served, not one this device opens",
    ),
    Mutant(
        "UR3", "open", "src/sezam/vault/personal_root.py",
        "            continue  # Not our tree (e.g. a member without an envelope yet).\n",
        "            pass\n",
        ("tests/test_r13_full_resync_drops_the_unsent_root.py",),
        "R13 sa4: the shared choice of a served root takes one this device's keys do not open",
    ),
    Mutant(
        "PA1", "revert", "src/sezam/vault/sync_state.py",
        "        if verdict != \"reissued\" or not before or not sent or (last_seq and not before.get(\"token\")):\n",
        "        if True:\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "R13 d12-tl1: one push answer with a wrong commit_seq or token reads as a server that went back, for good",
    ),
    Mutant(
        "PA1a", "open", "src/sezam/vault/sync_state.py",
        "            served.get(obj_id) != signature for obj_id, signature in sent.items()\n",
        "            False for obj_id, signature in sent.items()\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "INV-4: a server that lost a push is taken for one whose answer was wrong: what the push sent is not asked for",
    ),
    Mutant(
        "PA1b", "open", "src/sezam/vault/sync_state.py",
        "        if pull_gate(last_seq, before.get(\"token\"), again, rollback_pending=False, recheck=True) != \"apply\" or any(\n",
        "        if any(\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "INV-4: a server that went back behind this device's last pull passes by serving what the push sent",
    ),
    Mutant(
        "PA1c", "open", "src/sezam/vault/sync_state.py",
        "        if sent is None or not only_objects or len(signed) != len(accepted) or not all(signed.values()):\n",
        "        if sent is None or len(signed) != len(accepted) or not all(signed.values()):\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "INV-5: a push that carried team log records is vouched for by the objects a pull list serves",
    ),
    Mutant(
        "PA1d", "revert", "src/sezam/vault/sync_state.py",
        "        if reset or named or self._push_answer_was_wrong or seq > int(held.get(\"seq\") or 0):\n",
        "        if reset or self._push_answer_was_wrong or seq > int(held.get(\"seq\") or 0):\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "R13 d12-tl1: a push answer's anchor a pull confirmed stays unconfirmed: objects the cursor has passed are asked for",
    ),
    Mutant(
        "PA2", "open", "src/sezam/vault/sync_client.py",
        "        from ..models import new_ulid\n\n        self.pull()\n",
        "        from ..models import new_ulid\n\n",
        ("tests/test_r13_push_answer_is_no_rollback.py",),
        "INV-8: a device that saw the server go back founds the team log there and invites (the state machine lets it refuse)",
    ),
    # Plan WP0 (b), R13 deep d9-sa92: the settle takes the way out a refused
    # re-key batch names, and only that one.
    Mutant(
        "AB1", "open", "src/sezam/vault/sync_rekey.py",
        "                \"(if it keeps failing: 'sezam abandon-rekey')\"\n",
        "                \"(if it keeps failing, see 'sezam status')\"\n",
        ("tests/test_settle_takes_the_named_way_out.py",),
        "INV-7 oracle: the refused re-key batch names no way out; the settle must not drop it on its own",
    ),
    # Plan WP0 (c), R13 deep tldk3: a refused web write the page keeps queued
    # is the writer's; one the user never made is not.
    Mutant(
        "OW1", "open", "web/static/js/app.js",
        "        try {\n            await saveModalObject(mode, entryId, name, parentRef);\n",
        "        try {\n            if (mode === 'folder' && !entryId) await saveModalObject(mode, entryId, `${name}'`, parentRef)"
        ".catch(() => {});\n            await saveModalObject(mode, entryId, name, parentRef);\n",
        ("tests/test_web_phantom_refused.py::test_the_refused_write_the_page_keeps_queued_is_the_users_own",
         "tests/test_sync_state_machine.py::test_sync_state_machine_saved_program"
         "[TeamLogMachine-r13-tldk3-web-write-refused-for-the-lost-log-stays-queued]"),
        "INV-7 oracle: the page queues a folder the user never made beside the one refused for the lost log",
    ),
    # Plan WP0b, R13 deep tldk1: a removed member's desktop keeps its older
    # copy of the log; a log is taken whole or not at all.
    Mutant(
        "TLR1", "open", "src/sezam/vault/team_log_fork.py",
        "        db.execute(\"DELETE FROM team_log WHERE seq >= ?\", (fork,))\n",
        "        fork = len(copy)  # its own side of the fork stays, the server's records follow it\n",
        ("tests/test_removed_member_device_refuses_fork.py",),
        "INV-7 oracle: a desktop takes a forked log in part (its own side, then the server's records after it)",
    ),
    # R1 (plan WP2, review C4/C5/C7/C8): the append-only key store (the plan's
    # KS1-KS4/KS6 as KR*, KS1-KS5 name older mutants here) ---------
    Mutant(
        "KR1", "revert", "src/sezam/vault/sync_pull.py",
        "            key_store.keep_all_openable(self._db, self._dek_mgr)  # R1: what this pull lets it open\n",
        "",
        ("tests/test_removed_member_cannot_write_with_kept_key.py",),
        "D3: a pull keeps nothing it lets the device open; a removal then leaves the member's device without it",
    ),
    Mutant(
        "KR2", "revert", "src/sezam/vault/key_store.py",
        "    There is no identity store to open such envelopes later.\"\"\"\n    return keep_all_openable(db, dek_mgr)\n",
        "    There is no identity store to open such envelopes later.\"\"\"\n    return 0\n",
        ("tests/test_key_store_survives_takeover.py",),
        "Review C6: a takeover (rebind, account KEK) replaces the identity before what it opened is kept",
    ),
    Mutant(
        "KR3", "open", "src/sezam/vault/key_store.py",
        "    usable = [row for row in rows if held_key_use(_entry(row), named, user)[\"use\"] == \"open\"]\n",
        "    usable = [row for row in rows if held_key_use(_entry(row), named, user)[\"use\"] != \"quarantined\"]\n",
        ("tests/test_key_store_attacks.py",),
        "T-KS3: a kept key opens whatever record the confirmed log has for it (a fork's bytes under the honest log)",
    ),
    Mutant(
        "KR4", "open", "src/sezam/vault/key_store.py",
        "    usable = [row for row in rows if held_key_use(_entry(row), named, user)[\"use\"] == \"open\"]\n",
        "    usable = [row for row in rows if held_key_use({**_entry(row), \"state\": \"held\"}, named, user)"
        "[\"use\"] == \"open\"]\n",
        ("tests/test_key_store_attacks.py",),
        "T-KS4: a quarantined key is used as a held one",
    ),
    Mutant(
        "KR6", "revert", "src/sezam/vault/sync_resync.py",
        "                \"OR dek_id NOT IN (SELECT id FROM deks UNION SELECT id FROM key_store)\"\n",
        "                \"OR dek_id NOT IN (SELECT id FROM deks)\"\n",
        ("tests/test_key_store_survives_full_resync.py",),
        "R1: a full resync deletes the history sealed under a key it pruned from the mirror but kept",
    ),
    Mutant(
        "KR7", "revert", "src/sezam/vault/schema.py",
        "  BEGIN SELECT RAISE(ABORT, 'R1: key_store is append-only (a kept key is never replaced)'); END;\n",
        "  BEGIN SELECT 1; END;\n",
        ("tests/test_key_store_append_only.py",),
        "Review C4: INSERT OR REPLACE and upserts replace a kept key (no DELETE trigger fires for them)",
    ),
    Mutant(
        "KR8", "open", "src/sezam/vault/schema.py",
        "    OR (OLD.team_genesis IS NOT NULL AND (NEW.team_genesis IS NOT OLD.team_genesis\n",
        "    OR (0 AND (NEW.team_genesis IS NOT OLD.team_genesis\n",
        ("tests/test_key_store_append_only.py",),
        "Review C5: a kept key's binding (genesis, folder, author) is written again after it was written once",
    ),
    Mutant(
        "KR9", "revert", "src/sezam/vault/key_store.py",
        "    newcomer_held = not old_matches\n",
        "    newcomer_held = not old_matches\n"
        "    db.execute(\"UPDATE key_store SET state = 'quarantined', why = 'x' WHERE id = ? AND state = 'held'\","
        " (dek_id,))\n",
        ("tests/test_key_store_attacks.py",),
        "Review C7: a second key under an id quarantines the one kept before (a fork locks the honest key out)",
    ),
    Mutant(
        "KR10", "open", "src/sezam/vault/key_store.py",
        "    if source in (\"created\", \"kek\") and named[\"author\"] != _user(dek_mgr):\n",
        "    if False:\n",
        ("tests/test_key_store_attacks.py",),
        "Review C5a: this account's own key is bound to a record another author signed",
    ),
    Mutant(
        "KR11", "revert", "src/sezam/vault/sync_resync.py",
        "            key_store.keep_all_openable(self._db, self._dek_mgr)\n            # Rule (b): what was not sent",
        "            # Rule (b): what was not sent",
        ("tests/test_key_store_survives_full_resync.py",),
        "Review C8: a full resync prunes the mirror before it keeps what this device opens (a device whose "
        "pulls kept nothing, e.g. after an upgrade whose backfill failed, loses the key)",
    ),
    Mutant(
        "KR12", "open", "src/sezam/vault/key_store.py",
        "    genesis, folder, author = binding or (None, None, None)\n    return _WRAP_CONTEXT",
        "    genesis, folder, author = (None, None, None)\n    return _WRAP_CONTEXT",
        ("tests/test_key_store_attacks.py",),
        "Review C5b: the binding (genesis, folder, author) is outside the AEAD AAD and the MAC, so an edited "
        "binding column (raw file access, no triggers) makes a fork's row open under the honest log",
    ),
    Mutant(
        "KR13", "open", "src/sezam/vault/db.py",
        "                exclusive.acquire(exclusive=True, timeout=10.0)\n",
        "                exclusive.acquire(exclusive=False, timeout=10.0)\n",
        ("tests/test_key_store_append_only.py",),
        "Review C9: the 3 -> 4 upgrade runs while another Sezam program (an older one) has the vault open",
    ),
    Mutant(
        "KR14", "revert", "src/sezam/vault/key_store.py",
        "    newcomer_held = not old_matches\n",
        "    newcomer_held = new_matches and not old_matches\n",
        ("tests/test_key_store_attacks.py",),
        "Review C7 (review 1 note 3): neither row matching, the newcomer is quarantined for good and the next "
        "log change can never choose it",
    ),
    Mutant(
        "KR15", "revert", "src/sezam/vault/key_store.py",
        "                        source = \"kek\" if how in (\"kek\", \"created\") else \"import\"\n",
        "                        source = \"import\"\n",
        ("tests/test_key_store_append_only.py",),
        "Review C5a (review 1 note 2): an own key backfilled from a saved copy loses its provenance and is "
        "inert once the log names it under this account",
    ),
    Mutant(
        "KR16", "open", "tests/test_sync_state_machine.py",
        "    elif verb in (\"COMMIT\", \"END\"):\n        _OPENED_KEYS[path].update(*(keys for _name, keys in frames))\n",
        "    elif verb in (\"COMMIT\", \"END\"):\n        frames.clear()\n",
        ("tests/test_key_store_oracle_hook.py",),
        "Review 1 B1: no_device_loses_key_material leaves out every key opened in a transaction that committed",
    ),
    # R13 i21: a member's removal waits on the desktop that ordered it; what goes
    # with it, and when the state machine takes a refused rejoin for right.
    Mutant(
        "QR1", "revert", "src/sezam/vault/team_log_local.py",
        '                self._read_the_keys_of_who_is_removed()\n',
        '',
        (WRT + "::test_the_keys_she_made_as_the_admin_are_read_before_she_goes",),
        'R13 i21: a removal that waited goes out before the keys the member made as the admin are read',
    ),
    Mutant(
        "QR2", "revert", "src/sezam/vault/team_log_local.py",
        '                self._refresh_team_log()  # the next round judges the queue on it\n                raise teamlog.TeamLogError(TEAM_LOG_HEAD_MOVED, None) from exc\n',
        '                raise\n',
        (WRT + "::test_the_keys_she_made_as_the_admin_are_read_before_she_goes",),
        'R13 i21: the log moved on, and the removal goes out on it before anybody asked what the member made meanwhile',
    ),
    Mutant(
        "QR3", "open", "src/sezam/vault/team_log_local.py",
        '                    raise RuntimeError(warning)  # the full resync it names comes first\n',
        '                    pass\n',
        (WRT + "::test_a_server_that_went_back_is_settled_before_the_removal_goes",),
        'R13 i21: the removal goes to a server that went back, before the keys it still serves are read',
    ),
    Mutant(
        "QR4", "revert", "src/sezam/vault/team_log_local.py",
        "f for f, former in team.former_admins.items() if former & removed):",
        "f for f, former in team.former_admins.items() if former):",
        (WRT + "::test_nothing_is_pulled_without_need",),
        'R13 i21: every queued team change pulls first',
    ),
    Mutant(
        "QR6", "open", "tests/test_sync_state_machine.py",
        ' & self.removals_ordered\n',
        '\n',
        (WRT + "::test_any_other_refused_rejoin_is_still_reported",),
        'R13 i21: a member refused though no admin ordered the removal passes',
    ),
    Mutant(
        "QR7", "open", "tests/test_sync_state_machine.py",
        'waited = self._removals_that_wait(self.devices) & self.removals_ordered',
        'waited = set(self.removals_ordered)',
        (WRT + "::test_any_other_refused_rejoin_is_still_reported",),
        'R13 i21: a member refused passes though no removal waited when the database was lost',
    ),
    Mutant(
        "QR8", "open", "tests/test_sync_state_machine.py",
        '        if now is None or now.active:\n            return\n        try:\n            told',
        '        try:\n            told',
        (WRT + "::test_any_other_refused_rejoin_is_still_reported",),
        'R13 i21: a member the log still names is locked out and it passes',
    ),
    Mutant(
        "QR9", "open", "tests/test_sync_state_machine.py",
        '        assert "removed from the team" in told and "export',
        '        assert "export',
        (WRT + "::test_a_removed_member_who_is_not_told_is_reported",),
        "R13 i21: a removed member's desktop that does not name the removal passes",
    ),
    Mutant(
        "QR10", "open", "tests/test_sync_state_machine.py",
        '"removed from the team" in told and "export your own items" in told, (\n            f"{member.name}: is',
        '"removed from the team" in told, (\n            f"{member.name}: is',
        (WRT + "::test_a_removed_member_who_is_not_told_is_reported",),
        "R13 i21: a removed member's desktop that names no way to keep their items passes",
    ),
    Mutant(
        "QR11", "open", "tests/test_sync_state_machine.py",
        '        assert snapshot(member.vault) == held, f',
        '        assert True, f',
        (WRT + "::test_a_refused_rejoin_that_changes_the_vault_is_reported",),
        'R13 i21: a refused rejoin that changes what the member holds passes',
    ),
    Mutant(
        "QR12", "open", "tests/test_sync_state_machine.py",
        '                assert member in str(exc) and "stays',
        '                assert "stays',
        (WRT + "::test_an_admin_who_is_not_told_that_it_waits_is_reported",),
        'R13 i21: a refused removal whose error does not name the member passes',
    ),
    Mutant(
        "QR13", "open", "tests/test_sync_state_machine.py",
        '                assert member in str(exc) and "stays queued" in str(exc) and (',
        '                assert member in str(exc) and (',
        (WRT + "::test_an_admin_who_is_not_told_that_it_waits_is_reported",),
        'R13 i21: a refused removal whose error does not say that it waits passes',
    ),
    Mutant(
        "QR14", "open", "tests/test_sync_state_machine.py",
        '                    member in told.summary and "\'sezam push\'"',
        '                    "\'sezam push\'"',
        (WRT + "::test_an_admin_who_is_not_told_that_it_waits_is_reported",),
        'R13 i21: a waiting removal whose status does not name the member passes',
    ),
    Mutant(
        "QR15", "open", "tests/test_sync_state_machine.py",
        ' and "\'sezam push\'" in told.resolve), (\n                    f"{device}: the removal',
        '), (\n                    f"{device}: the removal',
        (WRT + "::test_an_admin_who_is_not_told_that_it_waits_is_reported",),
        'R13 i21: a waiting removal whose status does not name the push passes',
    ),
    Mutant(
        "QR16", "open", "tests/test_sync_state_machine.py",
        '            if member in self._removals_that_wait([device]) - waited:\n',
        '            if member in self._removals_that_wait([device]):\n',
        (WRT + "::test_a_removal_that_waited_before_is_not_judged_again",),
        'R13 i21: a second refused order of the same removal is judged as the first',
    ),
    Mutant(
        "QR17", "open", "src/sezam/vault/team_log_local.py",
        "                if not server_error(exc, 409, TEAM_LOG_HEAD_MOVED):\n                    raise\n                self._refresh",
        "                self._refresh",
        ("tests/test_review10_team_queue.py",),
        "R13 i21: a change the server refuses counts as a log that moved on, is sent again and stops every push",
    ),
    Mutant(
        "QR18", "revert", "src/sezam/vault/team_log_local.py",
        "f for f, former in team.former_admins.items() if former & removed):",
        "f for f in team.folders if removed):",
        (WRT + "::test_who_was_never_the_admin_is_out_at_once",),
        "R13 i21: a device behind a password change holds back the removal of a member who was never the admin",
    ),
    # R13 i18: a grant waits for a member whose account a restore took; the
    # settle walks the way out the wait names, and only then.
    Mutant(
        "MB1", "open", "tests/test_sync_state_machine.py",
        '                self._bring_back_who_a_device_waits_for(device)\n',
        '                pass\n',
        (MBT + "::test_the_settle_walks_the_rejoin_and_the_member_has_the_folder",),
        'R13 i18: the settle leaves a member whose account a restore took to wait',
    ),
    Mutant(
        "MB2", "open", "tests/test_sync_state_machine.py",
        'self._member_status(user_id) is None and user_id in',
        'user_id in',
        (MBT + "::test_a_wait_for_an_account_the_server_has_is_not_walked",),
        'R13 i18: a member with an account is made to rejoin, a stale wait passes',
    ),
    Mutant(
        "MB3", "open", "tests/test_sync_state_machine.py",
        ' and user_id in self.accounts_lost_by_restore):\n',
        '):\n',
        (MBT + "::test_any_other_wait_still_does_not_settle",),
        'R13 i18: an account lost any other way than by a restore is brought back and nobody hears of it',
    ),
    Mutant(
        "MB4", "open", "tests/test_sync_state_machine.py",
        '            keys = {key for key in keys if teamlog.may_hold_key(state, user_id, key)}\n',
        '',
        (MBT + "::test_any_other_wait_still_does_not_settle",),
        'R13 i18: a wait for a key the log does not give the member is walked',
    ),
    Mutant(
        "MB5", "open", "tests/test_sync_state_machine.py",
        '"SELECT dek_id FROM access_envelopes WHERE id = ? AND user_id = ?", (envelope, user_id))}\n            keys = {key',
        '"SELECT dek_id FROM access_envelopes WHERE id = ? AND user_id != ?", (envelope, user_id))}\n            keys = {key',
        (MBT + "::test_the_settle_walks_the_rejoin_and_the_member_has_the_folder",),
        "R13 i18: the keys that wait are read from other members' envelopes",
    ),
    Mutant(
        "MB6", "open", "tests/test_sync_state_machine.py",
        '            assert (user_id in told.summary and ',
        '            assert (',
        (MBT + "::test_a_wait_the_user_is_not_told_of_is_reported",),
        'R13 i18: a wait that does not name the member passes',
    ),
    Mutant(
        "MB7", "open", "tests/test_sync_state_machine.py",
        '"restored from a backup" in told.summary\n                    and ',
        'True\n                    and ',
        (MBT + "::test_a_wait_the_user_is_not_told_of_is_reported",),
        'R13 i18: a wait that names another cause than the restore passes',
    ),
    Mutant(
        "MB8", "open", "tests/test_sync_state_machine.py",
        '"\'sezam server rejoin\'" in told.resolve and ',
        '',
        (MBT + "::test_a_wait_the_user_is_not_told_of_is_reported",),
        'R13 i18: a wait that does not name the rejoin passes',
    ),
    Mutant(
        "MB9", "open", "tests/test_sync_state_machine.py",
        ' and "\'sezam revoke-user USER_ID\'" in told.drop), (',
        '), (',
        (MBT + "::test_a_wait_the_user_is_not_told_of_is_reported",),
        'R13 i18: a wait without a way out for a member who never comes back passes',
    ),
    Mutant(
        "MB10", "open", "tests/test_sync_state_machine.py",
        '            self.envelopes_lost_by_restore -= {(user_id, key) for key in keys}\n',
        '',
        (MBT + "::test_the_settle_walks_the_rejoin_and_the_member_has_the_folder",),
        'R13 i18: the settle shares the folder again, so an envelope that never goes out passes',
    ),
    Mutant(
        "MB11", "open", "tests/test_sync_state_machine.py",
        '        if came:\n',
        '        if False:\n',
        (MBT + "::test_a_folder_shared_before_that_did_not_wait_is_shared_again",),
        'R13 i18: step 4 is left out for a member who came back',
    ),
    Mutant(
        "MB12", "open", "tests/test_sync_state_machine.py",
        '        self._check_who_was_brought_back()\n',
        '',
        (MBT + "::test_the_settle_walks_the_rejoin_and_the_member_has_the_folder",),
        'R13 i18: nobody checks what the rejoin healed',
    ),
    Mutant(
        "MB13", "open", "tests/test_sync_state_machine.py",
        '            assert not waits, f"{waits} still wait',
        '            assert True, f"{waits} still wait',
        (MBT + "::test_a_way_out_that_does_not_heal_is_reported",),
        'R13 i18: a device that still waits for a member who came back passes',
    ),
    Mutant(
        "MB14", "open", "tests/test_sync_state_machine.py",
        '                    member.vault.dek_mgr.unlock_dek(key)\n                except (CryptoError',
        '                    pass\n                except (CryptoError',
        (MBT + "::test_a_way_out_that_does_not_heal_is_reported",),
        'R13 i18: a member who came back and does not open the folder passes',
    ),
    Mutant(
        "MB15", "open", "tests/test_sync_state_machine.py",
        '                    continue  # a change that waited took it back while the settle ran\n',
        '                    pass\n',
        (MBT + "::test_a_folder_taken_back_meanwhile_is_not_asked_for",),
        "R13 i18: a member removed meanwhile is asked for the folder's new key",
    ),
    Mutant(
        "MB16", "revert", "src/sezam/vault/pending_states.py",
        ', or was restored from a backup older than the account)',
        '  and was reseeded)',
        (MBT + "::test_her_desktop_rejoins_and_the_grant_arrives",),
        'R13 i18: the notice names a reseed after a restore',
    ),
    Mutant(
        "MB17", "revert", "src/sezam/vault/pending_states.py",
        ' One who has only the web "\n                "page cannot (the server lost their keys): remove them, then invite them again."',
        '"',
        (MBT + "::test_her_desktop_rejoins_and_the_grant_arrives",),
        'R13 i18: the notice names no way out for a member with only the page',
    ),
    # R13 i23 (TeamLogMachine, seed 190002): the level of a grant that never
    # went out changes; the new grant takes its place, no batch withdraws it.
    Mutant(
        "GL1", "revert", "src/sezam/vault/crud.py",
        '                if unsent and outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):\n',
        '                if False and unsent and outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):\n',
        (GLT + "::test_the_changed_grant_and_everything_else_go_out",),
        'R13 i23: the changed grant waits as a batch the server refuses, and every push of the device with it',
    ),
    Mutant(
        "GL2", "open", "src/sezam/vault/crud.py",
        '                if unsent and outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):\n',
        '                if outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):\n',
        (GLT + "::test_an_envelope_the_server_has_is_still_withdrawn",),
        'R13 i23: an envelope the server took without its records stays live beside the new one',
    ),
    Mutant(
        "GL3", "open", "src/sezam/vault/crud.py",
        '                if unsent and outbox.has(self._db, outbox.TEAM_GRANT, env["id"]):\n',
        '                if unsent:\n',
        (GLT + "::test_an_unsent_envelope_without_log_records_is_still_withdrawn",),
        'R13 i23: an envelope sent again, which the server may hold, is not withdrawn',
    ),
    Mutant(
        "GL4", "branch", "src/sezam/vault/crud.py",
        '                    outbox.sent(self._db, outbox.TEAM_GRANT, env["id"])\n                    continue\n',
        '                    continue\n',
        (GLT + "::test_changed_twice_only_the_last_level_counts",),
        'R13 i23: the earlier access.set stays queued and decides the level of the new envelope',
    ),
    Mutant(
        "GL5", "revert", "src/sezam/vault/crud.py",
        '            if tombstones:\n                pending_states.set_rekey_batch(self._db, {\n                    "object_ids": [keep_id]',
        '            if True:\n                pending_states.set_rekey_batch(self._db, {\n                    "object_ids": [keep_id]',
        (GLT + "::test_it_goes_out_after_the_full_resync_a_restore_asks_for",),
        'R13 i23: a batch with nothing to withdraw stops the full resync, and dropped as it asks it takes the grant',
    ),
    Mutant(
        "GL6", "open", "src/sezam/vault/revocation.py",
        'in unlogged_folder_keys(vault.db, team.dek_index, node_id)\n',
        'in unlogged_folder_keys(vault.db, projected.dek_index, node_id)\n',
        (GLT + "::test_a_private_subfolder_stays_closed",),
        'R13 i23: the changed grant leaves a private subfolder to the one it replaces; the member reads it',
    ),
    # R13 d13-sae1 (saved copy): the copy a full resync saves restores in one
    # step when the server went back, and only then.
    Mutant(
        "SC1", "revert", "src/sezam/vault/sync_resync.py",
        "            saved_copy.mark_from_before_rollback([exported, snapshot], went_back_to)\n",
        "            pass\n",
        ("tests/test_r13_saved_copy_restores_in_one_step.py",),
        "R13 d13-sae1: a full resync without a pull first saves a copy without the rollback flag; restored, it "
        "does not send again what it sent and the server lost (a second resync and restore were needed)",
    ),
    Mutant(
        "SC2", "open", "src/sezam/vault/saved_copy.py",
        "    if verdict not in ROLLBACK_SHOWN:\n        return resp, None\n",
        "",
        ("tests/test_r13_saved_copy_restores_in_one_step.py",),
        "R13 d13-sae1 (verifier): every saved copy marked as from before a rollback; restored, it keeps what "
        "another device deleted and no longer notices a server that goes back",
    ),
    Mutant(
        "SC3", "open", "web/static/js/app.js",
        "    if (objects.length) await exportWebDirtyObjects(objects);\n"
        "    if (queued.length || conflicts.length)",
        "    if (objects.length) await exportWebDirtyObjects(objects.filter(obj => obj.object_type !== "
        "'entry'));\n"
        "    if (queued.length || conflicts.length)",
        ("tests/test_r11_web_restore_export.py",),
        "R13 d13-sae1 (oracle F1): the page accepts the restored server and its takeover download leaves "
        "its entries out; the state machine counts them exported (_check_web_takeover_download)",
    ),
    Mutant(
        "TE1", "revert", "server/app/dependencies.py",
        "    if issued_before_account(payload, current_user[6]):\n",
        "    if False:\n",
        ("tests/test_guard_on_the_server.py::test_a_sign_in_older_than_its_account_is_refused",),
        "R13 reseed-authority (d13-tle1): a reseed or rejoin makes the account row again and a token revoked "
        "before the loss matches its epoch again",
    ),
    Mutant(
        "TE2", "branch", "server/app/dependencies.py",
        "        return issued_ms < int(created_at)\n",
        "        return int(payload.get(\"iat\") or 0) < int(created_at) // 1000\n",
        ("tests/test_r13_token_issue_time.py",),
        "R13 reseed-authority: the check by the second lets a token issued in the row's second before it",
    ),
    Mutant(
        "PB1", "revert", "src/sezam/vault/log_put_back.py",
        "    if blocker:\n        put_back_lost_team_log(client)\n",
        "    if blocker:\n        pass\n",
        ("tests/test_r13_stale_reseeder_keeps_removals.py",),
        "R13 reseed-authority (d13-sae1): a refused full resync never asks the server; the removal the stale "
        "reseed lost stays lost and the removed members rejoin",
    ),
    Mutant(
        "PB2", "branch", "src/sezam/cli.py",
        "            blocker = full_resync_refusal(client)  # puts back the team log the server lost first\n",
        "            blocker = client.full_resync_blocker()\n",
        ("tests/test_r13_stale_reseeder_keeps_removals.py",),
        "R13 reseed-authority: 'sezam pull --full-resync' refused before it puts back the log",
    ),
    Mutant(
        "PB3", "branch", "src/sezam/vault/sync_resync.py",
        "        blocker = log_put_back.full_resync_refusal(self)  # puts back the lost log first\n",
        "        blocker = self.full_resync_blocker()\n",
        ("tests/test_r13_stale_reseeder_keeps_removals.py",),
        "R13 reseed-authority: SyncClient.full_resync refused before it puts back the log",
    ),
    Mutant(
        "PB4", "revert", "src/sezam/vault/log_put_back.py",
        "        with oplock.exclusive(path) if path is not None else nullcontext():\n",
        "        with nullcontext():\n",
        ("tests/test_r13_stale_reseeder_keeps_removals.py",),
        "R13 reseed-authority (review 1, B1; INV-6 R16-M3/R17-L): 'sezam pull --full-resync' puts the team "
        "log back without the vault's sync lock, racing another process's push",
    ),
    # R13 d12-sa1 (plan WP3): reseal and successor from the log, candidates from headers.
    Mutant(
        "RL1", "revert", "src/sezam/vault/sync_rekey.py",
        "            if row[\"mine\"] or cand.logged(found[0]):\n",
        "            if row[\"mine\"]:\n",
        ("tests/test_reseal_ownership_rules.py",),
        "R13 d12-sa1: another writer's item counts as replaced only by the re-key's archive (dek_archive), "
        "which a full resync prunes",
    ),
    Mutant(
        "RL2", "revert", "src/sezam/vault/reseal_plan.py",
        "        named = self.logged(bytes_to_ulid(dek_id), tomb)\n",
        "        named = None\n",
        ("tests/test_reseal_ownership_rules.py",),
        "R13 d12-sa1: the reseal's candidates come from the mirror again (deks rows bound to no folder)",
    ),
    Mutant(
        "RL3", "open", "src/sezam/vault/reseal_plan.py",
        "    if not owner:\n        return False\n",
        "",
        ("tests/test_reseal_ownership_rules.py",),
        "Review C13: another writer's item is sealed into another account's folder",
    ),
    Mutant(
        "RL4", "open", "src/sezam/vault/reseal_plan.py",
        "    return trashed or not folder_deleted\n",
        "    return True\n",
        ("tests/test_reseal_ownership_rules.py",),
        "R15 #441 / review C13: another writer's item below a folder deleted elsewhere is sealed again as live",
    ),
    Mutant(
        "RL5", "open", "src/sezam/vault/reseal_plan.py",
        "        return current_held and mine and unsent\n",
        "        return current_held and (mine or owner)\n",
        ("tests/test_reseal_ownership_rules.py",),
        "A delete the server holds is written again (it raced a revival of its folder: TeamLogMachine@66)",
    ),
    Mutant(
        "RL9", "revert", "src/sezam/vault/reseal_plan.py",
        "        return current_held and mine and unsent\n",
        "        return False\n",
        ("tests/test_reseal_ownership_rules.py",),
        "An unsent delete goes out sealed with the key a removed member holds (r12-tl)",
    ),
    Mutant(
        "RL10", "branch", "src/sezam/vault/sync_rekey.py",
        "            if tomb and not tombstone_opens(self._dek_mgr, row, found[0]):\n"
        "                return None  # a tombstone it cannot open stays on its key (R18-H3)\n",
        "",
        ("tests/test_reseal_ownership_rules.py",),
        "The user is told to delete an item that is deleted already: a tombstone this device cannot open",
    ),
    Mutant(
        "RL6", "branch", "src/sezam/vault/sync_rekey.py",
        "                if tomb:  # nothing waits for it (R18-H3)\n",
        "                if False:\n",
        ("tests/test_reseal_ownership_rules.py",),
        "R18-H3: a tombstone whose folder's current key is not held here waits (and holds the push back)",
    ),
    Mutant(
        "RL7", "open", "src/sezam/vault/reseal_plan.py",
        "set() if tomb else self.batch_old",
        "self.batch_old",
        ("tests/test_rekey_tombstone_over_refused_copy_sm18.py",),
        "A tombstone is sealed again on the word of this device's unsent re-key batch, which left it out",
    ),
    Mutant(
        "RL8", "revert", "src/sezam/vault/sync_resync.py",
        "        held = held_now(self._dek_mgr, wanted) if self._dek_mgr is not None else {\n",
        "        held = {row[\"id\"] for row in self._db.fetchall(\"SELECT id FROM deks\")} if True else {\n",
        ("tests/test_guard_held_back.py::test_a_whole_list_without_his_newest_key_takes_nothing_from_a_reader",),
        "R13 d12-sa1: a full resync's 'held' comes from the mirror it prunes, not from what the device opens",
    ),
    Mutant(
        "GW1", "revert", "src/sezam/vault/sync_pull.py",
        "            answer_what_says_the_same(self)\n",
        "",
        ("tests/test_only_the_sender_gives_the_key.py::test_everything_that_waits_goes_out_once",),
        "R13 d12-sa1: a second owner desktop's seal of the same server copy stays a conflict to settle by hand",
    ),
    Mutant(
        "GW2", "open", "src/sezam/vault/second_pass.py",
        '        row["parent"] or None, bool(row["is_deleted"])) and _content(theirs["text"]) == _content(mine.text)\n',
        '        row["parent"] or None, bool(row["is_deleted"]))\n',
        ("tests/test_a_needless_question_goes.py::test_a_copy_that_differs_in_anything_stays_a_question",),
        "a queued change of the user's gives way to a server copy with other content (their edit is dropped)",
    ),
    # Plan WP3, review 1 B1: the owner of a team folder is the log's admin.
    Mutant(
        "RL11", "open", "src/sezam/vault/reseal_plan.py",
        "        return self._admin\n",
        "        return True\n",
        ("tests/test_reseal_ownership_rules.py",),
        "Review C13: a member whose interim-admin key the log names current seals the admin's item again "
        "(refused on every push, a read grant included)",
    ),
    # Plan WP3, review 1 B3 (sibling lone-admin): a folder key an interim
    # admin made, lost by a server restore.
    Mutant(
        "LK1", "revert", "src/sezam/vault/revocation.py",
        "    lost = lost_log_keys(vault, client, team)\n",
        "    lost = {}\n",
        ("tests/test_r13_folder_key_lost_with_a_former_admin.py",),
        "R13 d12-sa1: a folder whose current key the restore took is never re-keyed (no one can write there)",
    ),
    Mutant(
        "LK2", "open", "src/sezam/vault/lost_log_key.py",
        "            lost.pop(obj.get(\"id\"), None)\n",
        "            pass\n",
        ("tests/test_r13_folder_key_lost_with_a_former_admin.py",),
        "a key the server holds counts as lost: the admin re-keys from an earlier key before the envelope arrives",
    ),
    Mutant(
        "LK3", "revert", "src/sezam/vault/team_log_state.py",
        "    log_prev = batch.get(\"log_prev\") or {}\n",
        "    log_prev = {}\n",
        ("tests/test_r13_folder_key_lost_with_a_former_admin.py",),
        "R13 d12-sa1: the re-key over a lost key names the earlier key as replaced; the log refuses it for good",
    ),
    Mutant(
        "LK4", "revert", "src/sezam/vault/sync_collect.py",
        "        superseded = forget_superseded_own_keys(self)\n",
        "        superseded = set()\n",
        ("tests/test_r13_folder_key_lost_with_a_former_admin.py",),
        "R13 d12-sa1: the interim admin's device sends its refused key and envelopes on every push for good",
    ),
    Mutant(
        "LK5", "open", "src/sezam/vault/lost_log_key.py",
        "        and teamlog.key_generation(team, folder, dek_id)[0] == \"old\"\n",
        "",
        ("tests/test_r13_folder_key_lost_with_a_former_admin.py",),
        "a refused key the log still names current is dropped by the only device that holds it",
    ),
    Mutant(
        "LK6", "revert", "src/sezam/vault/lost_log_key.py",
        "        row = db.fetchone(\"SELECT dek_id FROM nodes WHERE id = ?\", (folder,))\n",
        "        row = db.fetchone(\"SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0\", (folder,))\n",
        ("tests/test_r13_d26_sa_reseed_behind_the_log.py",),
        "R13 d26-sa: the trash of a deleted folder whose current key the server lost is not on the reseeded server; "
        "every other device's full resync drops it",
    ),
    # Plan WP6 (d11 saq1): a key held elsewhere is a named wait --------------
    Mutant(
        "MK1", "revert", "src/sezam/vault/sync_rekey.py",
        "        except KeyUnavailable as missing:\n            # Plan WP6 (d11 saq1): an old key",
        "        except () as missing:\n            # Plan WP6 (d11 saq1): an old key",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 d11 saq1: the rebase of a refused re-key raises KeyError 'DEK not found' on every push",
    ),
    Mutant(
        "MK2", "revert", "src/sezam/vault/revocation.py",
        "        if waits is not None:\n            result[\"rekey_waits\"] = waits\n",
        "        if False:\n            result[\"rekey_waits\"] = waits\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 d11 saq1: the push that made the hand-over re-key does not tell that it waits",
    ),
    Mutant(
        "MK3", "revert", "src/sezam/vault/sync_rekey.py",
        "            except KeyUnavailable as missing:\n                if tomb or not row[\"queued\"]:",
        "            except () as missing:\n                if tomb or not row[\"queued\"]:",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: an unsent change under a key held elsewhere goes out under a key this device cannot open",
    ),
    Mutant(
        "MK4", "revert", "src/sezam/vault/sync_rekey.py",
        "        return {**push_outside_waiting_rekey(self), \"rekey_waits\": waits}\n",
        "        return {\"accepted\": [], \"conflicts\": [], \"rekey_waits\": waits}\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 d11 saq1 (sibling RW2): a waiting re-key holds back every change of the device",
    ),
    Mutant(
        "MK5", "open", "src/sezam/vault/rekey_log_wait.py",
        '    objects = [obj for obj in client._to_send(client._reseal_waits) if obj["id"] not in held]\n',
        "    objects = list(client._to_send(client._reseal_waits))\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 d11 saq1 (sibling RW3): the push beside a waiting re-key sends the batch's own objects",
    ),
    Mutant(
        "MK6", "revert", "src/sezam/vault/pending_states.py",
        "    for wait in key_waits:\n",
        "    for wait in ():\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: 'sezam status' says 'sezam push' sends a re-key that waits for a key held elsewhere",
    ),
    Mutant(
        "MK7", "revert", "src/sezam/vault/key_wait.py",
        "    return tuple(out)\n",
        "    return ()\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: the wait names no holder (no way out)",
    ),
    Mutant(
        "MK8", "revert", "src/sezam/vault/dek.py",
        "            return self._kept(dek_id, team, KeyUnavailable(dek_id, team))\n",
        "            return self._kept(dek_id, team, KeyError(f\"DEK not found: {dek_id}\"))\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: unlock_dek raises a bare KeyError again; nothing maps it to the wait",
    ),
    Mutant(
        "MK9", "open", "src/sezam/vault/key_wait.py",
        "        if wait.get(\"batch\") == _batch_id(batch) and not _arrived(db, team, key):\n",
        "        if not _arrived(db, team, key):\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: a key an earlier batch's rebase missed makes a later batch wait too",
    ),
    Mutant(
        "MK10", "open", "src/sezam/vault/key_wait.py",
        "        if wait.get(\"batch\") == _batch_id(batch) and not _arrived(db, team, key):\n",
        "        if wait.get(\"batch\") == _batch_id(batch):\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6: a re-key keeps waiting for a key that has arrived",
    ),
    # WP6 review 1 (B1): the guards the first round left without a mutant.
    Mutant(
        "MK11", "open", "src/sezam/vault/sync_rekey.py",
        "                if tomb or not row[\"queued\"]:\n                    return None  # nothing of this device's",
        "                if tomb:\n                    return None  # nothing of this device's",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 review 1 MX2: another writer's item under a key held elsewhere is reported as this device's unsent change",
    ),
    Mutant(
        "MK12", "revert", "src/sezam/vault/sync_rekey.py",
        "            key_wait.note(self._db, \"rekey\", {})\n            self._db.commit()\n",
        "            self._db.commit()\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 review 1 MX6: the wait a rebase recorded outlives a rebase that went through",
    ),
    Mutant(
        "MK13", "open", "src/sezam/vault/revocation.py",
        "    if batch and not result.get(\"rekey_waits\") and not result.get(\"rollback_warning\"):\n",
        "    if batch and not result.get(\"rekey_waits\"):\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 review 1 MX3: after a server rollback the push also names a key's holder as the way out (RC1 rule b: the full resync is)",
    ),
    Mutant(
        "MK15", "open", "src/sezam/vault/key_wait.py",
        "    return may_open_held(db, key, team, db.get_meta(\"user_id\") or \"\")\n",
        "    return db.fetchone(\"SELECT 1 FROM key_store WHERE id = ?\", (key,)) is not None\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 review 1 N2: a quarantined kept copy counts as the key's arrival; the push raises again",
    ),
    Mutant(
        "MK16", "open", "src/sezam/vault/key_wait.py",
        "if dek_id == key and active(author)]\n",
        "if dek_id == key]\n",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",),
        "WP6 review 1 N4: a removed author is named as a member who should sync",
    ),
    # Plan WP4, critique C3: lost keys are sent again on every path ---------
    Mutant(
        "RD1", "revert", "src/sezam/vault/key_resend.py",
        "        if dek_id not in team.dek_index or _sent_as_key_object(db, dek_mgr, dek_id, foreign):\n",
        "        if dek_id not in team.dek_index or dek_id in foreign or _sent_as_key_object(db, dek_mgr, dek_id, "
        "foreign):\n",
        ("tests/test_reseed_sends_every_named_key.py",),
        "d11-saq2, sar2: the reseed skips another account's keys again; the trash sealed with one opens on no "
        "new device of the account",
    ),
    Mutant(
        "RD2", "revert", "src/sezam/vault/key_resend.py",
        "    lost = own_keys_lost(db, served_objects)\n",
        "    lost = []\n",
        ("tests/test_restore_resends_lost_keys.py", "tests/test_review6_dek_lost_by_restore_resent_sm87.py"),
        "C3/SM87: the restore re-queue skips the key objects the restored server lost",
    ),
    Mutant(
        "RD3", "revert", "src/sezam/vault/key_resend.py",
        "        archives = own_archives_lost(db, dek_mgr, served)\n",
        "        archives = []\n",
        ("tests/test_restore_resends_lost_keys.py",),
        "C3: the restore re-queue skips the archives of this account's re-keys the restored server lost",
    ),
    Mutant(
        "RD4", "revert", "src/sezam/vault/key_resend.py",
        "    envelopes = own_envelopes_lost(db, user_id, served, keys_served)\n",
        "    envelopes = []\n",
        ("tests/test_restore_resends_lost_keys.py",),
        "C3: the restore re-queue skips this account's envelopes the restored server lost (a member loses a "
        "grant the log still gives)",
    ),
    Mutant(
        "RD5", "open", "src/sezam/vault/key_resend.py",
        "            or member is None or not member.active or teamlog.current_key(team, found[0]) != row[\"dek_id\"]\n"
        "            or not teamlog.envelope_valid(team, user_id, row[\"user_id\"], row[\"dek_id\"], "
        "row[\"access_level\"],\n"
        "                                          member.encryption_pk)\n",
        "            or member is None or teamlog.current_key(team, found[0]) != row[\"dek_id\"]\n",
        ("tests/test_restore_resends_no_envelope_to_a_removed_member.py",),
        "C3 security: the restore re-queue sends again an envelope for a member the confirmed log removed",
    ),
    # R13 set-aside-check (d13-tle1 on 3fd372c): a write the page holds set
    # aside when the user accepts the restored server is exempt from the
    # download check only when its record holds it, and is followed after.
    Mutant(
        "SA1", "open", "tests/test_sync_state_machine.py",
        "        aside = {e: opened[self.events[e].obj] for e in own if self.events[e].obj in opened}\n",
        "        aside = {e: self.web_password for e in own}\n",
        (SAT + "::test_a_record_that_does_not_give_the_edit_back_still_needs_the_download",),
        "R13 set-aside-check: the oracle trusts the view's set-aside flag and exempts from the takeover "
        "download a write the record does not hold",
    ),
    Mutant(
        "SA2", "open", "tests/test_sync_state_machine.py",
        "        gone = sorted(e for e in self.web_set_aside_held if self.events[e].obj not in held)\n",
        "        gone = []\n",
        (SAT + "::test_an_edit_held_set_aside_that_the_restore_drops_is_caught",),
        "R13 set-aside-check: a write exempted as set aside is not followed; its loss shows only at the end, "
        "if at all",
    ),
    Mutant(
        "SA3", "open", "web/static/js/app.js",
        "sent, objects: { ...Object.fromEntries(items), ...objects } };\n",
        "sent, objects: Object.fromEntries(Object.entries(objects).filter(([, o]) => o.object_type "
        "!== 'entry')) };\n",
        (
            "tests/test_guard_after_a_backup.py::test_what_waited_on_the_page_under_the_old_password_is_sent_after_the_loss",),
        "R13 set-aside-check: the page's set-aside record drops the edit it set aside (the restore cannot "
        "give it back)",
    ),
    Mutant(
        "SA4", "revert", "web/static/js/app.js",
        "    await withWebSyncLock(async () => {\n        const outbox = { ...restored, ...state.outbox };\n",
        "    await withWebSyncLock(async () => {\n        const outbox = { ...state.outbox };\n",
        (
            "tests/test_guard_after_a_backup.py::test_what_waited_on_the_page_under_the_old_password_is_sent_after_the_loss",),
        "R13 set-aside-check: restoring the set-aside changes discards the record without queueing them",
    ),
    Mutant(
        "SA5", "open", "tests/test_sync_state_machine.py",
        "        if self.web_set_aside_held and self.web_view[\"set_aside\"] and not self.web_ended:\n",
        "        if False:\n",
        (SAT + "::test_the_settle_restores_what_the_user_left_set_aside",),
        "R13 set-aside-check: the settle does not take the way out the set-aside banner names",
    ),
    Mutant(
        "SA6", "open", "tests/test_sync_state_machine.py",
        "    def web_set_aside_writes_not_gone(self):\n        self._check_web_set_aside_held()\n",
        "    def web_set_aside_writes_not_gone(self):\n        pass\n",
        (SAT + "::test_an_edit_the_restore_drops_at_a_step_is_caught_at_that_step",),
        "R13 set-aside-check: a write exempted as set aside is followed only at the settle, not after each step",
    ),
    # R13 d26-tl: the page's sign-in while a desktop holds the rotation the log
    # waits for: the oracle's wait, and what the refusal tells the user.
    Mutant(
        "RW1", "open", "tests/test_sync_state_machine.py",
        "        if \"retired by an identity rotation\" not in (result[\"error\"] or \"\") or sibling is None:\n",
        "        if \"retired by an identity rotation\" not in (result[\"error\"] or \"\"):\n",
        (RWT + "::test_a_refused_sign_in_without_a_device_that_ends_it_fails_the_oracle",
         RWT + "::test_a_page_still_refused_after_the_rotation_landed_fails_the_settle"),
        "R13 d26-tl: any sign-in refused for a retired key counts as a wait, also a lasting lockout nobody ends",
    ),
    Mutant(
        "RW2", "revert", "tests/test_sync_state_machine.py",
        "        self.web_ended = True\n        result = self.web.do(\"login\", username=\"admin\"",
        "        result = self.web.do(\"login\", username=\"admin\"",
        (RWT + "::test_a_refused_sign_in_without_a_device_that_ends_it_fails_the_oracle",),
        "R13 d26-tl: a failed sign-in counts as a session, so the settle's Retry on its unloaded queue is a "
        "second failure",
    ),
    Mutant(
        "RW3", "open", "tests/test_sync_state_machine.py",
        "            self.web_ended or self.web_view[\"dirty\"] or self.web_view[\"conflicts\"]\n",
        "            self.web_view.get(\"dirty\") or self.web_view.get(\"conflicts\")\n",
        (RWT + "::test_the_settle_is_not_quiet_while_the_page_waits_to_sign_in",),
        "R13 d26-tl: the settle ends with the page still refused; nothing demands that the wait ends",
    ),
    Mutant(
        "RW4", "revert", "server/app/dependencies.py",
        "        if user[\"is_admin\"] else\n",
        "        if False else\n",
        (RWT + "::test_the_page_is_told_what_ends_the_wait_and_signs_in_right_after_it",),
        "R13 d26-tl: the only admin is sent to another admin's allow-key-reset, which cannot exist",
    ),
    Mutant(
        "RW5", "open", "server/app/dependencies.py",
        "        if user[\"is_admin\"] else\n",
        "        if True else\n",
        (RWT + "::test_a_member_is_told_of_the_admins_key_reset",),
        "R13 d26-tl: a member who lost the rotated device is told to have the server emptied, not of the "
        "admin's key reset",
    ),
    Mutant(
        "RW6", "open", "tests/test_sync_state_machine.py",
        "        if \"retired by an identity rotation\" not in (result[\"error\"] or \"\") or sibling is None:\n",
        "        if not result[\"error\"] or sibling is None:\n",
        (RWT + "::test_only_the_refusal_itself_is_excused_during_the_wait",),
        "R13 d26-tl: any failed sign-in counts as a wait while a desktop holds a rotation (a wrong password, a "
        "queue that does not open)",
    ),
    Mutant(
        "RW7", "open", "tests/test_sync_state_machine.py",
        "        assert not self.web_view[\"unlocked\"] and not self.web_view[\"token\"], (\n"
        "            f\"W: a refused sign-in left a session",
        "        assert True, (\n"
        "            f\"W: a refused sign-in left a session",
        (RWT + "::test_only_the_refusal_itself_is_excused_during_the_wait",),
        "R13 d26-tl: a refused sign-in that leaves the page unlocked passes as a wait",
    ),
    # R13 i19: a new phone's sign-in while a desktop holds the rotation the log
    # waits for, and the held deletes the server collected.
    Mutant(
        "PR1", "open", "tests/test_sync_state_machine.py",
        "        if sibling is None or not self._server_log_retired_the_account_key():\n",
        "        if not self._server_log_retired_the_account_key():\n",
        (PWR + "::test_a_refusal_no_desktop_ends_is_reported",),
        "R13 i19: a phone refused for a retired key passes as waiting though no desktop can end it",
    ),
    Mutant(
        "PR2", "open", "tests/test_sync_state_machine.py",
        "        if sibling is None or not self._server_log_retired_the_account_key():\n",
        "        if sibling is None:\n",
        (PWR + "::test_a_refusal_while_the_servers_log_retired_nothing_is_reported",),
        "R13 i19: a server that refuses a key its log still names locks the phone out, unnoticed",
    ),
    Mutant(
        "PR3", "open", "tests/test_sync_state_machine.py",
        "        if \"retired by an identity rotation\" in error:\n"
        "            return self._phone",
        "        if error:\n"
        "            return self._phone",
        (PWR + "::test_another_failure_during_the_wait_is_reported",),
        "R13 i19: any failed first sign-in of the phone is read as the wait for the rotation",
    ),
    Mutant(
        "PR4", "open", "tests/test_sync_state_machine.py",
        "        left = [k for k in (\"unlocked\", \"open\", \"session\") if result[\"view\"][k]]\n",
        "        left = []\n",
        (PWR + "::test_a_refused_sign_in_that_leaves_something_is_reported",),
        "R13 i19: a refused sign-in that leaves a session or an open vault passes as the wait",
    ),
    Mutant(
        "PR5", "open", "tests/test_sync_state_machine.py",
        "        assert all(told in error for told in self.PHONE_TOLD_ROTATION), (\n",
        "        assert True, (\n",
        (PWR + "::test_a_user_not_told_what_to_wait_for_is_reported",),
        "R13 i19: a refusal that does not say which device ends the wait passes",
    ),
    Mutant(
        "PR6", "open", "tests/test_sync_state_machine.py",
        "            member.signing_pk != bytes(account.get(\"signing_pk\") or b\"\").hex())\n",
        "            True)\n",
        (PWR + "::test_a_refusal_while_the_servers_log_retired_nothing_is_reported",),
        "R13 i19: the account's own current key counts as one the server's log retired",
    ),
    # R13 i14: a DEK wrap that does not open, after the server went back.
    Mutant(
        "WO6", "open", "tests/test_sync_state_machine.py",
        "            assert row[\"version\"] >= version and opens, (\n",
        "            assert row[\"version\"] >= version, (\n",
        (WOT + "::test_a_wrap_its_key_does_not_open_is_reported_on_a_restored_server_too",),
        "R13 i14: a wrap the device's KEK does not open passes when its version is high enough",
    ),
    Mutant(
        "WO7", "open", "tests/test_sync_state_machine.py",
        "            assert got == expected, (\n                \"a new device sees a different vault\\n\"\n",
        "            assert True, (\n                \"a new device sees a different vault\\n\"\n",
        (WOT + "::test_a_wrap_on_the_server_no_device_opens_fails_the_run",),
        "R13 i14: nobody checks that the server holds a wrap that opens",
    ),
    # R13 i17: a new phone's sign-in while the server has lost the team log.
    Mutant(
        "PL1", "revert", "mobile/lib/services/auth_service.dart",
        "      ...trustBefore,\n",
        "",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: a sign-in killed while the server lacks the log leaves its pin: once the team founds a "
        "new log, the right password reads as wrong for good",
    ),
    Mutant(
        "PL2", "revert", "mobile/lib/services/auth_service.dart",
        "      if (joined.outcome != ConnectOutcome.connected) {\n"
        "        await _putBackSecure(trustBefore);\n"
        "      }\n",
        "",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: a phone of another account keeps a pin of the account it was refused",
    ),
    Mutant(
        "PL3", "open", "mobile/lib/services/auth_service.dart",
        "    for (final MapEntry(:key, :value) in saved.entries) {\n"
        "      if (value == null) {\n",
        "    for (final MapEntry(:key, :value) in saved.entries) {\n"
        "      if (value == null || accountTrustKeys(key.split(':').last).contains(key)) {\n",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: a failed sign-in drops the pin the user confirmed before (an invitation, a QR code): a "
        "server ends it at will",
    ),
    Mutant(
        "PL4", "revert", "mobile/lib/services/auth_service.dart",
        "      } on TeamLogMismatch catch (e) {\n"
        "        // The keys opened: a named refusal, never \"wrong password\" (run 411).\n"
        "        return ConnectResult(\n"
        "          outcome: ConnectOutcome.error,\n"
        "          message: '$_joinFailed${teamLogSignInRefusal(e)}',\n"
        "        );\n"
        "      } catch (_) {\n",
        "      } catch (_) {\n",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: account keys that name another log than the phone confirmed read as a wrong password",
    ),
    Mutant(
        "PL5", "revert", "mobile/lib/services/auth_service.dart",
        "          ? teamLogSignInRefusal(refusal)\n"
        "          : e is SyncException\n",
        "          ? '$e'\n"
        "          : e is SyncException\n",
        (PWL + "::test_the_phone_is_told_what_to_wait_for_and_signs_in_once_the_log_is_back",),
        "R13 i17: a phone without a vault is sent to Settings to forget the pin and not told that the log "
        "comes back",
    ),
    Mutant(
        "PL6", "open", "mobile/lib/services/team_log_client.dart",
        "    : refusal.offersForget\n    ? 'server",
        "    : refusal.cause != ''\n    ? 'server",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: a fork or a log that went back (a lying server) reads as a wait for the admin's desktop",
    ),
    Mutant(
        "PL7", "open", "tests/test_sync_state_machine.py",
        "                or not hasattr(self, \"_server_log\") or self._server_log() or not holders):\n",
        "                or not hasattr(self, \"_server_log\") or not holders):\n",
        (PWL + "::test_the_wait_is_judged_at_each_sign_in",),
        "R13 i17: a phone refused though the server has the log passes as waiting",
    ),
    Mutant(
        "PL8", "open", "tests/test_sync_state_machine.py",
        "                or not hasattr(self, \"_server_log\") or self._server_log() or not holders):\n",
        "                or not hasattr(self, \"_server_log\") or self._server_log()):\n",
        (PWL + "::test_a_wait_no_desktop_can_end_is_reported",),
        "R13 i17: a wait no desktop can end passes",
    ),
    Mutant(
        "PL9", "open", "tests/test_sync_state_machine.py",
        "        if (\"does not match the independently confirmed genesis\" not in error\n"
        "                or not",
        "        if (not error\n"
        "                or not",
        (PWL + "::test_another_failure_while_the_log_is_lost_is_reported",),
        "R13 i17: any failed first sign-in passes as the wait while the log is lost",
    ),
    Mutant(
        "PL10", "open", "tests/test_sync_state_machine.py",
        "        self.phone_waits = action == \"connect\" and self._phone_sign_in_waits(result)\n",
        "        self.phone_waits = self._phone_sign_in_waits(result)\n",
        (PWL + "::test_a_phone_that_holds_the_vault_does_not_wait",),
        "R13 i17: a phone that holds the vault is locked out by a lost log, unnoticed",
    ),
    Mutant(
        "PL11", "open", "tests/test_sync_state_machine.py",
        "        assert not (view[\"unlocked\"] or view[\"open\"] or view[\"session\"]), (\n",
        "        assert True, (\n",
        (PWL + "::test_a_refused_sign_in_that_leaves_something_is_reported",),
        "R13 i17: a refused sign-in that leaves a session or an open vault passes as the wait",
    ),
    Mutant(
        "PL12", "open", "tests/test_sync_state_machine.py",
        "        assert all(told in error for told in self.PHONE_TOLD) and \"Zabudnúť\" not in error, (\n",
        "        assert \"Zabudnúť\" not in error or all(told in error for told in self.PHONE_TOLD), (\n",
        (PWL + "::test_a_user_not_told_what_to_wait_for_is_reported",),
        "R13 i17: a refusal that also sends the user to Settings passes",
    ),
    Mutant(
        "PL13", "open", "tests/test_sync_state_machine.py",
        "        assert all(told in error for told in self.PHONE_TOLD) and \"Zabudnúť\" not in error, (\n",
        "        assert \"Zabudnúť\" not in error, (\n",
        (PWL + "::test_a_user_not_told_what_to_wait_for_is_reported",),
        "R13 i17: a refusal that does not say what ends the wait passes",
    ),
    Mutant(
        "PL14", "open", "tests/test_sync_state_machine.py",
        "            self.phone_waits or self.phone_view.get(\"dirty\")",
        "            self.phone_view.get(\"dirty\")",
        (PWL + "::test_the_wait_is_judged_at_each_sign_in",),
        "R13 i17: the settle ends with a phone that never signed in",
    ),
    Mutant(
        "PL15", "open", "mobile/lib/services/team_log_client.dart",
        "    refusal.cause == 'anchor_conflict'\n",
        "    refusal.cause == ''\n",
        (PWL + "::test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was",),
        "R13 i17: a phone that confirmed another log is told to wait for a log that is there",
    ),
    # R13 sadk2: a write held set aside is discharged by "use the server's
    # version" only when its own object was in the conflict list.
    Mutant(
        "SA7", "open", "tests/test_sync_state_machine.py",
        "        decided = {e for e in self.web_set_aside_held if self.events[e].obj in conflicts\n"
        "                   and tuple(self.events[e].state) == shown.get(self.events[e].obj)}\n",
        "        decided = set(self.web_set_aside_held) if conflicts else set()\n",
        (SAT + "::test_sadk2_a_choice_for_another_object_does_not_excuse_the_dropped_rename",),
        "R13 sadk2: any 'use the server's version' choice excuses every write held set aside, also one the "
        "restore dropped while another object was in conflict",
    ),
    # R13 sadk2 review 1 (B1): the choice discharges a held write only when
    # the page showed that write for its object at the choice.
    Mutant(
        "SA8", "open", "tests/test_sync_state_machine.py",
        "        decided = {e for e in self.web_set_aside_held if self.events[e].obj in conflicts\n"
        "                   and tuple(self.events[e].state) == shown.get(self.events[e].obj)}\n",
        "        decided = {e for e in self.web_set_aside_held if self.events[e].obj in conflicts}\n",
        (SAT + "::test_sadk2_a_conflict_for_the_same_object_without_the_rename_is_still_caught",),
        "R13 sadk2: the discharge ignores what the conflicted copy holds; a restore that dropped the rename and "
        "left its folder in conflict with the server's copy is excused by the choice for that folder",
    ),
    # R13 sadk2 review 2 (B1): the choice discharges a held write only when
    # its own object was in the conflict list, even if the page shows it.
    Mutant(
        "SA9", "open", "tests/test_sync_state_machine.py",
        "        decided = {e for e in self.web_set_aside_held if self.events[e].obj in conflicts\n"
        "                   and tuple(self.events[e].state) == shown.get(self.events[e].obj)}\n",
        "        decided = {e for e in self.web_set_aside_held\n"
        "                   if tuple(self.events[e].state) == shown.get(self.events[e].obj)}\n",
        (SAT + "::test_sadk2_a_rename_shown_but_not_in_conflict_is_still_caught",),
        "R13 sadk2: the discharge ignores which object the choice was made for; a restore that dropped the "
        "rename, still shown by the page, is excused by the choice for another object in conflict",
    ),
    # R13 removed-holds-key (pin-reconcile review 1, B1): the key of an
    # envelope the server lost is noted by the full resync, and a member the
    # log removed is queued for the re-key.
    Mutant(
        "LG1", "revert", "src/sezam/vault/sync_resync.py",
        "            lost_grant_keys.note_dropped_envelopes(\n"
        "                self._db, self._user_id, set(ids_by_type[\"envelope\"]) | set(log_named_envelopes))\n",
        "",
        ("tests/test_r13_lost_grant_key_rekeyed.py::"
         "test_the_full_resync_notes_the_key_of_an_envelope_the_restore_took",),
        "R13 removed-holds-key: the full resync drops an envelope the server lost without a trace; the member "
        "removed then (or before) keeps the folder's current key, nothing re-keys it",
    ),
    Mutant(
        "LG2", "open", "src/sezam/vault/lost_grant_keys.py",
        "        if row[\"id\"] not in kept:\n",
        "        if True:\n",
        ("tests/test_r13_lost_grant_key_rekeyed.py::test_a_grant_the_full_resync_sends_again_notes_no_key",),
        "R13 removed-holds-key: an envelope the server serves or that goes out again is noted as lost too",
    ),
    Mutant(
        "LG3", "revert", "src/sezam/vault/sync_resync.py",
        "            lost_grant_keys.queue_removed_holders(self._db, self._user_id)\n",
        "",
        ("tests/test_r13_lost_grant_key_rekeyed.py::test_a_member_the_followed_log_removed_is_queued_by_the_full_resync",),
        "R13 removed-holds-key: a member the followed log already removed is not queued by the full resync; "
        "the push after it re-keys nothing",
    ),
    Mutant(
        "LG4", "open", "src/sezam/vault/lost_grant_keys.py",
        "    if team is None or not teamlog.is_admin(team, user_id):\n",
        "    if team is None:\n",
        ("tests/test_r13_lost_grant_key_rekeyed.py::test_who_the_full_resync_queues_for_the_rekey",),
        "R13 removed-holds-key: a device that is not an admin's queues a re-key it may not make",
    ),
    Mutant(
        "LG5", "open", "src/sezam/vault/lost_grant_keys.py",
        "        return member is not None and not member.active and (after is None or not after.active)\n",
        "        return member is not None and not member.active\n",
        ("tests/test_r13_lost_grant_key_rekeyed.py::test_who_the_full_resync_queues_for_the_rekey",),
        "R13 removed-holds-key: a member a change waiting here adds back is queued for removal's re-key, which "
        "withholds the folder from them (x1)",
    ),
    Mutant(
        "LG6", "open", "src/sezam/vault/lost_grant_keys.py",
        "        return member is not None and not member.active and (after is None or not after.active)\n",
        "        return (member is None or not member.active) and (after is None or not after.active)\n",
        ("tests/test_r13_lost_grant_key_rekeyed.py::test_who_the_full_resync_queues_for_the_rekey",),
        "R13 removed-holds-key: a member the log does not name is taken for removed; another device or account "
        "may make their lost member.add again later and the re-key withholds the folder from them (x1)",
    ),
    Mutant(
        "LG7", "open", "tests/test_sync_state_machine.py",
        "        return {u for u in removed if self._member_status(u) is None}\n",
        "        return set()\n",
        ("tests/test_r13_d13_sae1_saved_copy_holds_it.py::"
         "test_the_oracle_names_a_removed_member_the_server_does_not_know_holding_a_key",),
        "R13 removed-holds-key: _check_members skips a member the log removed and the server does not know "
        "(status None), which held F1's key in the d13-sae1 -v2 pins",
    ),
    Mutant(
        "LG8", "open", "src/sezam/vault/lost_grant_keys.py",
        "        \"SELECT id, dek_id, user_id FROM access_envelopes WHERE created_by = ? AND user_id != ?\",\n",
        "        \"SELECT id, dek_id, user_id FROM access_envelopes WHERE ? IS NOT NULL AND user_id != ?\",\n",
        ("tests/test_r13_lost_grant_key_rekeyed.py::"
         "test_the_full_resync_notes_no_key_of_an_envelope_another_account_sealed",),
        "R13 removed-holds-key (review 1 B1): the full resync notes the key of an envelope another account "
        "sealed; the removal's re-key takes it as sealed here, past the filter of keys this account cannot "
        "open, and every push may raise while the member stays queued (Review 7c10379, INV-7)",
    ),
    Mutant(
        "KR5", "branch", "web/static/js/app.js",
        "    const fromStore = await webKeysFromStore(trustedTeam ? teamLog.team : null, _sodium);\n",
        "    const fromStore = isFullPull ? {} : await webKeysFromStore(trustedTeam ? teamLog.team : null, _sodium);\n",
        ("tests/test_r13_web_key_store.py",),
        "Plan WP8 (KS5): the page's full pull (a sign-in, a reload) does not read the keys it kept, so a key "
        "the server no longer serves is lost with its mirror",
    ),
    Mutant(
        "WB1", "revert", "web/static/js/app.js",
        "        return to === payloadDekId(row) && version === Number(row.version) ? webSignedRow(row, "
        "_sodium)\n",
        "        return version === Number(row.version) ? webSignedRow(row, _sodium)\n",
        ("tests/test_r13_web_key_store.py",),
        "Plan WP8 (R13 sadk2), package 3.2: a change waiting under a replaced key goes out as it lies "
        "instead of sealed again under the folder's current key",
    ),
    Mutant(
        "WB2", "revert", "web/static/js/app.js",
        "    const name = webRefusalState(conflict);\n",
        "    const name = null;\n",
        ("tests/test_r13_web_refused_write_named.py",),
        "Plan WP8 (R13 d11-saq3, tldk3): a 409 conflicts[] code/error is not mapped to a named pending "
        "state; the page shows 'Atomic batch conflict'",
    ),
    Mutant(
        "WB3", "open", "web/static/js/app.js",
        "    const refused = due.map(obj => run.answers.get(print(obj))).find(Boolean);\n",
        "    const refused = null;\n",
        ("tests/test_r13_web_refused_write_named.py",),
        "Plan WP8 (R3, R13 d11-saq3): one push sends a ciphertext the server refused again, unchanged, "
        "against the same log",
    ),
    Mutant(
        "WB4", "open", "web/static/js/app.js",
        "    if (old.length) await idbKeysRequest('readwrite', store => { old.forEach(id => store.delete(id)); return null; });\n",
        "",
        ("tests/test_r13_web_key_store.py",),
        "Review C10 / D2: keys kept under the KEK a password change elsewhere replaced stay when the user "
        "declines the old password (the old password opens them)",
    ),
    Mutant(
        "WB5", "open", "web/static/js/app.js",
        "        if (verdict.use !== 'open') continue;\n",
        "",
        ("tests/test_r13_web_key_store_rules.py",),
        "Plan WP8 (R1, review C5): a kept key opens whatever the confirmed log says (held_key_use ignored): "
        "a key a fork's record named opens under the honest log",
    ),
    Mutant(
        "WB6", "open", "web/static/js/app.js",
        "        'sezam-web-key-store-v1', record.user_id, record.dek_id, record.kek_id, record.source,\n        record.genesis, record.folder, record.author, record.state,\n",
        "        'sezam-web-key-store-v1', record.user_id, record.dek_id, record.kek_id,\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Plan WP8 (R1, review C5b): a kept key's provenance is outside the AEAD's associated data, so an "
        "edited binding in IndexedDB opens under the honest log",
    ),
    Mutant(
        "WB9", "open", "web/static/js/app.js",
        "    const password = await askWebPassword(t('key_store.old_password'));\n",
        "    const password = null;\n",
        ("tests/test_r13_web_key_store.py",),
        "Review 1 of WP8 (B3), C10: after a password change elsewhere the sign-in drops the kept keys "
        "without asking for the old password; a key the server no longer serves is lost (x1)",
    ),
    Mutant(
        "WB10", "open", "web/static/js/app.js",
        "        } else if (!refused.has(id)) {\n            deks[id] = raw;\n",
        "        } else if (true) {\n            deks[id] = raw;\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Review 1 of WP8 (B4 C): a kept key the log refuses (or any key a log that is not the confirmed "
        "one names, an unbound record opening with no log) goes into the pull's key ring",
    ),
    Mutant(
        "WB11", "open", "web/static/js/app.js",
        "        !team || !globalThis.SezamTeamLog.mayHoldKey(team, state.userId, id)));\n    state.supersededDeks ??= {};\n",
        "        false));\n    state.supersededDeks ??= {};\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Review 1 of WP8 (B4 G): a set-aside restore adopts a kept key the log refuses into the key ring",
    ),
    Mutant(
        "WB12", "open", "web/static/js/app.js",
        "        const binding = named && (source !== 'kek' || named.author === state.userId) ? named : null;\n",
        "        const binding = named;\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Review 1 of WP8 (B4 A), C5a: an own key (source kek) is bound to a folder.key record another "
        "account signed, and then opens as the key that record names",
    ),
    Mutant(
        "WB13", "open", "web/static/js/app.js",
        "        if (opened[dekId]) {\n            twice.add(dekId);\n",
        "        if (false) {\n            twice.add(dekId);\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Review 1 of WP8 (B4 B): of two kept records that would both open, the first opens (not fail closed)",
    ),
    # Review 2 of WP8: every branch of the old-password question.
    Mutant(
        "WB20", "open", "web/static/js/app.js",
        "    // The user gave the password once: what an even older one sealed goes.\n    await forgetWebKeysOfOldKek(_sodium);\n",
        "    // The user gave the password once: what an even older one sealed goes.\n",
        ("tests/test_r13_web_key_store.py",),
        "Review 2 of WP8 (B2 O, D2): after the old password sealed its records again, records under an even "
        "older KEK stay",
    ),
    Mutant(
        "WB21", "open", "web/static/js/app.js",
        "    if (session !== state.sessionSerial || !state.kek) return 0;\n",
        "",
        ("tests/test_r13_web_key_store_rules.py", "tests/test_r13_web_key_store.py"),
        "Review 2 of WP8 (B2 L, x1): an old-password dialog the end of its session answered counts as a "
        "decline and drops the kept keys (of the session that holds the state by then)",
    ),
    Mutant(
        "WB22", "open", "web/static/js/app.js",
        "async function offerWebKeysOfOldKek(_sodium) {\n    if ((await listSetAsideRecords()).changes.length) return 0;\n",
        "async function offerWebKeysOfOldKek(_sodium) {\n",
        ("tests/test_r13_web_key_store.py",),
        "Review 2 of WP8 (B2 N): with set-aside changes the sign-in asks for the old password too (asked twice; "
        "the restore asks for it)",
    ),
    Mutant(
        "WB23", "open", "web/static/js/app.js",
        "    takeKeptWebKeys(fromStore, refusedTeamKeys, supersededOk, candidateDeks, candidateSuperseded, _sodium);\n",
        "    takeKeptWebKeys(fromStore, new Set(), supersededOk, candidateDeks, candidateSuperseded, _sodium);\n",
        ("tests/test_r13_web_key_store_rules.py",),
        "Review 2 of WP8 (B2 C2): the pull's kept keys skip its refused team keys (a log that is not the "
        "confirmed one, or one that lets this account not hold the key)",
    ),
    # R13 d13-tle1 (product part): a /api/sync POST refused for a stale key
    # epoch ends the session, named, as the pull's newer epoch does.
    Mutant(
        "KE1", "open", "web/static/js/app.js",
        "        endSessionIfKeyEpochStale(err);\n"
        "        if (err?.code === 'history_changed')",
        "        if (err?.code === 'history_changed')",
        ("tests/test_r13_web_stale_key_epoch.py",),
        "R13 d13-tle1: a save or Retry refused 409 stale_key_epoch shows the server's raw text and the "
        "session goes on; every Retry repeats the same 409",
    ),
    Mutant(
        "KE2", "open", "web/static/js/app.js",
        "            endSessionIfKeyEpochStale(err);  // R13 d13-tle1: the journal stays for the next sign-in\n",
        "",
        ("tests/test_r13_web_stale_key_epoch.py",),
        "R13 d13-tle1: a member removal's re-key batch refused 409 stale_key_epoch is shown raw and the session "
        "goes on",
    ),
    Mutant(
        "KE3", "branch", "web/static/js/app.js",
        "    if (!err || err.status !== 409 || err.code !== 'stale_key_epoch') return;\n",
        "    if (!err || err.status !== 409) return;\n",
        ("tests/test_r13_web_stale_key_epoch.py", "tests/test_r13_web_refused_write_named.py"),
        "R13 d13-tle1: every 409 of a write (a version conflict, a team-log refusal) ends the session as a "
        "stale key epoch",
    ),
    Mutant(
        "WB25", "open", "web/static/js/app.js",
        "state.teamLog?.team?.headHash ?? null, Boolean(state.outbox[obj.parent_ref]),\n",
        "state.teamLog?.team?.headHash ?? null,\n",
        ("tests/test_r13_web_refused_write_named.py", "tests/test_r13_web_item_in_queued_folder.py"),
        "Plan WP8 (R3) on R13 sa2: an item refused while its folder was still queued here is not sent again "
        "by the push that brought the folder there",
    ),
    # Review B3-1 of WP8 (B2): R3 for an item whose folder is on the server.
    # N4 (sadk2 reviews): the page rebases a queued change over a re-key that changed nothing.
    Mutant(
        "WB31", "revert", "web/static/js/app.js",
        "        state.outbox, state.syncConflicts, state.outboxSent, state.syncObjects || state.fullPullHeld\n",
        "        state.outbox, state.syncConflicts, state.outboxSent\n",
        (REBASE,),
        "N4: the pull keeps no copy of a queued change's base with its conflict, so a re-key above it stays a "
        "conflict for good (Retry never succeeds, the only way out drops the change)",
    ),
    Mutant(
        "WB32", "open", "web/static/js/app.js",
        "        webCanonicalContent(oneOpened.whole) === webCanonicalContent(otherOpened.whole);\n",
        "        payloadDekId(one) !== payloadDekId(other);  // the server re-keyed it\n",
        (REBASE_RULES, REBASE),
        "N4: 'only re-keyed' decided by a hint of the server's copy (its key header), not by the plaintexts: "
        "another member's edit under the new key is overwritten",
    ),
    Mutant(
        "WB33", "open", "web/static/js/app.js",
        "    return !!oneOpened && !!otherOpened && !one.is_deleted && !other.is_deleted &&\n",
        "    return !oneOpened || !otherOpened || !one.is_deleted && !other.is_deleted &&\n",
        (REBASE_RULES,),
        "N4: a server copy the page cannot open says the same as the change's base, and the change is built "
        "on it",
    ),
    Mutant(
        "WB34", "open", "web/static/js/app.js",
        "        (one.parent_ref || null) === (other.parent_ref || null) &&\n",
        "",
        (REBASE_RULES,),
        "N4: the same plaintext in another folder counts as the same content (a move on the server is undone)",
    ),
    Mutant(
        "WB35", "open", "web/static/js/app.js",
        "    return !!oneOpened && !!otherOpened && !one.is_deleted && !other.is_deleted &&\n",
        "    return !!oneOpened && !!otherOpened && !one.is_deleted &&\n",
        (REBASE_RULES,),
        "N4: a server tombstone of the same content counts as unchanged (a delete on the server is undone)",
    ),
    Mutant(
        "WB36", "open", "web/static/js/app.js",
        "        copy?.payload && copy.id === localObject.id &&\n"
        "        Number(copy.version) === Number(localObject.base_version) &&\n"
        "        copy.payload_hash === localObject.base_payload_hash) || null;\n",
        "        copy?.payload) || null;\n",
        (REBASE_RULES,),
        "N4: any copy held here is kept as the change's base: a re-key of another member's edit then counts "
        "as unchanged and the edit is overwritten",
    ),
    Mutant(
        "WB37", "open", "web/static/js/app.js",
        "    const next = webSealingKeyNow(dekId, pass);\n",
        "    const next = dekId;\n",
        (REBASE_RULES, REBASE,),
        "N4: the sender does not follow the change's key to the one the core names now: it goes out under "
        "the replaced key, which whom the re-key removed holds",
    ),
    Mutant(
        "WB38", "open", "web/static/js/app.js",
        "    if (state.deks[to]) return to;\n",
        "    return state.deks[to] ? to : dekId;\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py", "tests/test_web_sender.py::test_it_waits_for_the_new_key_and_says_who_has_it",),
        "N4, package 3.2: while the folder's new key is not here a change goes out under the replaced one, "
        "which whom the re-key removed holds",
    ),
    Mutant(
        "WB39", "open", "web/static/js/app.js",
        "                says_base: says(base) && webKeysOfOneArea(payloadDekId(base), payloadDekId(server), "
        "pass),\n",
        "                says_base: !base || says(base) && webKeysOfOneArea(payloadDekId(base), "
        "payloadDekId(server), pass),\n",
        (REBASE_RULES,),
        "N4: a question with no copy of the change's own base is answered all the same (a guess)",
    ),
    Mutant(
        "WB40", "revert", "web/static/js/app.js",
        "    for (let round = 0; round < 3; round += 1) {\n",
        "    for (let round = 0; round < 1; round += 1) {\n",
        (REBASE,),
        "N4: what a pull of the push made possible (the re-key's copy became its base) is not sent by that "
        "push",
    ),
    Mutant(
        "WB41", "revert", "web/static/js/app.js",
        "    if (conflicts.length) {\n        // N4 (sadk2 reviews): the user's other way out of a conflict, as the\n",
        "    if (false) {\n        // N4 (sadk2 reviews): the user's other way out of a conflict, as the\n",
        (REBASE,),
        "N4: the conflict banner offers no 'Keep my changes': a real conflict's change can only be dropped",
    ),
    Mutant(
        "WB42", "open", "web/static/js/app.js",
        "            if (server) state.outbox[id] = webOnBase(local, server);\n",
        "",
        (REBASE_RULES, REBASE),
        "N4: 'Keep my changes' leaves the change on its own base, not on the server's version: a question "
        "again on every Retry",
    ),
    # N4 review 1: B1 (only onto the newest copy seen) and B2 (guards the first tests left unpinned).
    Mutant(
        "WB44", "revert", "web/static/js/app.js",
        "        webIsNewestSeen(seen, server) && webIsAppliedCopy(state.syncObjects?.[id], server));\n",
        "        webIsAppliedCopy(state.syncObjects?.[id], server));\n",
        (REBASE_RULES,),
        "N4 review 1 B1: the page rebases onto a copy older than one it has seen (a server rolled the id back "
        "to the re-key's copy): another member's real edit it showed as a conflict is overwritten",
    ),
    Mutant(
        "WB45", "open", "web/static/js/app.js",
        "                    state.webPendingWrites?.[server.id]]),\n",
        "                    null]),\n",
        (REBASE_RULES,),
        "N4 review 1 B1: the higher number a refusal named is not counted as seen: a copy below it answers "
        "the question",
    ),
    Mutant(
        "WB47", "open", "web/static/js/app.js",
        "                seen: webNewestSeen(prior?.seen, [prior?.server_object, held?.[server.id], server,\n",
        "                seen: webNewestSeen(null, [held?.[server.id], server,\n",
        (REBASE_RULES,),
        "N4 review 1 B1: a pull forgets what the conflict had seen; the held copy of a queued id follows the "
        "server back, so the rolled-back copy counts as the newest",
    ),
    Mutant(
        "WB48", "open", "web/static/js/app.js",
        "        webCanonicalContent(oneOpened.whole) === webCanonicalContent(otherOpened.whole);\n",
        "        webCanonicalContent(oneOpened.whole.data) === webCanonicalContent(otherOpened.whole.data);\n",
        (REBASE_RULES,),
        "N4 review 1 B2 (A1): 'the same content' is the fields alone: another member's rename, tag or meta "
        "change (or a folder's rename) is overwritten",
    ),
    Mutant(
        "WB49", "open", "web/static/js/app.js",
        "        Number(copy.version) === Number(localObject.base_version) &&\n"
        "        copy.payload_hash === localObject.base_payload_hash) || null;\n",
        "        Number(copy.version) === Number(localObject.base_version)) || null;\n",
        (REBASE_RULES,),
        "N4 review 1 B2 (A2): a copy of the base's version with another hash (an equivocated base) is taken as "
        "the change's base; a re-key of that other content then counts as unchanged",
    ),
    Mutant(
        "WB50", "open", "web/static/js/app.js",
        "            if (!window.confirm(t('sync.keep_mine_confirm', { count: conflicts.length }))) return;\n",
        "",
        (REBASE,),
        "N4 review 1 B2 (A9): 'Keep my changes' replaces another member's edit (nothing exported) without "
        "asking the user first",
    ),
    Mutant(
        "WB51", "revert", "src/sezam/vault/crud.py",
        "                        plaintext=data,\n",
        "                        plaintext=EntryData.from_json(data).to_json(),\n",
        (f"{REBASE}::test_an_item_the_web_wrote_rebases_over_a_desktop_re_key",
         f"{REBASE}::test_a_re_key_keeps_every_key_of_the_items_data"),
        "N4 review 2 B1: the desktop's re-key writes the item's data out of its own model again (sort_order 0 "
        "on every field, the phone's notes dropped): a web user's queued edit meets a content change for good",
    ),
    Mutant(
        "WB52", "revert", "web/static/js/app.js",
        "                        decryptEnvelope(sealed, syncObj.id, from.version, view.deks, _sodium, kind),\n",
        "                        (({ notes, ...kept }) => kept)(\n"
        "                            decryptEnvelope(sealed, syncObj.id, from.version, view.deks, _sodium, kind)),\n",
        (f"{REBASE}::test_a_re_key_keeps_every_key_of_the_items_data",),
        "N4 review 2 B1: the web's re-key keeps only what its merged view of the item holds: the phone's notes "
        "are lost on every removal",
    ),
    Mutant(
        "WB53", "revert", "web/static/js/app.js",
        "        data: decryptEnvelope(bytes.slice(4 + metaLen), obj.id, obj.version, keys, _sodium, "
        "BLOB_KIND.ENTRY_DATA),\n",
        "        data: (({ notes, ...kept }) => kept)(\n"
        "            decryptEnvelope(bytes.slice(4 + metaLen), obj.id, obj.version, keys, _sodium, "
        "BLOB_KIND.ENTRY_DATA)),\n",
        (REBASE_RULES,),
        "N4 review 2 B1: a write sealed again under the folder's successor keeps only the merged view's keys: "
        "the phone's notes are lost",
    ),
    Mutant(
        "WB54", "revert", "web/static/js/app.js",
        "        (one.write_policy || 'owner_only') === (other.write_policy || 'owner_only') &&\n",
        "",
        (f"{REBASE_RULES}::test_a_change_of_who_may_write_is_no_re_key",),
        "N4 review 2 B2: an owner's or admin's switch of 'shared' (same plaintext) counts as a re-key: the "
        "rebased change puts back the policy it was queued with, members may edit an owner_only item again",
    ),
    Mutant(
        "WB55", "open", "web/static/js/app.js",
        "        const whole = raw ? openWebCopyOrNull(obj, { [dekId]: raw }, _sodium, true) : null;\n",
        "        const whole = raw ? openWebCopyOrNull(obj, { [dekId]: raw }, _sodium) : null;\n",
        (REBASE_RULES,),
        "N4 review 2 (notes): the server's copy is compared in the merged view the page edits (the data's "
        "fields only): a change of the phone's notes is rebased over",
    ),
    Mutant(
        "WB56", "open", "web/static/js/app.js",
        "    return to.send === 'as_is' ? dekId : to.key;\n",
        "    return to.send === 'reseal' ? to.key : dekId;\n",
        (REBASE_RULES,),
        "N4 review 2 B3 (M18): the core's 'wait' (the folder's newest key is not here) is taken as 'seal under "
        "the key the change has': a rebase over a copy under the replaced key goes to the removed member",
    ),
    Mutant(
        "WB57", "revert", "web/static/js/app.js",
        "    const team = pass.trusted ? syncCoreTeam(state.teamLog.team, state.userId, [dekId]) : null;\n",
        "    const team = null;\n",
        (f"{REBASE_RULES}::test_a_change_goes_only_where_the_same_people_read",),
        "N4 review 2 B3 (M19): the rebase's key ignores the team log (archives only): with no archive the page "
        "proves, the change is sealed under the key the log replaced",
    ),
    # N4 review 3: B1 (the base after a reload), B2 (the desktop re-key's meta), B3 (the log's trust).
    Mutant(
        "WB58", "revert", "web/static/js/app.js",
        "        state.outbox, state.syncConflicts, state.outboxSent, state.syncObjects || state.fullPullHeld\n",
        "        state.outbox, state.syncConflicts, state.outboxSent, state.syncObjects\n",
        (f"{REBASE}::test_a_queued_edit_rebases_after_a_reload",),
        "N4 review 3 B1 (A2): after a reload the pull takes no base from the checkpoint the last tab saved: "
        "an edit made offline before the tab closed stays a conflict over the re-key for good",
    ),
    Mutant(
        "WB59", "revert", "src/sezam/vault/crud.py",
        "                        plaintext=meta,\n",
        "                        plaintext=EntryMeta.from_json(meta).to_json(),\n",
        (f"{REBASE}::test_an_item_the_web_created_rebases_over_a_desktop_re_key",
         f"{REBASE}::test_a_re_key_keeps_every_key_of_the_items_meta"),
        "N4 review 3 B2 (A8): the desktop's re-key writes the item's meta out of its own model again "
        "(timestamps added, unknown keys dropped): a queued web edit of an item the web created meets a content "
        "change for good",
    ),
    Mutant(
        "WB60", "open", "web/static/js/app.js",
        "    const team = pass.trusted ? syncCoreTeam(state.teamLog.team, state.userId, [dekId]) : null;\n",
        "    const team = state.teamLog?.team ? syncCoreTeam(state.teamLog.team, state.userId, [dekId]) : null;\n",
        (f"{REBASE_RULES}::test_a_change_goes_only_where_the_same_people_read",),
        "N4 review 3 B3 (A3): the rebase's and Keep's key follows a team log the core does not trust (a forged "
        "or unconfirmed genesis, a refused log): it can name the replaced key or a 'wait' over the proven successor",
    ),
    Mutant(
        "WB61", "revert", "web/static/js/app.js",
        "        if (notToSeal.has(id)) continue;\n",
        "",
        (f"{REBASE}::test_a_forged_newer_copy_by_a_read_only_member_stays_a_conflict",
         f"{REBASE}::test_a_forged_copy_by_the_removed_member_under_the_old_key_stays_a_conflict",
         f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content"),
        "N4 review 4 B1: the rebase builds on a copy whose writer the core's authority rule refuses (a read-only "
        "member, or the removed member under the replaced key, with the server): the page signs over a real edit",
    ),
    Mutant(
        "WB62", "revert", "web/static/js/app.js",
        "        webIsNewestSeen(seen, server) && webIsAppliedCopy(state.syncObjects?.[id], server));\n",
        "        webIsNewestSeen(seen, server));\n",
        (f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content",),
        "N4 review 4 B1: the authority rule judges the copy the page holds, not the server's copy it builds on "
        "(another copy of that version, or none): a refused writer's copy passes",
    ),
    Mutant(
        "WB63", "revert", "web/static/js/app.js",
        "    if (state.teamLogRefusal) return 0;  // a log the page refused judges no writer\n",
        "",
        (f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content",),
        "N4 review 4 B1: the rebase builds on copies while the page refuses the team log (no writer can be judged)",
    ),
    Mutant(
        "WB64", "open", "web/static/js/app.js",
        "            seen.split = true;\n",
        "",
        (f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content",),
        "N4 review 4 B2 (A1): two signed copies of the newest version seen are no equivocation: the page saw the "
        "re-key's copy, then a real edit of the same version, and rebases over that edit when the re-key's is served again",
    ),
    Mutant(
        "WB65", "open", "web/static/js/app.js",
        "    if (!seen?.copy || seen.split || Number(server.version) !== seen.version) return false;\n",
        "    if (!seen?.copy || Number(server.version) !== seen.version) return false;\n",
        (f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content",),
        "N4 review 4 B2 (A2): the rebase ignores an equivocation at the newest version seen and overwrites the real edit",
    ),
    Mutant(
        "WB66", "branch", "web/static/js/app.js",
        "        if (notToSeal.has(id)) continue;\n",
        "        if (notToSeal.has(id) || state.syncObjects[id].signer !== state.userId) continue;\n",
        (f"{REBASE}::test_a_members_queued_edit_goes_out_over_the_admins_desktop_re_key",
         f"{REBASE}::test_a_members_queued_edit_goes_out_over_the_admins_web_re_key"),
        "N4 review 5 B1: the rebase builds only on this account's own copies: a member's queued edit over the "
        "admin's re-key (signed by the admin) stays a conflict, N4 again for every non-admin member",
    ),
    Mutant(
        "WB67", "branch", "web/static/js/app.js",
        "    const notToSeal = writesNotToSeal(state.syncObjects, state.userId);\n"
        "    const pass",
        "    const notToSeal = unauthorizedWrites(state.syncObjects, state.userId);\n"
        "    const pass",
        (f"{REBASE}::test_a_members_queued_edit_goes_out_over_the_admins_desktop_re_key",
         f"{REBASE}::test_a_members_queued_edit_goes_out_over_the_admins_web_re_key"),
        "N4 review 5 B1: the rebase judges the writer without the team log (only this account's writes count): "
        "the admin's re-key of a member's item is refused, N4 again for every non-admin member",
    ),
    # N4 review 6 B1: Keep's version and base never what the server cannot take.
    Mutant(
        "WB68", "revert", "web/static/js/app.js",
        "            if (version === null || version === WEB_MAX_OBJECT_VERSION || (server && "
        "!server.payload_hash)) continue;\n",
        "            if (version === null || (server && !server.payload_hash)) continue;\n",
        (f"{REBASE_RULES}::test_keep_mine_builds_on_no_copy_the_server_cannot_hold",),
        "N4 review 6 B1: Keep builds the change on a lied version 2^31-1: there is no number above it the "
        "server takes, and no question left",
    ),
    Mutant(
        "WB69", "revert", "web/static/js/app.js",
        "        const version = webObjectVersion(copy?.version);\n        if (version === null) continue;\n",
        "        const version = Number(copy?.version);\n"
        "        if (copy?.version == null || !Number.isSafeInteger(version)) continue;\n",
        (f"{REBASE_RULES}::test_a_question_is_about_the_newest_copy_of_another",),
        "N4 review 6 B1: a version the server cannot hold, named once by a refusal, stays the id's floor: Keep "
        "never builds on the server's honest version again",
    ),
    Mutant(
        "WB70", "revert", "web/static/js/app.js",
        "            if (version === null || version === WEB_MAX_OBJECT_VERSION || (server && "
        "!server.payload_hash)) continue;\n",
        "            if (version === WEB_MAX_OBJECT_VERSION || (server && !server.payload_hash)) continue;\n",
        (f"{REBASE_RULES}::test_keep_mine_builds_on_no_copy_the_server_cannot_hold",),
        "N4 review 6 B1: Keep builds on a base version the server cannot hold (a lied -1): refused (422) on "
        "every Retry",
    ),
    Mutant(
        "WB72", "revert", "web/static/js/app.js",
        "            if (version === null || version === WEB_MAX_OBJECT_VERSION || (server && "
        "!server.payload_hash)) continue;\n",
        "            if (version === null || version === WEB_MAX_OBJECT_VERSION) continue;\n",
        (f"{REBASE_RULES}::test_keep_mine_builds_on_no_copy_the_server_cannot_hold",),
        "N4 review 6 B1: Keep builds on a base by version only (the reply named no usable hash): the server "
        "refuses it (426) on every Retry",
    ),
    Mutant(
        "WB73", "revert", "web/static/js/app.js",
        "        version: webObjectVersion(prior?.version),\n",
        "        version: Number.isSafeInteger(prior?.version) ? prior.version : null,\n",
        (f"{REBASE_RULES}::test_the_conflict_keeps_the_newest_copy_seen",),
        "N4 review 6 B1: a version the server cannot hold, kept as seen by an older page, stays the floor",
    ),
    # N4 review 6 notes: the survivors C3, C4, C7 and C8 of its ad hoc mutants.
    Mutant(
        "WB74", "revert", "web/static/js/app.js",
        "    const floor = Math.max(Number(row.base_version ?? 0), ...taken.map(([version]) => "
        "Number(version)));\n",
        "    const floor = Number(row.base_version ?? 0);\n",
        (f"{REBASE_RULES}::test_what_a_change_goes_out_as_is_decided_right_before_the_request",),
        "N4 review 6 (C3): the sender's number ignores the ones this browser sent: it signs a second copy of "
        "a number it sent (refused, its reply lost)",
    ),
    Mutant(
        "WB75", "revert", "web/static/js/app.js",
        "                seen: webNewestSeen(prior?.seen, [prior?.server_object, held?.[server.id], server,\n",
        "                seen: webNewestSeen(prior?.seen, [prior?.server_object, server,\n",
        (f"{REBASE_RULES}::test_the_conflict_keeps_the_newest_copy_seen",),
        "N4 review 6 (C4): a pull's conflict does not count the newer copy the page holds as seen: a server "
        "that rolled the id back is built on",
    ),
    Mutant(
        "WB76", "revert", "web/static/js/app.js",
        "base: webChangeBaseCopy(local, [priorConflicts?.[server.id]?.base_object,\n"
        "            held?.",
        "base: webChangeBaseCopy(local, [\n"
        "            held?.",
        (f"{REBASE_RULES}::test_a_pull_keeps_only_the_changes_own_base_with_its_question",),
        "N4 review 6 (C7, review 4 A14): a question loses its change's base once a pull moved the held copy "
        "past it: a later re-key that changed nothing stays a question for good",
    ),
    Mutant(
        "WB77", "revert", "web/static/js/app.js",
        "    return !!oneOpened && !!otherOpened && !one.is_deleted && !other.is_deleted &&\n",
        "    return !!oneOpened && !!otherOpened && !other.is_deleted &&\n",
        (f"{REBASE_RULES}::test_a_question_ends_only_over_the_same_content",),
        "N4 review 6 (C8): a change made on a tombstone is compared as if alive and rebased over a re-key",
    ),
    # N4 review 7 B1: the rebase's and Keep's key is the one a write into the folder takes now.
    Mutant(
        "WB79", "open", "web/static/js/app.js",
        "                says_base: says(base) && webKeysOfOneArea(payloadDekId(base), payloadDekId(server), "
        "pass),\n",
        "                says_base: says(base),\n",
        (f"{REBASE_RULES}::test_both_keys_are_for_the_same_readers", REBASE_FORGED_MOVE,),
        "N4 reviews 7, 8 B1: a copy under a key for other readers (a move, honest or forged) counts as a "
        "re-key",
    ),
    Mutant(
        "WB80", "open", "web/static/js/app.js",
        "    outgoing.forEach(assertTeamLogAllowsWrite);\n",
        "",
        (f"{APART_RULES}::test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it",),
        "N4 review 7 B1, web-p7: a change the core's write rule refuses is sent all the same",
    ),
    # N4 review 8 B1: the automatic rebase follows a re-key only, never a move (honest or forged).
    # N4 review 8 note E1: Keep seals nothing under a write key the page does not hold.
    # N4 review 7 note D14: the refusal's hash is 64 hex characters, not any hex.
    # int7-fix: the rebase's two trials take only their own outcomes as "no"
    # (swallowing_catch_js back to the ceiling of review 10).
    Mutant(
        "IF1", "open", "web/static/js/app.js",
        "    } catch (err) {\n        if (err instanceof ReferenceError) throw err;\n        return null;\n",
        "    } catch (err) {\n        return null;\n",
        (f"{TRIALS}::test_the_trial_decrypt_throws_a_fault_of_the_page",),
        "int7-fix: the trial decrypt (openWebCopyOrNull) takes a fault of the page for a copy that does not "
        "open (the conflict stays and nothing says why)",
    ),
    # int7-fix review 1 B1/B2/N2: the trial's rethrow stays the one class a
    # copy's data cannot cause, on both of its calls.
    Mutant(
        "IF10", "open", "web/static/js/app.js",
        "        if (err instanceof ReferenceError) throw err;\n",
        "        if (err instanceof ReferenceError || err instanceof SyntaxError) throw err;\n",
        (f"{TRIALS}::test_a_copy_sealed_with_the_right_key_that_holds_no_copy_does_not_open",),
        "int7-fix review 1 (B1, AH1): a copy whose plaintext is not JSON, sealed by a write member, fails "
        "every pull instead of keeping the conflict",
    ),
    Mutant(
        "IF11", "open", "web/static/js/app.js",
        "        if (err instanceof ReferenceError) throw err;\n",
        "        if (err instanceof ReferenceError || err instanceof RangeError) throw err;\n",
        (f"{TRIALS}::test_a_copy_sealed_with_the_right_key_that_holds_no_copy_does_not_open",),
        "int7-fix review 1 (B1, AH2): a copy whose plaintext is shorter than its frame fails every pull "
        "instead of keeping the conflict",
    ),
    Mutant(
        "IF14", "open", "web/static/js/app.js",
        "        if (err instanceof ReferenceError) throw err;\n",
        "        if (err instanceof ReferenceError || err instanceof TypeError) throw err;\n",
        (f"{TRIALS}::test_the_trial_decrypt_throws_a_fault_of_the_page",),
        "int7-fix review 1 (B1): a 53-byte envelope with no ciphertext (libsodium's TypeError), which a "
        "server can serve, fails every pull instead of keeping the conflict",
    ),
    Mutant(
        "IF12", "open", "web/static/js/app.js",
        "        if (err instanceof ReferenceError) throw err;\n",
        "        if (err instanceof ReferenceError && whole) throw err;\n",
        (f"{TRIALS}::test_the_trial_decrypt_throws_a_fault_of_the_page",),
        "int7-fix review 1 (B2, AH8): the decrypt of a change to show it (without whole) takes "
        "a ReferenceError of the page for a copy that does not open",
    ),
    # web-p7 (review 9 N1, P7): the copies the team log refuses stay apart from those the page took.
    Mutant(
        "WB86", "revert", "web/static/js/app.js",
        "            if (acceptedBefore?.[id]) candidateSyncObjects[id] = acceptedBefore[id];\n"
        "            else delete candidateSyncObjects[id];\n",
        "",
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",),
        "web-p7 (P7): a refused copy is stored with the copies taken: the next edit follows Carol's forged "
        "move into Ops's key (Bob reads it, Alice loses x: x1)",
    ),
    Mutant(
        "WB87", "revert", "web/static/js/app.js",
        "    const acceptedBefore = takeoverHeld || heldCopies;\n",
        "    const acceptedBefore = takeoverHeld || state.syncObjects;\n",
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",
         f"{APART}::test_use_the_servers_version_over_a_forged_move_takes_no_move"),
        "web-p7 (P7): a full pull (Use the server's version, a reload) judges with nothing before it and "
        "takes the forged move",
    ),
    Mutant(
        "WB88", "revert", "web/static/js/app.js",
        "        const top = fresh.filter(id => !below(id));\n",
        "        const top = fresh;\n",
        (f"{APART}::test_an_honest_edit_below_a_forged_move_is_shown",),
        "web-p7: an honest copy below a refused folder is judged in the forged tree and refused with it",
    ),
    Mutant(
        "WB98", "open", "web/static/js/app.js",
        "        const replaced = new Set(fresh.filter(id => acceptedBefore?.[id]));\n",
        "        const replaced = new Set(fresh);\n",
        ("tests/test_review7_forged_root_folder_web_h4.py::"
         "test_web_does_not_show_a_members_folder_sealed_with_the_shared_key",),
        "web-p7: an item below a refused folder the page never took is judged again without it and shown "
        "(a read member's folder sealed with the shared key: review 7c10379 H4 again)",
    ),
    Mutant(
        "WB99", "revert", "web/static/js/app.js",
        "        if (!copy.is_deleted) (copy.object_type === 'node' ? nodeObjs : entryObjs).push(copy);\n",
        "",
        (f"{APART}::test_a_copy_the_log_lets_in_later_is_shown",),
        "web-p7: a copy an earlier pull refused and this one takes is not shown: the page keeps the copy shown "
        "before (undecryptable once its key is gone, seed SecondAdminMachine@40)",
    ),
    Mutant(
        "WB89", "revert", "web/static/js/app.js",
        "            if (refusedNow[list[i].id] && !reconciledDirtyState.outbox[list[i].id]) list.splice(i, 1);\n",
        "",
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",),
        "web-p7: the refused copy is decrypted for the view: the page shows Carol's forged Sub in Ops",
    ),
    Mutant(
        "WB90", "revert", "web/static/js/app.js",
        "    return (refused?.byTeamLog ? refused.copy : (state.syncObjects || state.fullPullHeld)?.[id]) || null;\n",
        "    return state.syncObjects?.[id] || null;\n",
        (f"{APART}::test_an_edit_over_a_forged_copy_in_place_replaces_it",),
        "web-p7: an edit over a copy the log refused is made on the copy taken before: a conflict on every "
        "save instead of replacing the refused copy",
    ),
    Mutant(
        "WB91", "revert", "web/static/js/app.js",
        "            await restoreRefusedFoldersAbove(local, _sodium);\n",
        "",
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",),
        "web-p7 (P7): Keep does not put the refused folder back: the server judges the edit in its forged "
        "tree and refuses it on every Retry (stuck)",
    ),
    Mutant(
        "WB92", "revert", "web/static/js/app.js",
        "            const server = named.version == null ? webServerCopyOf(id) : named;\n",
        "            const server = named.version == null ? null : named;\n",
        (KEEP_RULES,),
        "web-p7 (P7): Keep over a refusal that names no copy does not build on the one the page holds",
    ),
    Mutant(
        "WB93", "open", "web/static/js/app.js",
        "        if (!webWriteRuleTakes(folder)) continue;  // the log does not let this account write it there\n",
        "",
        (f"{APART_RULES}::test_keep_puts_back_only_a_folder_the_log_refused_and_the_rule_lets_it_write",),
        "web-p7: Keep queues a folder the write rule refuses (refused on every Retry, nothing offered)",
    ),
    Mutant(
        "WB94", "open", "web/static/js/app.js",
        "        if (refusedCopies[cur]?.byTeamLog && !state.outbox[cur]) due.unshift(cur);\n",
        "        if (refusedCopies[cur] && !state.outbox[cur]) due.unshift(cur);\n",
        (f"{APART_RULES}::test_keep_puts_back_only_a_folder_the_log_refused_and_the_rule_lets_it_write",),
        "web-p7: Keep puts back a folder over a copy held only for a folder that has not come (one a pull may "
        "still take): another member's real move gone with nothing named",
    ),
    Mutant(
        "WB95", "open", "web/static/js/app.js",
        "        if (!taken || taken.is_deleted || taken.object_type !== 'node' || !taken.payload || "
        "!refused?.payload_hash) continue;\n",
        "        if (!taken) continue;\n",
        (f"{APART_RULES}::test_keep_puts_back_only_a_folder_the_log_refused_and_the_rule_lets_it_write",),
        "web-p7: Keep puts back a folder the page took deleted, or builds on a refused copy with no hash (the "
        "server refuses the base with 422 on every Retry)",
    ),
    # web-p7 (web-rebase P5): a queued change the write rule refuses for good is a conflict.
    Mutant(
        "WB96", "revert", "web/static/js/app.js",
        "        if (!offer || !['node', 'entry'].includes(row?.object_type) || webAsks(id)) continue;\n",
        "        continue;\n",
        (f"{APART}::test_a_queued_edit_below_a_folder_moved_elsewhere_gets_a_way_out",
         f"{APART_RULES}::test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it"),
        "web-p5: a queued edit below a folder moved elsewhere (its re-seal held back) is refused with no "
        "conflict on every Retry: no Keep, no 'Use the server's version' (stuck)",
    ),
    Mutant(
        "WB97", "open", "web/static/js/app.js",
        "        const offer = err.offer || (err.writeRule &&\n"
        "            !['folder waits for a re-key', 'sealed with an old key "
        "generation'].includes(err.refusal));\n",
        "        const offer = err.offer || err.writeRule;\n",
        (f"{APART_RULES}::test_retry_names_a_refused_change_a_conflict_unless_a_re_key_ends_it",),
        "web-p5: a change that waits for another device's re-key is shown as a conflict ('Use the server's "
        "version' drops it before the re-key comes)",
    ),
    # web-p7 review 1 (B1-B5): the takeover, new items in moved folders, the desktop under P7.
    Mutant(
        "WB100", "revert", "web/static/js/app.js",
        '    const acceptedBefore = takeoverHeld || heldCopies;\n',
        '    const acceptedBefore = heldCopies;\n',
        (f"{APART_R1}::test_a_restore_taken_with_a_forged_move_takes_no_move",),
        "web-p7 review 1 B1: the restore the user takes is judged with no history: Carol's forged move in the restored state is taken and the admin's next edit goes out under Ops's key (Alice loses x)",
    ),
    Mutant(
        "WB101", "revert", "web/static/js/app.js",
        '    let takeoverHeld = isFullPull ? state.serverTakeover?.held || null : null;\n',
        '    let takeoverHeld = null;\n',
        (f"{APART_R1}::test_a_restore_taken_with_a_forged_move_takes_no_move[tab]",),
        "web-p7 review 1 B1: the takeover's recursive full pull judges with no history and takes the forged move",
    ),
    Mutant(
        "WB102", "revert", "web/static/js/app.js",
        '        takeoverHeld = state.serverTakeover.held;\n',
        '',
        (f"{APART_R1}::test_a_restore_taken_with_a_forged_move_takes_no_move[reload]",),
        "web-p7 review 1 B1: a full pull's takeover (a reload over a restored server) judges with no history and takes the forged move",
    ),
    Mutant(
        "WB103", "revert", "web/static/js/app.js",
        "            (row.base_version == null ? { id, version: null, payload_hash: null } : null);\n",
        "            null;\n",
        (f"{APART_R1}::test_a_queued_new_item_below_a_folder_moved_elsewhere_gets_a_way_out", RETRY_RULES),
        'web-p7 review 1 B2: a queued new item below a folder moved for real is refused on every Retry with no conflict (stuck)',
    ),
    Mutant(
        "WB104", "open", "web/static/js/app.js",
        "            (row.base_version == null ? { id, version: null, payload_hash: null } : null);\n",
        "            { id, version: null, payload_hash: null };\n",
        (RETRY_RULES,),
        'web-p7 review 1 B2: an edit with no copy taken is named a conflict with no server version (Keep has nothing to build on)',
    ),
    Mutant(
        "WB105", "open", "web/static/js/app.js",
        "        if (!offer || !['node', 'entry'].includes(row?.object_type) || webAsks(id)) continue;\n",
        "        if (!offer || webAsks(id)) continue;\n",
        (RETRY_RULES,),
        "web-p7 review 1 B5 (RX9): a queued key the rule refuses is a conflict: 'Use the server's version' drops the key",
    ),
    Mutant(
        "WB115", "open", "web/static/js/app.js",
        "            delete state.webPendingWrites?.[id];\n"
        "        }\n",
        "        }\n",
        (KEEP_RULES,),
        'web-p7 review 1 B5 (RX6): a kept change still shows the refusal the banner named',
    ),
    Mutant(
        "WB116", "open", "web/static/js/app.js",
        '        if (!Number.isSafeInteger(version) || version > WEB_MAX_OBJECT_VERSION) continue;\n        const meta = openWebCopyOrNull(taken',
        '        const meta = openWebCopyOrNull(taken',
        (RESTORE_RULES,),
        "web-p7 review 1 B5 (RX7): Keep puts a folder back above a refused copy's lied top version (refused on every Retry)",
    ),
    Mutant(
        "WB117", "open", "web/static/js/app.js",
        "        if (!dekId || !state.deks[dekId]) continue;  // the folder's key now is not here\n",
        '        if (!dekId) continue;\n',
        (RESTORE_RULES,),
        'web-p7 review 1 B5 (RX8): Keep puts a folder back under a key this page does not hold',
    ),
    Mutant(
        "WB118", "revert", "web/static/js/app.js",
        '        ...Object.fromEntries(Object.entries(state.refusedCopies || {}).map(([id, refused]) => [id, refused.copy])) };\n',
        ' };\n',
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",),
        "web-p7 review 1 B5 (RX2): a delta pull's state drops the copies refused before (the state hash is not the server's)",
    ),
    Mutant(
        "WB119", "revert", "web/static/js/app.js",
        '    state.refusedCopies = refusedNow;\n',
        '    state.refusedCopies = {};\n',
        (f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder",),
        'web-p7 review 1 B5 (RX3): the refused copies are forgotten: Keep has no server copy to build on',
    ),
    Mutant(
        "WB120", "open", "web/static/js/app.js",
        '        if (!meta) continue;  // not opened here: nothing to put back\n',
        '',
        (RESTORE_RULES,),
        'web-p7 review 1 B5 (RX14): Keep puts back a folder this page cannot open',
    ),
    Mutant(
        "WB121", "open", "web/static/js/app.js",
        '            base_version: Number(refused.version), base_payload_hash: refused.payload_hash,\n',
        '            base_version: Number(taken.version), base_payload_hash: taken.payload_hash,\n',
        (RESTORE_RULES, f"{APART}::test_an_edit_after_a_forged_move_stays_in_its_folder"),
        "web-p7 review 1 B5 (RX15): the folder put back builds on the copy taken, not the server's: a conflict on every Retry",
    ),
    Mutant(
        "WB122", "open", "web/static/js/app.js",
        "            const server = named.version == null ? webServerCopyOf(id) : named;\n",
        "            const server = webServerCopyOf(id);\n",
        (KEEP_RULES,),
        "web-p7 review 1 B5 (RX5): Keep builds on the page's copy even when the conflict names the server's version",
    ),
    Mutant(
        "WB123", "open", "web/static/js/app.js",
        '            if (refusedNow[list[i].id] && !reconciledDirtyState.outbox[list[i].id]) list.splice(i, 1);\n',
        '            if (refusedNow[list[i].id]) list.splice(i, 1);\n',
        (f"{APART_R1}::test_a_queued_edit_is_shown_as_queued_over_refused_copies",),
        'web-p7 review 1 B5 (RX13): a change queued here over a refused copy is not shown (the copy taken before is)',
    ),
    Mutant(
        "WD1", "revert", "src/sezam/vault/sync_push.py",
        '                        note_conflict_below_refused(self._db, obj, conflict)\n',
        '                        pass\n',
        (DESK_BELOW_REFUSED,),
        "web-p7 review 1 B4: the desktop's change below a refused folder conflicts on every push, 'No sync conflicts' (stuck)",
    ),
    Mutant(
        "WD2", "revert", "src/sezam/vault/rekey_trash.py",
        '    if not chosen and not refused_for_good(client, client.team_state(), folder):\n',
        '    if not refused_for_good(client, client.team_state(), folder):\n',
        (f"{DESK_BELOW_REFUSED}::test_keep_local_puts_the_folder_back_and_the_edit_ends_saved_in_fin",),
        'web-p7 review 1 B4: --keep local waits for a log that never comes (refused_for_good): the edit conflicts on every push',
    ),
    Mutant(
        "WD3", "revert", "src/sezam/vault/sync_pull.py",
        '        ] + conflicts_below_refused(self._db)  # web-p7 review 1 B4\n',
        '        ]\n',
        (DESK_BELOW_REFUSED,),
        "web-p7 review 1 B4: the conflict below a refused folder is not listed ('No sync conflicts')",
    ),
    Mutant(
        "WD4", "revert", "src/sezam/vault/rekey_trash.py",
        '    if local and object_id not in (db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}):\n',
        '    if False:\n',
        (f"{DESK_BELOW_REFUSED}::test_a_new_item_below_a_forged_folder_move",),
        'web-p7 review 1 B4: a new item below a forged folder move conflicts on every push with nothing named',
    ),
    Mutant(
        "WD5", "open", "src/sezam/vault/drop_refused.py",
        '    taken = [copy.get("version"), copy.get("payload_hash")] == [base["base_version"], base["base_hash"]]\n',
        '    taken = True\n',
        (f"{DESK_BELOW_REFUSED}::test_keep_server_without_the_copy_held",),
        "web-p7 review 1 B4 (review 7: with no copy held): --keep server applies a server copy that is not the change's base (Carol's x, under Ops's key)",
    ),
    Mutant(
        "WD6", "open", "src/sezam/vault/drop_refused.py",
        '    created = base["base_version"] is None  # never on the server\n',
        '    created = False\n',
        (f"{DESK_BELOW_REFUSED}::test_a_new_item_below_a_forged_folder_move",),
        'web-p7 review 1 B4: --keep server of a new item finds no copy to take back: the item cannot be dropped',
    ),
    Mutant(
        "WD7", "open", "src/sezam/vault/drop_refused.py",
        '            (client._apply_node if node else client._apply_entry)(\n',
        '            (lambda *a: None)(\n',
        (f"{DESK_BELOW_REFUSED}::test_keep_server_without_the_copy_held",),
        'web-p7 review 1 B4: --keep server drops the change but keeps the edited copy here (never sent: diverged)',
    ),
    Mutant(
        "WD8", "open", "src/sezam/vault/rekey_trash.py",
        '    if row is None or not outbox.has_write(db, object_id):\n        return None\n    if _shadowed(db, object_id):',
        '    if row is None:\n        return None\n    if _shadowed(db, object_id):',
        (f"{DESK_BELOW_REFUSED}::test_a_change_no_longer_queued_is_no_conflict",),
        'web-p7 review 1 B4: a change no longer queued is still named a conflict',
    ),
    Mutant(
        "WD9", "open", "src/sezam/vault/rekey_trash.py",
        '    pending_states.refuse_if_blocked(db, pending_states.RESOLVE_CONFLICT, object_id=object_id)\n    if keep == "server":',
        '    if keep == "server":',
        (f"{DESK_BELOW_REFUSED}::test_keep_server_takes_no_refused_copy",),
        'web-p7 review 1 B4: a conflict below a refused folder is resolved while its change is part of a pending re-key',
    ),
    # web-p7 review 2 (B1 phone, B2 guards, N1 gates).
    Mutant(
        'WD10', 'open', 'src/sezam/vault/rekey_trash.py',
        '            row = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (folder,))\n            folder = row["parent_id"] if row else None\n',
        '            folder = None\n',
        (DESK_BELOW_REFUSED_R2,),
        'web-p7 review 2 RZ2: a new item two levels below the refused folder (Sub/N/y) is never named: it conflicts on every push (stuck)',
    ),
    Mutant(
        'WD11', 'open', 'src/sezam/vault/rekey_trash.py',
        '    if held is None:\n        return None\n    return held[0], row\n',
        '    if False:\n        return None\n    return held[0], row\n',
        (f"{DESK_BELOW_REFUSED_R2}::test_no_conflict_once_the_folder_is_no_longer_refused",),
        'web-p7 review 2 RZ4: a change stays named a conflict (or the listing fails) once its folder is no longer refused',
    ),
    Mutant(
        "WB124", "open", 'web/static/js/app.js',
        "        const offer = err.offer || (err.writeRule &&\n",
        "        const offer = err.offer || (err.teamLogRefused &&\n",
        (f"{APART_R2_RULES}::test_retry_names_a_conflict_only_for_the_write_rule_after_its_pull",),
        "web-p7 review 2 N1: a gate's refusal (founder not confirmed, confirmed log not here, key not here) becomes a conflict whose Use the server's version drops the change",
    ),
    Mutant(
        'WB125', 'open', 'web/static/js/app.js',
        '    if (refusal) throw Object.assign(teamLogRefusedError(refusal), { writeRule: true });\n',
        '    if (refusal) throw teamLogRefusedError(refusal);\n',
        ("tests/test_web_sender.py::test_who_may_only_read_now_keeps_what_she_typed_and_gets_a_way_out",),
        "web-p7 review 2 N1: the write rule's verdict is not marked: P5 is refused on every Retry again (stuck)",
    ),
    Mutant(
        'WB126', 'open', 'web/static/js/app.js',
        '        if (refusedCopies[cur]?.byTeamLog && !state.outbox[cur]) due.unshift(cur);\n',
        '        if (refusedCopies[cur]?.byTeamLog) due.unshift(cur);\n',
        (f"{APART_R2}::test_keep_leaves_a_folder_change_queued_here", f"{APART_R2_RULES}::test_keep_leaves_a_queued_folder_walks_the_tree_taken_and_survives_an_unknown_key"),
        "web-p7 review 2 RY11: Keep overwrites a folder change queued here (an offline rename) with the copy taken: the user's change is lost",
    ),
    Mutant(
        "WB127", "open", 'web/static/js/app.js',
        "    run.problems = new Map();\n",
        "    run.problems ??= new Map();\n",
        (f"{APART_R2}::test_a_refusal_retrys_pull_ends_is_sent_not_a_conflict", f"{APART_R2_RULES}::test_retry_names_a_conflict_only_for_the_write_rule_after_its_pull"),
        "web-p7 review 2 RY7: a refusal the push's pull ended is still named, with 'Use the server's "
        "version' beside it that would drop the change",
    ),
    Mutant(
        'WB128', 'open', 'web/static/js/app.js',
        '        for (const id of top.length ? top : fresh) {  // a cycle: all of it\n',
        '        for (const id of top) {  // a cycle: all of it\n',
        (f"{APART_R2}::test_a_forged_move_into_its_own_sub_folder_is_refused_whole",),
        'web-p7 review 2 RY2: a cycle of refused folders is never refused: the forged copies stay in state.syncObjects (the P7 storage again)',
    ),
    Mutant(
        'WB129', 'open', 'web/static/js/app.js',
        '        !refusedNow[id] && candidateSyncObjects[id] && !reconciledDirtyState.outbox[id]);\n',
        '        !refusedNow[id] && candidateSyncObjects[id]);\n',
        (f"{APART_R2}::test_a_copy_let_in_later_is_not_shown_over_a_change_queued_here",),
        'web-p7 review 2 RY4: a copy the log lets in later is shown over the change queued here',
    ),
    Mutant(
        'WB130', 'open', 'web/static/js/app.js',
        '    for (const id of takenNow) {\n        if (candidateSyncObjects[id].is_deleted) {\n',
        '    for (const id of []) {\n        if (candidateSyncObjects[id].is_deleted) {\n',
        (f"{APART_R2}::test_a_tombstone_let_in_later_hides_the_item",),
        'web-p7 review 2 RY5: a tombstone the log lets in later leaves the item shown',
    ),
    Mutant(
        "WG1", "open", "web/static/js/app.js",
        "        const local = nextDirtyObjects[server.id];\n",
        "        const mine = nextDirtyObjects[server.id];\n"
        "        const local = mine && mine.base_version == null && server.version === mine.version - 1\n"
        "            ? { ...mine, base_version: server.version, base_payload_hash: server.payload_hash } : mine;\n",
        ("tests/test_web_unsent_until_pulled.py::test_what_a_colleague_typed_in_my_new_item_is_asked_about",),
        "a change that says nothing of what it was made on takes the copy one number below it: hers is overwritten",
    ),
    Mutant(
        "WB131", "open", 'web/static/js/app.js',
        "    return (refused?.byTeamLog ? refused.copy : (state.syncObjects || state.fullPullHeld)?.[id]) || null;\n",
        "    return (refused ? refused.copy : (state.syncObjects || state.fullPullHeld)?.[id]) || null;\n",
        (f"{APART_R2_RULES}::test_an_edit_builds_on_a_refused_copy_only_when_the_team_log_refused_it",),
        'web-p7 review 2 RY10: an edit builds on a copy held for another reason (its folder has not come)',
    ),
    Mutant(
        "PU1", "revert", "web/static/js/app.js",
        "        delete state.webPendingWrites[obj.id];\n"
        "    }\n",
        "        delete state.webPendingWrites[obj.id];\n"
        "        delete state.outbox[obj.id];\n"
        "    }\n",
        ("tests/test_web_unsent_until_pulled.py::test_taken_by_the_server_and_not_read_back_stays_unsent", "tests/test_web_unsent_until_pulled.py::test_a_colleagues_later_text_is_asked_about",),
        "package 3.2: the server's 'accepted' ends an unsent change: a colleague's later text takes its "
        "place without a word",
    ),
    Mutant(
        "PU2", "open", "web/static/js/app.js",
        "    if (asked) throw webStays(webQuestionText(asked.id));\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_a_colleagues_later_text_is_asked_about",),
        "package 3.2: a change with an open question is sent all the same",
    ),
    Mutant(
        "PU3", "open", "web/static/js/app.js",
        "    return Boolean(mine) && server?.version != null &&\n"
        "        !(Number(server.version) === Number(mine.base_version) && server.payload_hash === "
        "mine.base_payload_hash);\n",
        "    return Boolean(mine) && Boolean(server);\n",
        ("tests/test_review_web_medium.py", "tests/test_r13_web_refused_copies_apart.py",),
        "package 3.2: a refusal of a change on its own base counts as a question: typing on is blocked and "
        "Retry never sends it again",
    ),
    Mutant(
        "PU4", "open", "web/static/js/app.js",
        "                server_object: stands ? prior.server_object : server,\n",
        "                server_object: server,\n",
        (REBASE_RULES,),
        "package 3.2: an older copy, or another one of the same number, takes the place of the copy a "
        "question is about",
    ),
    Mutant(
        "PU5", "revert", "web/static/js/app.js",
        "        if (against === 'equivocation') twoVersions.push(server.id);\n",
        "",
        (REBASE_RULES,),
        "package 3.2: two copies of one number, the first one in a question, are not told to the user",
    ),
    Mutant(
        "PU6", "open", "web/static/js/app.js",
        "    return webSignedByMe(pulled) &&\n",
        "    return true &&\n",
        (REBASE_RULES,),
        "package 3.2: a copy another account signed counts as my own earlier push",
    ),
    Mutant(
        "PU7", "revert", "web/static/js/app.js",
        "        if (decision === 'sent' || (local.object_type === 'dek' && webSignedByMe(server))) {\n",
        "        if (decision === 'sent') {\n",
        (REBASE_RULES,),
        "package 3.2: a key I signed that came back wrapped anew leaves the queued one a question",
    ),
    Mutant(
        "PU8", "revert", "web/static/js/app.js",
        "    await showQueuedWebChange(vaultObj, _sodium);\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_a_lost_request_or_answer_keeps_the_text",),
        "package 3.2: what was typed is not shown while no pull comes (the old text is)",
    ),
    Mutant(
        "PU9", "open", "web/static/js/app.js",
        "    if (!due.length || rows.some(row => !isSameSyncVersion(state.outbox[row.id], row))) return "
        "false;\n",
        "    if (!due.length) return false;\n",
        ("tests/test_web_same_version_edit_r5s4.py",),
        "package 3.2: what was typed while the change was being sealed is written over by the sealed one",
    ),
    Mutant(
        "PU10", "open", "web/static/js/app.js",
        "            if (row.object_type === 'node' && (!there || there.is_deleted)) behind.set(id, err);\n",
        "",
        ("tests/test_web_same_version_edit_r5s4.py",),
        "package 3.2: what lies in a new folder that stays here is sent without it",
    ),
    Mutant(
        "PU11", "revert", "web/static/js/app.js",
        "        alert(t('sync.sent_not_read_back', { error: unread.message || String(unread) }));\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_taken_by_the_server_and_not_read_back_stays_unsent",),
        "package 3.2: the closing pull failed and the user is not told (the change stays marked unsent)",
    ),
    Mutant(
        "PU12", "revert", "web/static/js/app.js",
        "    if (state.allNodes.length === 0 && replyHead === 0 && !teamLogRefusal) {\n",
        "    if (state.allNodes.length === 0 && replyHead === 0) {\n",
        (TOLD_NOTHING + "::test_a_set_up_broken_off_before_its_folder_went_out_gets_it_at_the_next_sign_in",),
        "L1-6: while the team log is refused nobody signs in on the page to an account that has no folder yet",
    ),
    Mutant(
        "TN1", "revert", "web/static/js/app.js",
        "    if (state.allNodes.length === 0 && replyHead === 0 && !teamLogRefusal) {\n",
        "    if (state.allNodes.length === 0 && !teamLogRefusal) {\n",
        (TOLD_NOTHING + "::test_a_list_without_its_folders_makes_none",),
        "L1-6: a page that sees no folder takes the account for a new one and sends a second top folder",
    ),
    Mutant(
        "TN2", "revert", "web/static/js/app.js",
        "        if (askedBefore) throw new Error(t('sync.server_sent_nothing'));\n",
        "        if (askedBefore) return reply;\n",
        (TOLD_NOTHING + "::test_a_server_that_keeps_saying_nothing_gets_no_folder",),
        "L1-6: a server that holds data and sends none shows an empty vault and says nothing",
    ),
    Mutant(
        "TN3", "revert", "src/sezam/vault/sync_pull.py",
        "                if not since_seq and not objects and page.get(\"head_commit_seq\") != 0:\n",
        "                if False:\n",
        (TOLD_NOTHING + "::test_a_desktop_told_nothing_sends_no_root_of_its_own",),
        "L1-6: a desktop told nothing while it joins sends its own empty root, a second top folder",
    ),
    Mutant(
        "TN4", "revert", "mobile/lib/services/sync_service.dart",
        "      if (askedBefore) throw const SyncIntegrityException(serverSentNothing);\n",
        "      if (askedBefore) return reply;\n",
        (TOLD_NOTHING + "::test_a_phone_told_nothing_keeps_what_it_has_and_sends_no_root",),
        "L1-6: a full resync told nothing empties the phone, and the phone makes a second top folder",
    ),
    Mutant(
        "PU13", "open", "web/static/js/app.js",
        "    return a || b ? a === b : [one, other].every(id => (state.kekDekIds || []).includes(id));\n",
        "    return a === b;\n",
        (REBASE_RULES,),
        "package 3.2: two keys the log does not name count as one readership though they are not both this "
        "account's own",
    ),
    Mutant(
        "PU14", "open", "web/static/js/app.js",
        "    const team = pass.trusted ? state.teamLog.team : null;\n"
        "    const folderOf",
        "    const team = state.teamLog?.team;\n"
        "    const folderOf",
        (REBASE_RULES,),
        "N4 review 3 B3: a log that is not confirmed says which keys are for the same readers",
    ),
    Mutant(
        "PU15", "revert", "web/static/js/app.js",
        "            reconciledDirtyState.outbox[id] = webOnBase(mine, copy);\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_a_delete_the_log_refuses_ends_none_of_mine",
         "tests/test_web_sender.py::test_my_delete_goes_above_a_copy_the_log_refuses_with_the_text_from_before_it",),
        "package 3.2: a reader's delete, which no device takes, ends mine: the item lives on and nobody is told",
    ),
    Mutant(
        "PU16", "open", "web/static/js/app.js",
        "        if (reconciledDirtyState.outbox[id]?.is_deleted) continue;\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_a_delete_the_log_refuses_ends_none_of_mine",
         "tests/test_web_sender.py::test_my_delete_goes_above_a_copy_the_log_refuses_with_the_text_from_before_it",),
        "package 3.2: an item deleted here is shown again while its delete waits above a refused copy",
    ),
    Mutant(
        "PU17", "open", "web/static/js/app.js",
        "        const decision = stands ? 'conflict' : decisions[i];\n",
        "        const decision = decisions[i];\n",
        ("tests/test_web_unsent_until_pulled.py::test_only_a_newer_copy_changes_an_open_question",),
        "package 3.2: an older copy of mine shown again ends the question about a colleague's text, and mine goes over it",
    ),
    Mutant(
        "PU18", "open", "web/static/js/app.js",
        "    for (const mine of webPushOrder(Object.values(state.outbox))) {\n",
        "    for (const mine of webPushOrder(Object.values(state.outbox)).filter(row => row.is_deleted)) {\n",
        ("tests/test_web_unsent_until_pulled.py::test_my_bytes_under_a_strangers_name_are_not_mine_arrived",),
        "package 3.2: my very bytes under the name of one who may not write end my change: the text is shown nowhere",
    ),
    Mutant(
        "PU19", "open", "web/static/js/app.js",
        "webSignedByMe(copy) && !waits(copy.parent_ref)",
        "webSignedByMe(copy)",
        ("tests/test_web_unsent_until_pulled.py::test_what_lies_in_my_new_folder_waits_with_it",),
        "package 3.2: what I made in a new folder that still waits here is unsent no more, and after a new start it is nowhere",
    ),
    Mutant(
        "PU20", "open", "web/static/js/app.js",
        "    for (const mine of webPushOrder(Object.values(state.outbox))) {\n",
        "    for (const mine of Object.values(state.outbox)) {\n",
        ("tests/test_web_unsent_until_pulled.py::test_what_lies_in_my_new_folder_waits_with_it",),
        "package 3.2: an item is judged before the folder it lies in, so it does not wait with it",
    ),
    Mutant(
        "PU21", "open", "web/static/js/app.js",
        "        if (asked && !reconciledDirtyState.conflicts[id]) {\n",
        "        if (false) {\n",
        ("tests/test_web_unsent_until_pulled.py::test_a_copy_nobody_takes_ends_no_question",),
        "package 3.2: a copy no device takes ends the question about a colleague's text, and mine goes over it",
    ),
    Mutant(
        "PU22", "revert", "web/static/js/app.js",
        "        [...verifiedObjects, ...Object.values(state.syncObjects || {}).filter(obj => state.outbox[obj.id] && !brought.has(obj.id))],\n",
        "        verifiedObjects,\n",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_sent_ends_here_too",),
        "package 3.2: what another window queued never meets the copy this one already holds: it waits until a new start",
    ),
    Mutant(
        "PU23", "open", "web/static/js/app.js",
        "    const objects = mergeWebKeyed(baseline.objects, mine.objects, stored.objects, false);\n",
        "    const objects = mergeWebKeyed(baseline.objects, mine.objects, stored.objects);\n",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_before_it_is_replaced",),
        "package 3.2: what is typed in one window goes over what the other one typed, and nobody ever saw that",
    ),
    Mutant(
        "PU24", "revert", "web/static/js/app.js",
        "        for (const row of joined) await showQueuedWebChange(row, _sodium);\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_once_this_one_has_it",),
        "package 3.2: a text from another window lies in this one's queue and the old one is shown: the next save goes over it",
    ),
    Mutant(
        "PU25", "revert", "web/static/js/app.js",
        "    for (const row of joined) await showQueuedWebChange(row, _sodium);\n"
        "    for (const id of",
        "    for (const id of",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_once_this_one_has_it",),
        "package 3.2: the pull that takes in a text from another window shows the old one",
    ),
    Mutant(
        "PU26", "revert", "web/static/js/app.js",
        "        if (typed && joined.some(row => row.id === typed.id)) throw new Error(t('entry.changed_meanwhile'));\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_before_it_is_replaced",),
        "package 3.2: a text that was not kept, for another window had changed the item, counts as saved",
    ),
    Mutant(
        "PU27", "open", "web/static/js/app.js",
        "        const entry = state.entries[state.selectedEntry?.id];  // as it is now: a pull may have brought another text\n",
        "        const entry = state.selectedEntry;\n",
        ("tests/test_web_two_windows_same_item.py::test_the_form_opens_with_what_the_item_says_now",),
        "package 3.2: the Edit button opens the text from before the last pull, and its save goes over the newer one",
    ),
    Mutant(
        "PU28", "revert", "web/static/js/app.js",
        "            if (now && says(now) !== says(state.editing)) throw new Error(t('entry.changed_meanwhile'));\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_the_form_goes_over_no_text_it_never_showed",),
        "package 3.2: a text that came while the form was open is written over by the form, unseen",
    ),
    Mutant(
        "PU29", "open", "web/static/js/app.js",
        "        if (typed) objects[typed.id] = typed;  // a save before this one may have put another tab's text there\n",
        "",
        ("tests/test_review13_web_queue.py::test_what_is_typed_while_another_save_runs_is_kept",),
        "package 3.2: a text typed while another save of this window runs is out of the queue, and counts as saved",
    ),
    Mutant(
        "PU30", "revert", "web/static/js/app.js",
        "    if (row.object_type === 'dek') state.deks[row.id] ??= unwrapDEK(base64ToBytes(row.payload), state.kek, row.id, "
        "row.version, _sodium);\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_a_new_folder_of_the_other_window_opens_here",),
        "package 3.2: a new folder from another window has no key here: a save that was kept ends with an error",
    ),
    Mutant(
        "PU31", "revert", "web/static/js/app.js",
        "            if (state.editing?.id === obj.id) state.editing = state.entries[obj.id];\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_told_once_the_open_form_goes_over_the_other_text",
         "tests/test_web_two_windows_same_item.py::test_saved_again_my_own_text_is_nobody_elses"),
        "package 3.2: the open form is told of another text at every Save, also of its own, and never saves",
    ),
    Mutant(
        "PU32", "revert", "web/static/js/app.js",
        "        if (entryId && state.entries[entryId]) renderEntry(state.entries[entryId]);\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_saved_again_my_own_text_is_nobody_elses",),
        "package 3.2: after a save that could not be sent the item beside the tree shows the old text",
    ),
    Mutant(
        "PU33", "revert", "web/static/js/app.js",
        "        if (state.entries[entryId]) renderEntry(state.entries[entryId]);\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_before_it_is_replaced",),
        "package 3.2: a delete says that the other window's text is shown and shows the old one",
    ),
    Mutant(
        "PU34", "revert", "web/static/js/app.js",
        "            ...(base && webSignedByMe(servedObjects.find(one => one.id === id))\n",
        "            ...(base\n",
        ("tests/test_web_unsent_until_pulled.py::test_what_a_colleague_typed_on_the_restored_server_is_asked_about",),
        "package 3.2: the file saved from a server that went back puts my text over a colleague's typed there since",
    ),
    Mutant(
        "PU35", "open", "web/static/js/app.js",
        "    for (const id of chosen) if (mine.objects[id] && !stored.objects[id]) objects[id] = mine.objects[id];\n",
        "",
        ("tests/test_review3_page.py::test_typed_on_after_the_other_window_sent_the_first_text",
         "tests/test_web_two_windows_model.py"),
        "recheck 3: typed on after the other window sent the first text, the second one is nowhere",
    ),
    Mutant(
        "PU36", "open", "web/static/js/app.js",
        "mine.objects[id] && !stored.objects[id]) objects[id]",
        "mine.objects[id]) objects[id]",
        ("tests/test_web_two_windows_same_item.py::test_what_the_other_window_typed_is_shown_before_it_is_replaced",),
        "recheck 3: what was just typed goes over more than a change that only ended: over a text nobody saw",
    ),
    Mutant(
        "PU37", "revert", "web/static/js/app.js",
        "state.outboxOps || [], { chosen: ids });",
        "state.outboxOps || []);",
        ("tests/test_review3_page.py::test_kept_here_after_the_other_window_took_the_servers",),
        "recheck 3: Keep my changes does nothing once the other window took the server's text",
    ),
    Mutant(
        "PU38", "revert", "web/static/js/app.js",
        "        if (!objects[id] && [baseline, mine, stored].some(one => one.objects[id])) delete conflicts[id];\n",
        "",
        ("tests/test_review3_page.py::test_a_question_ends_with_the_change_it_is_about",),
        "recheck 3: a question about a change that is nowhere, which no answer ends",
    ),
    Mutant(
        "PU39", "open", "web/static/js/app.js",
        "if (!objects[id] && [baseline, mine, stored].some(one => one.objects[id])) delete",
        "if (!objects[id]) delete",
        ("tests/test_review3_page.py::test_a_question_about_a_key_alone_stays",),
        "recheck 3: the question about a folder key from a file, which never had a change beside it, is gone unasked",
    ),
    Mutant(
        "PU40", "open", "web/static/js/app.js",
        "            if (held && !webChangeBaseCopy(row, [held])) await showWebServerCopy(row, _sodium);\n",
        "",
        ("tests/test_review3_page.py::test_what_the_other_window_ended_shows_the_servers_text",),
        "recheck 3: the window shows a dropped text over a newer copy it holds: the next text goes over that one unseen",
    ),
    Mutant(
        "PU41", "revert", "web/static/js/app.js",
        "            if (held && !webChangeBaseCopy(row, [held])) await",
        "            if (held) await",
        ("tests/test_review3_page.py::test_what_the_other_window_sent_is_shown_until_the_pull",),
        "recheck 3: a text the other window sent looks gone until the next pull",
    ),
    Mutant(
        "PU42", "revert", "web/static/js/app.js",
        "            if (held && !webChangeBaseCopy(row, [held])) await",
        "            if (!webChangeBaseCopy(row, [held])) await",
        ("tests/test_review3_page.py::test_what_the_other_window_sent_is_shown_until_the_pull",),
        "recheck 3: a new item the other window sent looks gone until the next pull",
    ),
    Mutant(
        "PU43", "open", "web/static/js/app.js",
        "    for (const row of Object.values(state.outboxEnded)) if (!state.outbox[row.id]) await showWebServerCopy(row, _sodium);\n",
        "",
        ("tests/test_review3_page.py::test_what_the_other_window_ended_shows_the_servers_text",),
        "recheck 3: after a pull the window shows a dropped text as the server's: the next text goes over the server's unseen",
    ),
    Mutant(
        "PU44", "revert", "web/static/js/app.js",
        "for (const row of Object.values(state.outboxEnded)) if (!state.outbox[row.id]) await",
        "for (const row of Object.values(state.outboxEnded)) await",
        ("tests/test_review3_page.py::test_what_the_other_window_sent_is_shown_until_the_pull",),
        "recheck 3: a pull shows the server's text over the one typed since",
    ),
    Mutant(
        "PU45", "revert", "web/static/js/app.js",
        "        state.outboxEnded = { ...state.outboxEnded, ...Object.fromEntries(",
        "        state.outboxEnded = { ...Object.fromEntries(",
        ("tests/test_review3_page.py::test_what_the_other_window_dropped_is_gone_with_the_next_pull",),
        "recheck 3: a new item the other window deleted stays on the screen as one of the server's",
    ),
    Mutant(
        "PU46", "open", "web/static/js/app.js",
        "        for (const row of dropped) if (!outbox[row.id]) await showWebServerCopy(row, _sodium);\n",
        "",
        ("tests/test_review3_page.py::test_the_servers_text_is_shown_when_no_pull_follows",),
        "recheck 3: Use the server's version with the network lost goes on showing my text as the server's",
    ),
    Mutant(
        "PU47", "revert", "web/static/js/app.js",
        "        for (const row of dropped) if (!outbox[row.id]) await",
        "        for (const row of dropped) await",
        ("tests/test_review3_page.py::test_what_the_other_window_typed_is_shown_when_no_pull_follows",),
        "recheck 3: the server's text is shown over the one the other window typed, which waits here",
    ),
    Mutant(
        "PU48", "open", "web/static/js/app.js",
        "(refused?.byTeamLog ? refused.copy : (state.syncObjects || state.fullPullHeld)?.[id])",
        "(refused?.byTeamLog ? refused.copy : state.syncObjects?.[id])",
        ("tests/test_review3_page.py::test_the_servers_text_is_shown_when_no_pull_follows",),
        "recheck 3: while a full pull is due an edit names no copy it was made on",
    ),
    Mutant(
        "PU49", "open", "web/static/js/app.js",
        "    const outbox = {}, asked = {};  // what another window typed joins these: it is in no file\n",
        "    let outbox = {}, asked = {};\n"
        "    queueMicrotask(() => { outbox = {}; asked = {}; });\n",
        ("tests/test_review3_page.py::test_a_restored_server_taken_in_one_window_keeps_what_the_other_typed",),
        "recheck 3: the server's state taken in one window, what the other one typed is nowhere",
    ),
    Mutant(
        "PU50", "revert", "web/static/js/app.js",
        "            if (asked.has(row.id)) conflicted--; else queued--;\n",
        "            if (!asked.has(row.id)) conflicted--; else queued--;\n",
        ("tests/test_review3_page.py::test_a_file_opened_beside_another_window_counts_what_it_took",),
        "recheck 3: a file opened beside another window counts a text as taken that was not",
    ),
    Mutant(
        "PU51", "open", "web/static/js/app.js",
        "        if (beside.length) await exportWebDirtyObjects(beside);\n",
        "",
        ("tests/test_review3_page.py::test_set_aside_work_brought_back_beside_another_window",),
        "recheck 3: set-aside work brought back beside what the other window typed is nowhere",
    ),
    Mutant(
        "PU52", "revert", "web/static/js/app.js",
        "filter(row => row && !older.includes(row));",
        "filter(row => row);",
        ("tests/test_review3_page.py::test_set_aside_work_brought_back_beside_another_window",),
        "recheck 3: the same set-aside text goes into two files and is counted twice",
    ),
    Mutant(
        "PU53", "revert", "web/static/js/app.js",
        "    if (!waits) state.outboxSent = rememberWebSent(state.outboxSent || {}, queued);\n",
        "",
        ("tests/test_review3_page.py::test_a_new_item_the_other_window_sent_is_deleted_there_too",),
        "recheck 3: a new item deleted here after the other window sent it comes back",
    ),
    Mutant(
        "PU54", "revert", "web/static/js/app.js",
        "then(stored => stored.objects[id], () => true);\n",
        "then(stored => stored.objects[id]);\n",
        ("tests/test_review3_page.py::test_a_window_from_before_a_new_password_says_so_at_a_delete",),
        "recheck 3: a window from before a new password calls the queue damaged instead of locking",
    ),
    Mutant(
        "PU55", "open", "web/static/js/app.js",
        "    if (row.object_type === 'dek') return null;  // no text: which key opens, a pull decides\n",
        "",
        ("tests/test_review3_page.py::test_a_key_the_other_window_sent_is_not_opened_again",),
        "recheck 3: a key a pull withheld opens again because its row left the queue",
    ),
    Mutant(
        "PU56", "open", "web/static/js/app.js",
        "        const kept = mine ? await webKeptKeysFor([row], _sodium) : {};\n",
        "        const kept = await webKeptKeysFor([row], _sodium);\n",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: the server's copy is shown with a key a pull no longer opens",
    ),
    Mutant(
        "PU57", "open", "web/static/js/app.js",
        "{ ...(mine ? state.supersededDeks : {}), ...state.deks }",
        "{ ...state.supersededDeks, ...state.deks }",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: the server's copy is shown under a superseded key, as no pull shows it",
    ),
    Mutant(
        "PU58", "revert", "web/static/js/app.js",
        "        const content = own || mine ? openWebCopy(row, own?.keys || {}, _sodium)\n",
        "        const content = true ? openWebCopy(row, own?.keys || {}, _sodium)\n",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: a server's copy this account cannot read ends the pull with an error",
    ),
    Mutant(
        "PU59", "open", "web/static/js/app.js",
        "            signer: mine ? state.userId : row.signer,\n",
        "            signer: state.userId,\n",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: a colleague's copy counts as signed by this account",
    ),
    Mutant(
        "PU60", "revert", "web/static/js/app.js",
        "            owner_id: mine ? shown[row.id]?.owner_id : row.owner_id, write_policy",
        "            owner_id: shown[row.id]?.owner_id, write_policy",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: a new item the other window sent has no owner here: it is read-only until the next start",
    ),
    Mutant(
        "PU61", "open", "web/static/js/app.js",
        "{ personal: !!content.personal && (mine || row.signer === state.userId) &&\n",
        "{ personal: !!content.personal &&\n",
        ("tests/test_review3_page.py::test_the_servers_copy_is_shown_as_a_pull_shows_it",),
        "recheck 3: a teammate's folder counts as a personal one of this account",
    ),
    Mutant(
        "PS1", "open", "web/static/js/app.js",
        "    if (area !== (team ? webTeamFolderAbove(state.syncObjects, team, place) : null)) {\n",
        "    if (false) {\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py::test_a_change_goes_only_where_the_same_people_read", "tests/test_web_sender.py::test_a_private_text_is_not_sealed_for_a_folder_shared_since",),
        "package 3.2: a text goes out into a folder whose readers are others than those it was typed for",
    ),
    Mutant(
        "PS2", "open", "web/static/js/app.js",
        "        return webAreaOfKey(to, pass) ? dekId : to;\n",
        "        return to;\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py::test_a_change_goes_only_where_the_same_people_read",),
        "package 3.2: a private text is sealed with the key of the shared folder its place is bound to",
    ),
    Mutant(
        "PS3", "open", "web/static/js/app.js",
        "    const madeFrom = row.is_deleted && webMadeFrom(row);\n",
        "    const madeFrom = null;\n",
        ("tests/test_web_sender.py::test_an_item_moved_and_deleted_is_deleted_where_the_server_has_it", "tests/test_web_sender.py::test_a_delete_carries_the_servers_copy_and_nothing_typed",),
        "package 3.2: the sender opens and seals again what a delete carries",
    ),
    Mutant(
        "PS4", "open", "web/static/js/app.js",
        "    const { payload, payload_hash, parent_ref, write_policy } = taken || copy;\n",
        "    const { payload, payload_hash, parent_ref, write_policy } = state.outbox?.[copy.id] || taken || copy;\n",
        ("tests/test_web_sender.py::test_a_delete_carries_the_servers_copy_and_nothing_typed",),
        "package 3.2: the delete of an item with an unsent edit carries what was typed",
    ),
    Mutant(
        "PS5", "open", "web/static/js/app.js",
        "    if (queued && !copy && queued.base_version == null && !state.outboxSent?.[id]?.length) {\n",
        "    if (false) {\n",
        ("tests/test_web_sender.py::test_an_item_never_sent_is_deleted_here_alone",),
        "package 3.2: the delete of an item that never left this browser sends its text to the server",
    ),
    Mutant(
        "PS6", "revert", "web/static/js/app.js",
        "    if (queued && !copy && queued.base_version == null && !state.outboxSent?.[id]?.length) {\n",
        "    if (queued && !copy && queued.base_version == null) {\n",
        ("tests/test_web_sender.py::test_sent_once_and_never_seen_again_it_is_deleted_on_the_server_too",),
        "package 3.2: an item sent once whose answer was lost, deleted here, stays on the server",
    ),
    Mutant(
        "PS7", "revert", "web/static/js/app.js",
        "                    : local.is_deleted ? { is_deleted: false } : {}),  // a delete was made on a "
        "living copy\n",
        "                    : {}),\n",
        ("tests/test_web_s1_version_identity.py::test_two_deletes_are_no_question_also_without_the_copy_mine_was_made_on",),
        "package 3.2: two deletes of one item are asked about when the copy mine was made on is not here",
    ),
    Mutant(
        "PS8", "revert", "web/static/js/app.js",
        "        keys: await webKeysForExport(outbox, await ensureSodium()),\n",
        "",
        ("tests/test_web_sender.py::test_the_safety_file_opens_in_another_browser",),
        "package 3.2: the safety file holds texts under a key nobody gets any more, without it",
    ),
    Mutant(
        "PS9", "revert", "web/static/js/app.js",
        "            keys: opened, team: state.teamLog?.team && webTeamLogTrusted(_sodium) ? "
        "state.teamLog.team : null,\n",
        "            team: state.teamLog?.team && webTeamLogTrusted(_sodium) ? state.teamLog.team : null,\n",
        ("tests/test_web_sender.py::test_the_safety_file_opens_in_another_browser",),
        "package 3.2: the import queues texts and drops the keys of the file that open them",
    ),
    Mutant(
        "PS10", "revert", "web/static/js/app.js",
        "            state.outboxSent[id] = [...list, ...(state.outboxSent[id] || [])].slice(-8);\n",
        "",
        ("tests/test_web_sender.py::test_after_a_password_change_what_was_sent_is_still_known",),
        "package 3.2: work set aside at a password change comes back without what was sent of it: it is "
        "asked about, or a number goes out twice",
    ),
    Mutant(
        "PS11", "revert", "web/static/js/app.js",
        "            if (outbox[id] && outbox[id] === restored[id]) asked[id] = { ...one, local_object: "
        "outbox[id] };\n",
        "",
        ("tests/test_web_sender.py::test_after_a_password_change_the_question_still_knows_what_mine_was_made_on",),
        "package 3.2: a question set aside at a password change comes back without the copy mine was made on: it "
        "never ends by itself",
    ),
    Mutant(
        "PS12", "revert", "web/static/js/app.js",
        "            Object.values(held).filter(obj => restored[obj.id] && outbox[obj.id] === "
        "restored[obj.id]),\n",
        "            [],\n",
        ("tests/test_r13_web_set_aside_held_not_lost.py::"
         "test_sadk2_the_restore_asks_about_the_rename_and_the_choice_for_it_discards_it",),
        "package 3.2: what came back from the set-aside record never meets the copies the pulls brought "
        "meanwhile",
    ),
    Mutant(
        "PS13", "open", "web/static/js/app.js",
        "    const floor = Math.max(Number(row.base_version ?? 0), ...taken.map(([version]) => "
        "Number(version)));\n",
        "    const floor = Number(row.base_version ?? 0);\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py::test_what_a_change_goes_out_as_is_decided_right_before_the_request",),
        "package 3.2: a number that went out goes out again with another text",
    ),
    Mutant(
        "PS14", "open", "web/static/js/app.js",
        "        if (!stays || err.widens) throw err;\n",
        "        if (!stays) throw err;\n",
        ("tests/test_web_sender.py::test_a_private_text_does_not_follow_its_folder_to_new_readers",),
        "package 3.2: typing on in a private text goes on under its own key in a folder others read now, "
        "with no word",
    ),
    Mutant(
        "PS15", "revert", "web/static/js/app.js",
        "        if (mine && !webSayTheSame(obj, mine, base, madeFrom)) ownText[obj.id] = mine.keys;\n",
        "",
        ("tests/test_web_unsent_until_pulled.py::test_my_text_stays_readable_while_the_team_log_does_not_open_its_key",),
        "package 3.2: what this account typed is shut away while the team log does not open its key",
    ),
    Mutant(
        "PS16", "open", "web/static/js/app.js",
        "    for (const { id, kek } of texts) if (!kek && !state.deks?.[id] && !state.supersededDeks?.[id]) "
        "keysLeft.add(id);\n",
        "",
        ("tests/test_web_sender.py::test_the_safety_file_asks_for_the_password_of_its_day",),
        "package 3.2: an import queues a text whose key no password given opens, and counts it as brought "
        "back",
    ),
    Mutant(
        "PS17", "revert", "web/static/js/app.js",
        "    }) || unsentFileKeys(backup).some(key => !kekOpensKey(key, state.kek, _sodium));\n",
        "    });\n",
        ("tests/test_web_sender.py::test_the_safety_file_asks_for_the_password_of_its_day",),
        "package 3.2: the import never asks for the password the file's keys are sealed under",
    ),
    Mutant(
        "PS18", "open", "web/static/js/app.js",
        "        if (!copy || (webSignedByMe(copy) && !waits(copy.parent_ref))) continue;\n",
        "        if (!copy) continue;\n",
        ("tests/test_web_sender.py::test_my_delete_that_arrived_before_i_might_only_read_has_ended",),
        "package 3.2: a delete that arrived waits for good once its author may only read",
    ),
    Mutant(
        "PS19", "open", "web/static/js/app.js",
        "write_policy } = taken || copy;\n",
        "write_policy } = copy;\n",
        ("tests/test_web_sender.py::test_my_delete_goes_above_a_copy_the_log_refuses_with_the_text_from_before_it",),
        "package 3.2: my delete signs what a reader wrote into the item: it comes back from the trash as mine",
    ),
    Mutant(
        "PS20", "revert", "web/static/js/app.js",
        "        if (older.length) await exportWebDirtyObjects(older);\n",
        "",
        ("tests/test_web_sender.py::test_a_text_older_than_the_one_typed_since_goes_into_a_file",),
        "package 3.2: work set aside at a password change is dropped when the same item was typed in since",
    ),
    Mutant(
        "PS21", "open", "web/static/js/app.js",
        "filter(([, hash]) => hash !== carries.payload_hash);\n",
        "filter(([, hash]) => hash !== row.payload_hash);\n",
        ("tests/test_web_sender.py::test_a_delete_uses_no_number_twice_with_other_bytes",),
        "package 3.2: a delete goes out twice with one number and two contents",
    ),
    Mutant(
        "PS22", "open", "web/static/js/app.js",
        "(state.outbox?.[e.id] ? nodeMap[state.rootNodeId] : null);\n",
        "null;\n",
        ("tests/test_web_sender.py::test_what_i_typed_is_in_the_tree_when_its_folder_was_deleted",),
        "package 3.2: what waits here in a folder that was deleted is nowhere in the tree",
    ),
    Mutant(
        "PS23", "revert", "web/static/js/app.js",
        "        if (outbox[id]) throw new Error(t('entry.changed_meanwhile'));\n",
        "",
        ("tests/test_web_two_windows_same_item.py::test_an_item_the_other_window_typed_on_is_not_deleted_unseen",),
        "package 3.2: an item another window typed on is said to be deleted while it waits",
    ),
    Mutant(
        "PS24", "open", "web/static/js/app.js",
        "    const to = area ? next : webPrivateKeyNow(row, webAreaOfKey(next, pass) ? dekId : next, pass);\n",
        "    const to = area || !webAreaOfKey(next, pass) ? next : dekId;\n",
        ("tests/test_web_sender.py::test_a_private_text_goes_under_the_key_of_the_folder_it_is_in_now",),
        "package 3.2: a private text goes out under the key of the folder it was moved out of",
    ),
    Mutant(
        "PS25", "open", "web/static/js/app.js",
        "    const to = area ? next : webPrivateKeyNow(row, webAreaOfKey(next, pass) ? dekId : next, pass);\n",
        "    const to = area ? next : webPrivateKeyNow(row, next, pass);\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py::test_a_change_goes_only_where_the_same_people_read",),
        "package 3.2: an item with a key of its own is sealed with a shared folder's key an archive names after it",
    ),
    Mutant(
        "PS26", "revert", "web/static/js/app.js",
        "    if ([row.id, above].includes(madeFor) || isAnItems(dekId) ||\n",
        "    if ([row.id, above].includes(madeFor) ||\n",
        ("tests/test_r13_web_rebase_over_rekey_rules.py::test_a_change_goes_only_where_the_same_people_read",),
        "package 3.2: an item with a key of its own loses it when it is typed in",
    ),
    Mutant(
        "PS27", "revert", "web/static/js/app.js",
        "        while (above && isAnItems(to)) {\n",
        "        while (false) {\n",
        ("tests/test_web_sender.py::test_a_private_text_goes_under_the_key_of_the_folder_it_is_in_now",),
        "package 3.2: a text is sealed with the key of an item (tier 2) that lies in the same folder",
    ),
    Mutant(
        "PS28", "revert", "web/static/js/app.js",
        "    if ([row.id, above].includes(madeFor) || isAnItems(dekId) ||\n",
        "    if (isAnItems(dekId) ||\n",
        ("tests/test_web_sender.py::test_a_folder_named_under_its_own_key_keeps_it",),
        "package 3.2: a personal folder renamed with no network is one no more",
    ),
    Mutant(
        "BW1", "revert", "web/static/css/app.css",
        ".screen {\n    display: none;\n    height: 100%;\n",
        ".screen {\n    display: none;\n    height: 100vh;\n",
        ("tests/test_web_bar_in_the_window.py",),
        "the screen takes the whole window: the bar about unsent changes lies below it, unseen",
    ),
    Mutant(
        "BW2", "revert", "web/static/js/app.js",
        "    document.querySelectorAll('.sync-conflict-banner').forEach(bar => bar.remove());\n",
        "",
        ("tests/test_web_bar_in_the_window.py", "tests/test_web_set_aside_records_272.py"),
        "after a lock the bars of the session, and the password field of one, stay on the sign-in screen",
    ),
    Mutant(
        'WB132', 'open', 'web/static/js/app.js',
        '            if (!err?.teamLogRefused && !err?.folderKeyFromFuture) throw err;\n',
        '            if (!err?.folderKeyFromFuture) throw err;\n',
        (f"{APART_R2_RULES}::test_keep_leaves_a_queued_folder_walks_the_tree_taken_and_survives_an_unknown_key",),
        'web-p7 review 2 RY17: a key the page cannot tell throws out of Keep',
    ),
    Mutant(
        'WB133', 'open', 'web/static/js/app.js',
        '    for (let cur = local.parent_ref; cur && !seen.has(cur) && seen.size < 64; cur = state.syncObjects?.[cur]?.parent_ref) {\n',
        '    for (let cur = local.parent_ref; cur && !seen.has(cur) && seen.size < 64; cur = (state.refusedCopies?.[cur]?.copy || state.syncObjects?.[cur])?.parent_ref) {\n',
        (f"{APART_R2_RULES}::test_keep_leaves_a_queued_folder_walks_the_tree_taken_and_survives_an_unknown_key",),
        "web-p7 review 2 RY15: Keep walks the refused copy's tree and puts back a folder of the forged tree",
    ),
    Mutant(
        'WB134', 'revert', 'web/static/js/app.js',
        '    for (let pass = 0; pass <= judgedCopies; pass++) {\n',
        '    for (let pass = 0; pass < 2; pass++) {\n',
        (f"{WEB_DEEP_CHAIN}::test_the_online_edit_below_a_chain_of_64_refused_folders_ends_saved_in_fin",),
        "web-p7 review 4 B1: the pull's re-judging stops early and takes what it did not judge: the edit goes out under Ops's key",
    ),
    Mutant(
        'PQ1', 'revert', 'mobile/lib/services/sync_service.dart',
        '      await noteConflictsBelowRefused(db, [\n',
        '      if (false) await noteConflictsBelowRefused(db, [\n',
        (PHONE_KEEP,),
        "web-p7 review 2 B1: the phone's push conflict below a refused folder is never named: stuck (getSyncConflicts empty)",
    ),
    Mutant(
        'PQ2', 'revert', 'mobile/lib/services/sync_service.dart',
        '        refusedHeld[pullObj.id] = [pullObj.version, pullObj.payloadHash];\n',
        '',
        (PHONE_KEEP,),
        'web-p7 review 2 B1: the phone keeps no refused copy: nothing is below a refused folder, stuck',
    ),
    Mutant(
        'PQ3', 'open', 'mobile/lib/services/below_refused.dart',
        "        pending: (row['version'] as int) <= copy.version,\n",
        '        pending: true,\n',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a folder already sent above the refused copy is put back again over that stale copy',
    ),
    Mutant(
        'PQ4', 'open', 'mobile/lib/services/below_refused.dart',
        "    folder = row['parent_ref'] as String?;\n  }\n  return out.reversed.toList();\n",
        '    folder = null;\n  }\n  return out.reversed.toList();\n',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a change two levels below the refused folder is never named (stuck)',
    ),
    Mutant(
        'PQ5', 'open', 'mobile/lib/services/below_refused.dart',
        "    if (!const {'node', 'entry'}.contains(row['object_type'])) continue;\n",
        '',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a key or envelope is named a conflict Keep cannot act on',
    ),
    Mutant(
        'PQ6', 'open', 'mobile/lib/services/below_refused.dart',
        '  if (note is! Map || !await _queued(db, id)) return null;\n',
        '  if (note is! Map) return null;\n',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a change sent or dropped stays named a conflict',
    ),
    Mutant(
        'PQ7', 'revert', 'mobile/lib/services/database_service.dart',
        '      ...await belowRefusedConflictRows(db),\n',
        '',
        (PHONE_KEEP,),
        'web-p7 review 2 B1: getSyncConflicts names no change below a refused folder (stuck)',
    ),
    Mutant(
        'PQ8', 'revert', 'mobile/lib/services/sync_service.dart',
        "        if (conflict.containsKey('below_refused_folder')) continue;\n",
        '',
        (PHONE_USUAL_ORDER,),
        'web-p7 review 2 B1: the state hash counts a named conflict that holds no server copy: STATE MISMATCH at the next pull',
    ),
    Mutant(
        'PQ9', 'open', 'mobile/lib/services/below_refused.dart',
        '  copies.removeWhere((id, _) => taken.contains(id));\n',
        '',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a folder a later pull took still counts as refused (Keep would put it back over a stale copy)',
    ),
    Mutant(
        'PQ10', 'open', 'mobile/lib/services/below_refused.dart',
        '  final copies = fullResync\n      ? <String, dynamic>{}\n      : await _read(txn, refusedCopiesSetting);\n',
        '  final copies = await _read(txn, refusedCopiesSetting);\n',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a full resync keeps the refused copies of the state it replaced',
    ),
    Mutant(
        "PQ11", 'revert', 'mobile/lib/services/vault_service.dart',
        "      await _db.buildOnNamedCopy(objectId, own);\n",
        "",
        (f"{PHONE_KEEP}[False]",),
        "web-p7 review 2 B1: Keep does not build the edit on Carol's refused copy: it conflicts on every push (stuck)",
    ),
    Mutant(
        'PQ12', 'revert', 'mobile/lib/services/vault_service.dart',
        '    await _db.requeueBehind(objectId);\n',
        '',
        (PHONE_KEEP,),
        'web-p7 review 2 B1: the change goes out before the folder put back above it and conflicts again',
    ),
    Mutant(
        'PQ13', 'open', 'mobile/lib/services/vault_service.dart',
        "      if (row['base_version'] == null) {\n        await _db.dropNewBelowRefused(objectId);\n",
        "      if (true) {\n        await _db.dropNewBelowRefused(objectId);\n",
        (f"{PHONE_BELOW_REFUSED}::test_use_server_takes_no_refused_copy_and_drops_the_change",),
        "web-p7 review 2 B1: Use the server's version deletes this phone's copy of an edited item (data loss)",
    ),
    Mutant(
        'PQ14', 'open', 'mobile/lib/services/below_refused.dart',
        '    if (shadow.isNotEmpty) continue;\n',
        '',
        (PHONE_BELOW_REFUSED_RULES,),
        'web-p7 review 2 B1: a conflict with a server copy held aside is listed twice',
    ),
    Mutant(
        "PQ15", 'revert', 'mobile/lib/services/vault_service.dart',
        "      kept = await _keepOverServerCopy(objectId, serverVersion);\n",
        "",
        (f"{PHONE_R3}::test_an_honest_edit_below_a_folder_refused_in_place_is_a_conflict_either_way[mine]",),
        'web-p7 review 2 B1: Keep below a refused folder ignores the server copy held aside: the edit conflicts again',
    ),
    Mutant(
        'PQ16', 'revert', 'mobile/lib/services/sync_service.dart',
        '      conflicts: [...conflicts, ...belowRefused],\n',
        '      conflicts: conflicts,\n',
        (PHONE_KEEP,),
        "web-p7 review 2 B1: the app's conflict dialog is never shown for a change below a refused folder (stuck)",
    ),
    Mutant(
        "PQ17", 'revert', 'mobile/lib/services/sync_service.dart',
        "            kept[row['id']] ?? await countedState(db, row);\n",
        "            stateObject(row);\n",
        (PHONE_USUAL_ORDER, f"{PHONE_STATE_HASH}::test_a_pull_after_an_edit_at_the_same_seq_passes"),
        'web-p7 review 3 B2: a queued edit counts with its new payload: STATE MISMATCH at every pull at the same seq (stuck)',
    ),
    Mutant(
        'PQ18', 'revert', 'mobile/lib/services/sync_service.dart',
        "              'payload_hash':\n                  object['state_payload_hash'] as String? ??\n",
        "              'payload_hash':\n",
        (PHONE_USUAL_ORDER,),
        "web-p7 review 3 B2: the base's hash is not counted as is (the queued payload is hashed): STATE MISMATCH",
    ),
    Mutant(
        'PQ19', 'revert', 'mobile/lib/services/below_refused.dart',
        "    if (row['base_version'] != on[0] || row['base_hash'] != on[1]) continue;\n",
        '',
        (f"{PHONE_STATE_HASH}::test_keep_then_a_push_refused_at_the_same_seq_then_the_pull_passes",),
        'web-p7 review 3 B2: what was counted before a Keep stands after the row was sent and edited again: STATE MISMATCH',
    ),
    Mutant(
        "PQ20", 'revert', 'mobile/lib/services/sync_service.dart',
        "      final kept = await statesBeforeKeep(db);\n      for (final row in await _db.getAllObjects()) {\n",
        "      final kept = <String, Map<String, dynamic>>{};\n      for (final row in await _db.getAllObjects()) {\n",
        (f"{PHONE_STATE_HASH}::test_keep_then_a_push_refused_at_the_same_seq_then_the_pull_passes",),
        'web-p7 review 3 B2: a Keep built on refused copies counts as those copies: STATE MISMATCH after a push refused again',
    ),
    Mutant(
        'PQ21', 'revert', 'mobile/lib/services/below_refused.dart',
        '  if (above.isEmpty && own == null) return null;\n',
        '  if (!above.any((f) => f.pending) && own == null) return null;\n',
        (f"{PHONE_R3}::test_two_changes_below_the_forged_move_and_one_keep_end_saved[only_sub]",),
        'web-p7 review 3 B1: the second Keep below a folder the first one put back leaves the refused path (stuck)',
    ),
    Mutant(
        "PQ22", 'revert', 'mobile/lib/services/vault_service.dart',
        "      (await _db.getSyncConflict(objectId))?['server_version'] ==\n          serverVersion &&\n",
        "",
        (f"{PHONE_R3}::test_a_keep_never_rebases_on_a_server_copy_it_holds_no_hash_of",),
        "web-p7 review 3 B1: Keep about a server version that is not here builds on another one: the user chose about that one",
    ),
    Mutant(
        'PQ23', 'revert', 'mobile/lib/services/below_refused.dart',
        "    if ((await _refusedAbove(txn, id)).isEmpty &&\n        await refusedCopyOf(txn, id) == null) {\n",
        "    if ((await _refusedAbove(txn, id)).isEmpty) {\n",
        (f"{PHONE_R3}::test_an_item_forged_in_place_is_a_conflict_keep_ends_saved",),
        'web-p7 review 3 B3: a push conflict over a copy of its own the pulls refused is not noted (stuck)',
    ),
    Mutant(
        # Review 7: PQ24's line (_ownRefusedPending, which only fed the
        # KeepMineRequired of 'Use the server's version') is gone with it.
        'PQ24', 'revert', 'mobile/lib/services/sync_service.dart',
        '    if (held != null) return held;\n',
        '',
        (f"{PHONE_DROP}::test_the_full_resync_keeps_no_refused_change_queued",),
        "web-p7 review 7 B1: the full resync keeps a folder Keep put back queued (refused for good), or loses the item",
    ),
    Mutant(
        'PQ25', 'revert', 'mobile/lib/services/vault_service.dart',
        '    final held = await _db.getSyncConflict(objectId) == null\n        ? await belowRefusedConflict(db, objectId)\n        : null;\n',
        '    final held = await belowRefusedConflict(db, objectId);\n',
        (f"{PHONE_R3}::test_an_honest_edit_below_a_folder_refused_in_place_is_a_conflict_either_way[server]",),
        "web-p7 review 3 B4: Use the server's version refuses an honest copy held aside; Keep overwrites it",
    ),
    Mutant(
        'PQ26', 'revert', 'mobile/lib/services/team_log_client.dart',
        '  for (var pass = 0; pass <= judgedAll.length; pass++) {\n    final after = {\n',
        '  for (var pass = 0; pass < 1; pass++) {\n    final after = {\n',
        (f"{PHONE_R3}::test_carols_x_is_not_taken_when_the_phone_deleted_x",
         f"{PHONE_R3}::test_an_honest_item_pulled_with_the_forged_move_is_taken"),
        "web-p7 review 3 B4: the pull judges in the tree after it, refused copies in: Carol's x is held aside, an honest edit refused",
    ),
    Mutant(
        'PQ27', 'open', 'mobile/lib/services/team_log_client.dart',
        '    for (final id in top.isEmpty ? fresh.keys : top) {\n',
        '    for (final id in fresh.keys) {\n',
        (f"{PHONE_R3}::test_an_honest_item_pulled_with_the_forged_move_is_taken",),
        'web-p7 review 3 B4: what is below a refused folder this phone held is refused with it: an honest edit is lost here',
    ),
    Mutant(
        'PQ28', 'open', 'mobile/lib/services/vault_service.dart',
        '    await _assertTeamLogAllows(\n      id: id,\n      objectType: type,\n      parentRef: parentRef,\n',
        '    if (false) await _assertTeamLogAllows(\n      id: id,\n      objectType: type,\n      parentRef: parentRef,\n',
        (f"{PHONE_R3}::test_keep_refused_by_the_write_rule_queues_nothing_and_names_no_keep",),
        'web-p7 review 3 B5 (review MA1): Keep re-signs a folder the log does not let this account write',
    ),
    Mutant(
        # Review 7 B1: PQ29's and PQ30's lines (KeepMineRequired) are gone.
        'PQ29', 'revert', 'mobile/lib/services/sync_service.dart',
        "    if (row == null || row['queued'] != 1) return row;\n",
        '    return row;\n',
        (f"{PHONE_DROP}::test_the_full_resync_keeps_no_refused_change_queued",),
        "web-p7 review 7 B1: the full resync keeps a refused change queued: the same conflict on every Sync for good",
    ),
    Mutant(
        'PQ30', 'revert', 'mobile/lib/services/vault_service.dart',
        '      return _dropBelowRefused(objectId);\n',
        '      return false;\n',
        (f"{PHONE_STATE_HASH}::test_keep_then_a_push_refused_at_the_same_seq_then_the_pull_passes", PHONE_DROP),
        "web-p7 review 7 B1, B3: Use the server's version of a change below a refused copy is never resolved (stuck for good)",
    ),
    Mutant(
        'PQ31', 'revert', 'mobile/lib/services/team_log_client.dart',
        '  for (var pass = 0; pass <= judgedAll.length; pass++) {\n    final after = {\n',
        '  for (var pass = 0; pass < 2; pass++) {\n    final after = {\n',
        (PHONE_DEEP_CHAIN,),
        "web-p7 review 4 B1: the phone's pull stops re-judging early and applies a forged move it did not judge (x gone, a new item dropped)",
    ),
    Mutant(
        "PQ33", 'revert', 'mobile/lib/services/sync_service.dart',
        "    'is_deleted': from?['is_deleted'] ?? 0,\n",
        "    'is_deleted': row['is_deleted'],\n",
        (f"{PHONE_DELETE_R4}::test_a_delete_the_server_refuses_at_the_same_seq_then_the_pull_passes",),
        'web-p7 review 4 B3 (AH5): a queued delete of a confirmed row counts as deleted: STATE MISMATCH after a refused push',
    ),
    # web-p7 review 7 B1, B3: the phone drops a change below a refused copy.
    Mutant(
        'PQ34', 'revert', 'mobile/lib/services/vault_service.dart',
        '    final targets = [...await foldersPutBackAbove(db, objectId), objectId];\n',
        '    final targets = [objectId];\n',
        (f"{PHONE_DROP}::test_use_server_of_the_change_first_drops_the_folder_put_back_too",),
        "web-p7 review 7 B1: the folder Keep put back stays queued after the drop, refused on every push for good",
    ),
    Mutant(
        'PQ35', 'revert', 'mobile/lib/services/database_service.dart',
        '      if (queued) await keepQueuedBase(txn, id);\n',
        '',
        (f"{PHONE_DROP}::test_use_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B1: no copy held for an edit: the drop loses the item on this phone (x2 gone)",
    ),
    Mutant(
        "PQ36", 'revert', 'mobile/lib/services/database_service.dart',
        "      if (await _queued(txn, id)) await _queueBehind(txn, id);\n",
        "      await _dropWrite(txn, id);\n      await _queueBehind(txn, id);\n",
        (f"{PHONE_DROP}::test_use_server_drops_the_change_and_ends_synced[keep_then_server-x2_forged]",),
        "web-p7 review 7 B1: Keep's requeue forgets the copy the change was made on: the drop loses the item",
    ),
    Mutant(
        'PQ37', 'revert', 'mobile/lib/services/vault_service.dart',
        '    lastDropExport = await export([\n',
        '    lastDropExport = null;\n    if (false) await export([\n',
        (PHONE_DROP,),
        "web-p7 review 7 B1: the dropped change is not exported (the user's data lost)",
    ),
    Mutant(
        'PQ41', 'revert', 'mobile/lib/services/vault_service.dart',
        "    if (current?['queued'] != 1 &&\n        await _db.getSyncConflict(objectId) == null) {\n",
        '    if (false) {\n',
        (f"{PHONE_DROP}::test_use_server_of_the_change_first_drops_the_folder_put_back_too",),
        "web-p7 review 7 B1: a conflict the dialog listed and the drop above resolved counts as not resolved: the app sends the user to a full resync",
    ),
    Mutant(
        'PQ38', 'revert', 'mobile/lib/services/vault_service.dart',
        '    if (export == null || targets.any((id) => held[id] == null)) return false;\n',
        '    if (export == null) return false;\n',
        (f"{PHONE_DROP}::test_a_change_with_no_copy_held",),
        "web-p7 review 7 B1: a change with no copy held (an older Sezam's queue) is dropped as it is: STATE MISMATCH on every later pull, or a folder deleted",
    ),
    Mutant(
        'PQ39', 'revert', 'mobile/lib/services/sync_service.dart',
        "    if (row['base_version'] == null || row['object_type'] == 'entry') {\n      return null;\n    }\n    return {\n",
        "    if (row['base_version'] == null || row['object_type'] == 'entry') {\n      return row;\n    }\n    return {\n",
        (f"{PHONE_DROP}::test_a_change_with_no_copy_held",),
        "web-p7 review 7 B1: the full resync keeps an item edit with no copy held queued: the same conflict for good",
    ),
    Mutant(
        'PQ40', 'revert', 'mobile/lib/services/sync_service.dart',
        "    return {\n      for (final MapEntry(:key, :value) in row.entries)\n        if (key != 'queued') key: value,\n    };\n  }\n",
        "    return row;\n  }\n",
        (f"{PHONE_DROP}::test_a_change_with_no_copy_held",),
        "web-p7 review 7 B1: the full resync keeps a folder put back with no copy held queued: refused on every push for good",
    ),
    # R1 on the phone (plan 3.7 / WP10, review C11): its append-only key store.
    Mutant(
        "KP1", "revert", "mobile/lib/services/sync_service.dart",
        "    // R1 (review C11): every key this pull's rows open is kept now; a later\n"
        "    // pull or full resync may take the row that opens it.\n    await _vault.keepAllOpenable();\n",
        "",
        (PHONE_KEY_STORE,),
        "C11: a pull keeps nothing it opens; the next full resync without the row loses the key (x1)",
    ),
    Mutant(
        "KP2", "revert", "mobile/lib/services/sync_service.dart",
        "    // R1 (review C11): what the mirror opens is kept before the server's\n"
        "    // rows replace it.\n    await _vault.keepAllOpenable();\n",
        "",
        (PHONE_KEY_STORE,),
        "C11: a phone whose store is not complete yet (just upgraded) loses at its full resync what the "
        "server no longer serves",
    ),
    Mutant(
        "KP3", "revert", "mobile/lib/services/sync_service.dart",
        "      alsoInTransaction: (txn) =>\n"
        "          rewrapKeyStore(txn, crypto: _crypto, oldKek: oldKek, newKek: newKek),\n",
        "",
        (PHONE_KEY_STORE,),
        "D2: a password change leaves the kept keys under the old KEK: the old password opens them, the new "
        "one does not",
    ),
    Mutant(
        "KP4", "revert", "mobile/lib/services/vault_service.dart",
        "    await _openFromKeyStore(load);\n",
        "",
        (PHONE_KEY_STORE, PHONE_KEY_STORE_RULES),
        "C11: the key map never falls back to the store; a full resync still loses the key (x1)",
    ),
    Mutant(
        "KP5", "open", "mobile/lib/services/vault_service.dart",
        "              'may_use':\n"
        "                  load.trusted && TeamLog.mayHoldKey(team!, _userId!, dekId),\n",
        "              'may_use': true,\n",
        (PHONE_KEY_STORE,),
        "D3: a kept key opens after the log stopped letting this account hold it (access withdrawn, removed)",
    ),
    Mutant(
        "KP6", "open", "mobile/lib/services/key_store.dart",
        "  CREATE TRIGGER IF NOT EXISTS key_store_no_delete BEFORE DELETE ON key_store\n    BEGIN",
        "  CREATE TRIGGER IF NOT EXISTS key_store_no_delete BEFORE DELETE ON key_store\n    WHEN 0 BEGIN",
        (PHONE_KEY_STORE_RULES,),
        "Append-only: a kept key can be deleted",
    ),
    Mutant(
        "KP7", "open", "mobile/lib/services/key_store.dart",
        "      OR (NEW.conflict_of IS NULL\n          AND EXISTS (SELECT 1 FROM key_store WHERE id = NEW.id))\n",
        "",
        (PHONE_KEY_STORE_RULES,),
        "Review C4: a second first row under a held id (INSERT OR REPLACE with another MAC) is taken",
    ),
    Mutant(
        "KP8", "revert", "mobile/lib/services/key_store.dart",
        "    'state': oldMatches ? 'quarantined' : 'held',\n",
        "    'state': 'held',\n",
        (PHONE_KEY_STORE_RULES,),
        "Review C7: a second key under an id whose kept row matches the log is held, not quarantined",
    ),
    Mutant(
        "KP9", "open", "mobile/lib/services/key_store.dart",
        "      if (heldKeyUse(keptEntry(row), named, user)['use'] == 'open') row,\n",
        "      if (heldKeyUse(keptEntry(row), named, user)['use'] != 'quarantined') row,\n",
        (PHONE_KEY_STORE_RULES,),
        "INV-9: an inert row (a fork's binding, a key the log no longer gives) opens",
    ),
    Mutant(
        "KP10", "open", "mobile/lib/services/key_store.dart",
        "          AND NOT EXISTS (SELECT 1 FROM key_store_rewrap))\n",
        "          AND 0)\n",
        (PHONE_KEY_STORE_RULES,),
        "Append-only: a kept key's wrap changes outside a re-wrap",
    ),
    # Review 1 of the phone package (B1): the guards of the store's use and keep.
    Mutant(
        "KP11", "revert", "mobile/lib/services/vault_service.dart",
        "    if (load.refused) return;\n",
        "",
        (PHONE_KEY_STORE_GUARDS,),
        "INV-7: under a refused log the store opens an unbound row of a team key (an own-KEK copy, review C5a) "
        "the refused log's key list cannot name (its mirror rows lost, the copy damaged)",
    ),
    Mutant(
        "KP12", "open", "mobile/lib/services/vault_service.dart",
        "      if (_deks.containsKey(dekId) || load.contested.contains(dekId)) {\n",
        "      if (_deks.containsKey(dekId)) {\n",
        (PHONE_KEY_STORE_GUARDS,),
        "Review 9 Q3: a contested key (an own-KEK row holds another key than the envelope) is taken from the store",
    ),
    Mutant(
        "KP13", "open", "mobile/lib/services/vault_service.dart",
        "    final binding =\n"
        "        record != null &&\n"
        "            (source == 'kek' || source == 'created') &&\n"
        "            record.author != user\n"
        "        ? null\n"
        "        : record;\n",
        "    final binding = record;\n",
        (PHONE_KEY_STORE_GUARDS,),
        "Review C5a: an own-KEK copy of another author's key is kept under that author's record and opens as theirs",
    ),
    Mutant(
        "KP14", "revert", "mobile/lib/services/vault_service.dart",
        "            } else {\n"
        "              // The log's envelope gives the same key: kept bound to the\n"
        "              // log's record, not as an own key of another author (C5a).\n"
        "              load.openedBy[dekId] = 'envelope';\n"
        "            }\n",
        "            }\n",
        (PHONE_KEY_STORE_GUARDS,),
        "A key both an own-KEK row and the envelope open is kept as kek (unbound, inert for another author's key): "
        "lost once the server loses both (x1)",
    ),
    Mutant(
        "KP15", "revert", "mobile/lib/services/auth_service.dart",
        "              (await _sync.unreadableOwnDeks(kek, userObjectId)).isNotEmpty) ||\n"
        "          ((previousPassword != null ||\n"
        "                  (continuityKek != null &&\n"
        "                      !_bytesEqual(continuityKek, kek))) &&\n"
        "              await _sync.keptKeysBehind(kek))) {\n",
        "              (await _sync.unreadableOwnDeks(kek, userObjectId)).isNotEmpty)) {\n",
        (PHONE_KEY_STORE_TAKEOVER + "[locked]",),
        "D2: a locked takeover of a password changed elsewhere, on a phone without an own key row, leaves the "
        "kept keys under the old KEK",
    ),
    Mutant(
        "KP16", "open", "mobile/lib/services/database_service.dart",
        "        if (oldVersion != 10 || newVersion != 11) {\n",
        "        if (newVersion != 11) {\n",
        ("tests/test_r13_phone_schema_refused.py",),
        "R11 part 3: a vault of any older version is upgraded to the key store's, not refused",
    ),
    # Review 2 of the phone package (B1): every KEK move takes the store along.
    Mutant(
        "KP17", "revert", "mobile/lib/services/auth_service.dart",
        "      if (_bytesEqual(currentKek, backupKek)) return;\n",
        "      if ((await _sync.unreadableOwnDeks(backupKek, localUserId)).isEmpty) return;\n",
        (PHONE_KEY_STORE_KEK_MOVE + "[import]",),
        "D2: a .sezam-key import with another KEK, on a phone without an own key row, leaves the kept keys "
        "under the old KEK; the next keep quarantines the keys it holds (x1 once the envelope is lost)",
    ),
    Mutant(
        "KP18", "revert", "mobile/lib/services/auth_service.dart",
        "          ((previousPassword != null ||\n"
        "                  (continuityKek != null &&\n"
        "                      !_bytesEqual(continuityKek, kek))) &&\n"
        "              await _sync.keptKeysBehind(kek))) {\n",
        "          (await _sync.keptKeysBehind(kek))) {\n",
        (PHONE_KEY_STORE_KEK_MOVE + "[behind]",),
        "Lockout: a store under a KEK no password derives makes a plain unlock ask for a previous password "
        "that cannot open the local keypair",
    ),
    # R13 d14-tl (TeamLogMachine, deep run on 8ae294a): the admin's records
    # lost by a restore, the role handed to a member over the restored log;
    # that member's device follows without them while it holds the role.
    Mutant(
        "HR1", "revert", "core/src/teamlog/fork.rs",
        "                || (handed_away.contains(field(&rec.body, \"author\"))\n"
        "                    && field(&rec.body, \"type\") != \"member.keys\")\n",
        "",
        CORE_VECTORS,
        "d14-tl: the member the admin handed the role to over a restored log waits for the admin's lost "
        "records, which the admin (no admin there) never makes again: the team locked (x1)",
        py=("tests/test_r13_fork_role_handed_after_restore.py",),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "HR2", "open", "core/src/teamlog/fork.rs",
        "        .filter(|r| admin_here && role_record(&r.body))\n",
        "        .filter(|r| role_record(&r.body))\n",
        CORE_VECTORS,
        "R16-H1: any device follows a fork without the lost records of an author who handed the role "
        "away, also while another member holds it (a kept hand-over served in place of a removal)",
        py=("tests/test_r13_fork_role_handed_after_restore.py",),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "HR3", "open", "core/src/teamlog/fork.rs",
        "                || (handed_away.contains(field(&rec.body, \"author\"))\n"
        "                    && field(&rec.body, \"type\") != \"member.keys\")\n",
        "                || handed_away.contains(field(&rec.body, \"author\"))\n",
        CORE_VECTORS,
        "d14-tl: the identity rotation of the author who handed the role away, which it makes again as a "
        "member, is dropped too (the device keeps that author's old keys)",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "HR4", "open", "core/src/teamlog/fork.rs",
        "            .find(|r| {\n"
        "                matches!(field(&r.body, \"type\"), \"member.role\" | \"member.remove\")\n"
        "                    && data_field(&r.body, \"user_id\") == u\n"
        "            })\n"
        "            .is_some_and(|r| role_record(&r.body))\n",
        "            .find(|r| role_record(&r.body))\n"
        "            .is_some_and(|r| data_field(&r.body, \"user_id\") == u)\n",
        CORE_VECTORS,
        "review 1 of d14-tl: the last admin grant naming this account counts as the role at the head, "
        "also after a later demotion or removal (a member that is no admin follows without the lost records)",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",
            "tests/test_r13_fork_role_handed_after_restore.py"),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    # Review 2 of d14-tl: a removal alone (no demotion first) takes the role
    # at the head; the vector member_removed_without_demotion_after_the_role_was_handed_to_it.
    Mutant(
        "HR5", "open", "core/src/teamlog/fork.rs",
        "                matches!(field(&r.body, \"type\"), \"member.role\" | \"member.remove\")\n",
        "                matches!(field(&r.body, \"type\"), \"member.role\")\n",
        CORE_VECTORS,
        "review 2 of d14-tl: an admin removed without a demotion first still counts as the admin at the head "
        "and follows a fork without the lost records of an author who handed the role to it",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    # R13 d14-tlb: the page of an account whose other device handed the role
    # away: the server's 403 on its admin list failed every sync until the
    # next sign-in.
    Mutant(
        "HW1", "revert", "web/static/js/app.js",
        "            if (err.status === 403 && state.teamLog?.team && !webIsAdmin()) return;\n",
        "",
        ("tests/test_r13_web_role_handed_away_while_signed_in.py::"
         "test_the_page_syncs_after_another_device_handed_the_role_away",),
        "d14-tlb: every sync of the page fails on 'Admin required' once another device handed the role away",
    ),
    Mutant(
        "HW2", "open", "web/static/js/app.js",
        "            if (err.status === 403 && state.teamLog?.team && !webIsAdmin()) return;\n",
        "            if (err.status === 403 && state.teamLog?.team) return;\n",
        ("tests/test_r13_web_role_handed_away_while_signed_in.py::"
         "test_the_admin_list_refused_while_the_log_names_this_account_still_fails",),
        "INV-3: a server's 403 skips the admin's pin checks while the log names this account the admin",
    ),
    Mutant(
        "HW3", "open", "web/static/js/app.js",
        "            if (err.status === 403 && state.teamLog?.team && !webIsAdmin()) return;\n",
        "            if (err.status === 403 && !webIsAdmin()) return;\n",
        ("tests/test_r13_web_role_handed_away_while_signed_in.py::"
         "test_the_admin_list_refused_without_a_log_still_fails",),
        "INV-3: a server's 403 skips the lone admin's pin checks where no log names another admin",
    ),
    Mutant(
        "HW4", "open", "web/static/js/app.js",
        "            if (err.status === 403 && state.teamLog?.team && !webIsAdmin()) return;\n",
        "            if (state.teamLog?.team && !webIsAdmin()) return;\n",
        ("tests/test_r13_web_role_handed_away_while_signed_in.py::"
         "test_the_page_syncs_after_another_device_handed_the_role_away",),
        "INV-3: any refusal of the admin list (not only its 403) skips the pin checks once the log names "
        "another admin",
    ),
    # Review 1 of d14-tl: a member of a third account that pulled the lost
    # records of an author who never makes them again follows once its user
    # gave them up ('sezam team-log follow-server', with the head admin's
    # fingerprint compared out of band).
    Mutant(
        "FS1", "revert", "core/src/teamlog/fork.rs",
        "            if given_up.contains(&rec.hash) {\n                continue;\n            }\n",
        "",
        CORE_VECTORS,
        "review 1 of d14-tl: what the user gave up is not followed without: the third member waits for "
        "good (x1)",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",
            "tests/test_r13_fork_given_up_follow_server.py"),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "FS2", "open", "core/src/teamlog/fork.rs",
        "            if given_up.contains(&rec.hash) {\n",
        "            if !given_up.is_empty() {\n",
        CORE_VECTORS,
        "R16-H1: once anything was given up, every lost record of another account is followed without",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",
            "tests/test_r13_fork_given_up_follow_server.py::test_the_core_follows_only_with_the_records_named"),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "FS3", "open", "core/src/teamlog/fork.rs",
        "        if made.contains(rec.key.as_str()) || (on_held && own_rotation(&rec.body)) {\n",
        "        if made.contains(rec.key.as_str())\n"
        "            || (on_held && own_rotation(&rec.body))\n"
        "            || given_up.contains(&rec.hash)\n"
        "        {\n",
        CORE_VECTORS,
        "this account's own lost changes named as given up are dropped, not made again",
        py=("tests/test_r16_fork_following.py::test_the_python_core_gives_every_answer",),
        web=("tests/test_r16_fork_following.py::test_the_page_core_gives_every_answer",),
    ),
    Mutant(
        "FS4", "open", "src/sezam/vault/team_log_fork.py",
        "        if not any(same_fingerprint(fingerprint, fp) for fp in admins):\n",
        "        if False:\n",
        ("tests/test_r13_fork_given_up_follow_server.py::"
         "test_a_fingerprint_that_is_not_the_head_admins_gives_nothing_up",),
        "follow-server gives the lost records up without the head admin's fingerprint confirmed",
    ),
    Mutant(
        "FS5", "revert", "src/sezam/vault/team_log_fork.py",
        "            db.set_meta(FORK_WAIT_META, refusal)\n",
        "",
        ("tests/test_r13_fork_given_up_follow_server.py::"
         "test_the_third_member_takes_the_named_way_out_and_follows",
         "tests/test_r13_one_way_handover_after_restore.py"),
        "review 1 of d14-tl: the pending state names no wait and no way out",
    ),
    Mutant(
        "FS6", "revert", "src/sezam/vault/team_log_local.py",
        "        team_log_fork.wait_ended(self._db)  # a fork still refused names it again (follow_fork)\n",
        "",
        ("tests/test_r13_fork_given_up_follow_server.py::"
         "test_the_third_member_takes_the_named_way_out_and_follows",),
        "the pending state names a wait that ended (the device follows the server's log)",
    ),
    # Review 2 of d14-tl: the page of a member of a third account waiting for
    # lost records their author never makes again: its way out, as the
    # desktop's follow-server (Team trust, "Follow the server's team log").
    Mutant(
        "FW1", "revert", "web/static/js/app.js",
        "new Set([...ledger.givenUp, ...removals.moot, ...settled])",
        "new Set([...removals.moot, ...settled])",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "review 2 of d14-tl: what the page's user gave up is not passed to the core: the page still waits "
        "for good (x1)",
    ),
    Mutant(
        "FW2", "open", "web/static/js/app.js",
        "    if (!follow.admins.some(admin => admin.fingerprint === given)) {\n",
        "    if (false) {\n",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "the page gives the lost records up without the head admin's fingerprint (the author's will do)",
    ),
    Mutant(
        "FW3", "revert", "web/static/js/app.js",
        "    local ??= kept;\n",
        "",
        ("tests/test_r13_web_follow_server_after_restore.py", "tests/test_team_log_web_pull.py"),
        "review 2 and 3 of d14-tl: a session without its own copy (a refused pull dropped it, a reload) "
        "holds only the pin: it refuses 'differs' for good and has nothing to follow, restore or give up",
    ),
    Mutant(
        "FW4", "revert", "web/static/js/teamlog.js",
        "    given_up: [...givenUp].sort(),\n",
        "",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "review 2 of d14-tl: the page's forkSplit drops what the user gave up (the core never sees it)",
    ),
    Mutant(
        "FW5", "revert", "web/static/js/app.js",
        "        if (!split.refusal.includes('once its author makes that change again')) return { refusal: split.refusal };\n",
        "        return { refusal: split.refusal };\n",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "review 2 of d14-tl: the page's refusal names no way out and Team trust offers none",
    ),
    # Review 3 of d14-tl: a page closed before the restore holds no session
    # copy and saw no refusal; it follows on from the copy its sealed team
    # ledger keeps on every stored pull, as an open page.
    Mutant(
        "FW6", "revert", "web/static/js/app.js",
        "    if (moved) {\n",
        "    if (false) {\n",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "review 3 of d14-tl: the page keeps no copy on a stored pull: reopened after a restore it refuses "
        "'differs' for good, with no way out named (x1)",
    ),
    Mutant(
        "FW7", "open", "web/static/js/app.js",
        "    const kept = (await loadWebTeamLedger(_sodium)).keptCopies.find(copy => webCopyHoldsPin(copy, pin, _sodium));\n",
        "    const kept = (await loadWebTeamLedger(_sodium)).keptCopies[0];\n",
        ("tests/test_team_log_web_pull.py::test_a_kept_copy_that_does_not_hold_the_pin_is_not_used",),
        "review 3 of d14-tl: a kept copy that does not hold the checkpoint's pin is taken as the page's own",
    ),
    Mutant(
        "FW8", "revert", "web/static/js/app.js",
        "        ledger.keptCopies = holding ? [records, holding] : [records];\n",
        "        ledger.keptCopies = [records];\n",
        ("tests/test_r13_web_follow_server_after_restore.py",),
        "review 3 of d14-tl: a followed fork replaces the copy that holds the pin before the checkpoint "
        "moves: a second pull inside the same sync refuses 'differs' and the follow never completes",
    ),
    Mutant(
        "FW11", "open", "web/static/js/app.js",
        "    if (cut < 0) return copy;\n",
        "    return copy;\n",
        ("tests/test_team_log_web_pull.py::"
         "test_a_reloaded_page_puts_back_nothing_of_its_own_rotation_to_keys_it_does_not_hold",
         "tests/test_team_log_web_pull.py::"
         "test_an_open_page_puts_back_nothing_of_its_own_rotation_to_keys_it_does_not_hold"),
        "review 3 and 4 of d14-tl: a page puts back what the server lost past an identity rotation of its "
        "account whose key only another device holds (the account locked out)",
    ),
    # Review 4 of d14-tl: a page closed through a restore that only shortened
    # the log puts the lost records back from its kept copy, as an open page.
    Mutant(
        "FW12", "revert", "web/static/js/app.js",
        "    const own = local || kept;\n",
        "    const own = local;\n",
        ("tests/test_r13_web_follow_server_after_restore.py::"
         "test_a_page_closed_through_a_restore_that_only_shortened_the_log_puts_it_back",
         "tests/test_team_log_web_pull.py::test_a_reloaded_page_puts_back_from_its_kept_copy"),
        "review 4 of d14-tl: a reloaded page puts nothing back: it refuses 'went back' until a device "
        "holding the log syncs, for good if none does (x1)",
    ),
    Mutant(
        "FW13", "open", "web/static/js/app.js",
        "            !(held && body.data.signing_pk === held[0] && body.data.encryption_pk === held[1]);\n",
        "            true;\n",
        ("tests/test_team_log_web_pull.py::test_a_page_puts_back_its_own_rotation_to_keys_it_holds",),
        "review 4 of d14-tl: a rotation to the keys this browser holds is cut too: the server's log never "
        "names the keys the page signs with",
    ),
    Mutant(
        "FW14", "open", "web/static/js/app.js",
        "        if (seq < from) return false;\n",
        "",
        ("tests/test_team_log_web_pull.py::test_a_rotation_the_server_still_has_does_not_stop_the_put_back",),
        "review 4 of d14-tl: a rotation the server still has stops the put-back of what it lost after it",
    ),
    Mutant(
        "FW15", "open", "web/static/js/app.js",
        "        console.warn(`This browser's kept copy of the team log is not used: ${err.message}`);\n        return null;\n",
        "        throw err;\n",
        ("tests/test_team_log_web_pull.py::test_a_kept_copy_that_no_longer_replays_leaves_the_pin_alone",),
        "review 4 of d14-tl (X53): a kept copy that no longer replays fails the pull instead of leaving "
        "the pin alone",
    ),
    Mutant(
        "FW9", "open", "web/static/js/app.js",
        "        if (!split.refusal.includes('once its author makes that change again')) return { refusal: split.refusal };\n",
        "",
        ("tests/test_r13_web_follow_server_only_for_lost_changes.py",),
        "review 3 of d14-tl: any fork refusal names follow-server and Team trust offers it",
    ),
    Mutant(
        "FW10", "open", "web/static/js/app.js",
        "    if (!follow) throw new Error(t('team.follow_server_not_offered', { reason: refusal.message }));\n",
        "    if (!follow) return [];\n",
        ("tests/test_r13_web_follow_server_only_for_lost_changes.py",),
        "review 3 of d14-tl: follow-server on a refusal of another kind returns as if it followed",
    ),
    # Review 2 of d14-tl: the phone of a member of a third account waiting for
    # lost records their author never makes again: its way out (Settings,
    # "Nasledovať denník servera"), as the desktop's follow-server.
    Mutant(
        "FP1", "revert", "mobile/lib/services/team_log_client.dart",
        "givenUp: {...givenUp, ...removals.moot, ...settled},",
        "givenUp: {...removals.moot, ...settled},",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_follows_once_its_user_gives_the_lost_records_up",),
        "review 2 of d14-tl: what the phone's user gave up is not passed to the core: the phone still "
        "waits for good (x1)",
    ),
    Mutant(
        "FP2", "open", "mobile/lib/services/sync_service.dart",
        "      if (!plan.admins.any((admin) => admin.$2 == given)) {\n",
        "      if (false) {\n",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_follows_once_its_user_gives_the_lost_records_up",),
        "the phone gives the lost records up without the head admin's fingerprint (the author's will do)",
    ),
    Mutant(
        "FP3", "revert", "mobile/lib/services/sync_service.dart",
        "        givenUp: await _teamLogGivenUp(),\n",
        "",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_follows_once_its_user_gives_the_lost_records_up",),
        "review 2 of d14-tl: the phone's pull never reads what its user gave up",
    ),
    Mutant(
        "FP4", "revert", "mobile/lib/services/team_log.dart",
        "            'given_up': givenUp.toList()..sort(),\n",
        "",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_follows_once_its_user_gives_the_lost_records_up",),
        "review 2 of d14-tl: the phone's forkSplit drops what the user gave up (the core never sees it)",
    ),
    Mutant(
        "FP5", "revert", "mobile/lib/services/team_log_client.dart",
        "  if (refusal != null && refusal.contains(forkAuthorRemakes)) {\n",
        "  if (false) {\n",
        ("tests/test_r13_phone_follow_server_after_restore.py::test_the_phone_names_the_way_out",),
        "review 2 of d14-tl: the phone's refusal names no way out (only the author's remake, which never comes)",
    ),
    # R13 d14-sa: what is below a folder a pull or full resync takes to seal again.
    Mutant(
        "DS1", "revert", "src/sezam/vault/sync_resync.py",
        "            taken |= self._judged_again_below(objects, refused, taken)\n",
        "",
        ("tests/test_r13_d14_sa_item_below_a_resealed_folder.py",),
        "x1: an item below a folder the full resync takes stays refused; the device's own older copy is "
        "queued on the server's newer one (another device's change lost, or a conflict on every push)",
    ),
    Mutant(
        "DS2", "open", "src/sezam/vault/sync_resync.py",
        "        return {obj[\"id\"] for obj in revived} - again\n",
        "        return {obj[\"id\"] for obj in revived}\n",
        ("tests/test_r13_d14_sa_item_below_a_resealed_folder.py",),
        "INV-1: a copy below a folder taken to seal again is taken with it, unjudged: a removed member's "
        "write on a retired key replaces the admin's change and is sealed again as the admin's",
    ),
    # R13 d14-sa review 1: what a full resync keeps of this device below a
    # folder it refuses (B1), and the tree the copies below a folder taken to
    # seal again are judged in (B2).
    Mutant(
        "DS3", "revert", "src/sezam/vault/sync_resync.py",
        "            waits_for_its_folder = self._kept_below_a_refused_folder(kept_sent, server_copies)\n",
        "            waits_for_its_folder = set()\n",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py",),
        "x1: the own older copy kept below a refused folder is queued on the server's newer copy: a conflict "
        "on every push 'sezam push' never sends, or (pushed first) the other device's edit replaced",
    ),
    Mutant(
        "DS4", "open", "src/sezam/vault/sync_resync.py",
        "            and int(server_copies[obj_id].get(\"version\") or 0) >= version\n",
        "",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py",),
        "x1: an own newer copy over an older server copy below a refused folder waits instead of going back: "
        "the server keeps the copy on the retired key",
    ),
    Mutant(
        "DS5", "revert", "src/sezam/vault/sync_resync.py",
        "        again = self._unauthorized_writes(revived, accepted=accepted)\n",
        "        again = self._unauthorized_writes(revived)\n",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py",),
        "x1: what is below a folder taken to seal again is judged in the local tree, not the one the pass "
        "applies: a member's legitimate write refused, the admin's older copy queued on it",
    ),
    Mutant(
        "DS6", "branch", "src/sezam/vault/sync_writers.py",
        "                known[node_id] = {\"id\": node_id, \"object_type\": \"node\", \"parent_ref\": accepted[node_id]}\n"
        "                pending.append(accepted[node_id])\n",
        "                known[node_id] = {\"id\": node_id, \"object_type\": \"node\", \"parent_ref\": accepted[node_id]}\n",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py",),
        "x1: the walk stops at a folder of the batch: the team folder above is not found, a member's write "
        "below it refused",
    ),
    Mutant(
        "DS7", "revert", "src/sezam/vault/sync_resync.py",
        "            if obj.get(\"object_type\") == \"node\" and (obj[\"id\"] not in refused or obj[\"id\"] in taken)\n",
        "            if obj.get(\"object_type\") == \"node\" and obj[\"id\"] in taken\n",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py",),
        "x1 / INV-1: only the folders taken stand for the batch; a folder above it the same pass applies is "
        "walked from its stale local row (a different team folder than the next pull's)",
    ),
    # R13 d14-sa review 2: a copy held back only for its folder is never
    # superseded unseen; a folder the server went back on goes back up; a
    # change below a folder that stays refused sends this device's folder.
    Mutant(
        "DS8", "revert", "src/sezam/vault/rekey_trash.py",
        "    if object_id in (db.get_meta_json(BELOW_REFUSED_WRITES_META) or {}):\n"
        "        return False\n",
        "",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1 / data loss: a copy refused only for its folder (never judged) is superseded by R18-H3: the other device's newer edit replaced with no conflict naming it",
    ),
    Mutant(
        "DS9", "revert", "src/sezam/vault/sync_resync.py",
        "            waits_for_its_folder = self._kept_below_a_refused_folder(kept_sent, server_copies)\n",
        "            waits_for_its_folder = self._kept_below_a_refused_folder(kept_sent, server_copies)\n"
        "            self._db.set_meta_json(pending_states.RESYNC_LEFT_UNSENT_META, {**left_unsent, **{\n"
        "                i: [int(server_copies[i].get(\"version\") or 0), server_copies[i][\"payload_hash\"], v, row_payload_hash(\n"
        "                    *self._db.fetchone(f\"SELECT encrypted_meta, {'NULL' if t == 'nodes' else 'encrypted_data'} FROM {t} \"\n"
        "                                       \"WHERE id = ?\", (i,))), server_copies[i].get(\"parent_ref\") or \"\"]\n"
        "                for t in kept_sent for i, v in kept_sent[t].items() if i in waits_for_its_folder}})\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1 / data loss: the own copy kept below a refused folder is named as a row the resync left, the server's copy its base: an edit made on it replaces the other device's edit unseen",
    ),
    Mutant(
        "DS10", "open", "src/sezam/vault/sync_resync.py",
        "            if obj_id in below and obj_id in server_copies\n",
        "            if obj_id in server_copies\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: a copy refused on its own (a removed member's write above the own copy) makes the own copy wait for a copy no pull lets in; the server keeps the refused copy",
    ),
    Mutant(
        "DS11", "open", "src/sezam/vault/sync_resync.py",
        "            and int(server_copies[obj_id].get(\"version\") or 0) >= version\n",
        "            and int(server_copies[obj_id].get(\"version\") or 0) > version\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "the own copy the server holds unchanged below a refused folder is queued and sent again: a conflict over a copy that is the device's own",
    ),
    Mutant(
        "DS12", "revert", "src/sezam/vault/sync_push.py",
        "                    if supersede_refused_folder_above(self, obj[\"id\"]):  # d14-sa r2\n",
        "                    if False:\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: a change below a folder whose server copy stays refused conflicts on every push, nothing named ('sezam push' never sends it)",
    ),
    Mutant(
        "DS13", "open", "src/sezam/vault/rekey_trash.py",
        "\"SELECT 1 FROM nodes WHERE id = ? AND version <= ?\"",
        "\"SELECT 1 FROM nodes WHERE id = ? AND ? IS NOT NULL\"",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "a folder already sealed above the refused copy is sealed again over that stale copy: the change below sends the folder twice",
    ),
    Mutant(
        "DS14", "branch", "src/sezam/vault/rekey_trash.py",
        "    for _ in range(64):\n"
        "        if folder not in below:\n"
        "            break\n"
        "        folder = below[folder].get(\"parent_ref\")\n"
        "    return folder\n",
        "    return folder\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: the folder refused on its own two levels up is not found; the change below a folder held back below it conflicts on every push",
    ),
    Mutant(
        "DS15", "revert", "src/sezam/vault/sync_resync.py",
        "            went_back = resync_went_back.to_send_again(\n",
        "            went_back = {}\n"
        "            _ = resync_went_back.to_send_again(\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1 (review 1 V2): no device sends again a folder the restored server serves older and refused; what waits below it waits for good, the devices diverge silently",
    ),
    Mutant(
        "DS16", "open", "src/sezam/vault/resync_went_back.py",
        "        and (int(obj.get(\"version\") or 0) < confirmed[obj[\"id\"]]\n",
        "        and (True\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "data loss: a newer folder copy the log does not take yet (a key it does not name yet) is superseded by this device's older copy; once the log comes the change is gone",
    ),
    Mutant(
        "DS17", "revert", "src/sezam/vault/resync_went_back.py",
        "             or (obj[\"id\"] in on_its_own and refused_for_good(client, team, obj[\"id\"])))\n",
        "             or (obj[\"id\"] in on_its_own and False))\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: the folder above this device's own waiting copies, newer on the server than every device's (a removed member's write), is never sent again",
    ),
    Mutant(
        "DS18", "open", "src/sezam/vault/resync_went_back.py",
        "    return folder is not None and teamlog.may_write(team, folder, client._user_id)\n",
        "    return folder is not None\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "INV-1 / stuck: a member the log gives no write access sends a folder again; the server refuses it on every push",
    ),
    Mutant(
        "DS19", "open", "src/sezam/vault/resync_went_back.py",
        "            f\"SELECT n.id, n.version FROM nodes n WHERE NOT {outbox.queued('n')} AND NOT EXISTS \"\n",
        "            \"SELECT n.id, n.version FROM nodes n WHERE NOT EXISTS \"\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "rule (b): unsent work on a folder is sent by the full resync instead of staying in the saved copy",
    ),
    Mutant(
        "DS20", "open", "src/sezam/vault/resync_went_back.py",
        "        if obj[\"id\"] in unauthorized and obj[\"id\"] in confirmed\n",
        "        if obj[\"id\"] in confirmed\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py", "tests/test_r13_d14_sa_item_below_a_resealed_folder.py",),
        "x1: a folder the full resync applies (not refused) is sent again over the server's copy; the item below a folder taken to seal again is not the server's",
    ),
    Mutant(
        "DS21", "revert", "src/sezam/vault/resync_went_back.py",
        "max(version, confirmed[obj_id])",
        "confirmed[obj_id]",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "the folder sent again over a newer refused copy is sealed at or below it: refused as a conflict, left to R18-H3",
    ),
    Mutant(
        "DS22", "revert", "src/sezam/vault/resync_went_back.py",
        "        client._set_base(obj_id, version, server_copy.get(\"payload_hash\"))\n",
        "",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "the folder sent again builds on this device's version, not the server's copy: a conflict on its first push",
    ),
    Mutant(
        "DS23", "open", "src/sezam/vault/resync_went_back.py",
        "             or (obj[\"id\"] in on_its_own and refused_for_good(client, team, obj[\"id\"])))\n",
        "             or obj[\"id\"] in on_its_own)\n",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "x1 data loss (review 3 B1): the full resync sends this device's folder over a copy the withheld log takes later (another device's rename, a withheld grant's write); once the log comes it is gone everywhere, nothing named",
    ),
    Mutant(
        "DS24", "open", "src/sezam/vault/rekey_trash.py",
        "    if not chosen and not refused_for_good(client, client.team_state(), folder):\n",
        "    if not chosen and False:\n",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "x1 data loss (review 3 B1): a change below a folder the withheld log takes later sends this device's folder over it at push; the other device's rename (and its edit, by R18-H3 next) is gone, nothing named",
    ),
    Mutant(
        "DS25", "open", "src/sezam/vault/rekey_trash.py",
        "    if folder_id in (db.get_meta_json(UNKNOWN_KEY_WRITES_META) or {}):\n        return False\n",
        "",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "x1 data loss (review 3 B1): a folder copy on a key the withheld log names later counts as refused for good and is superseded",
    ),
    Mutant(
        "DS26", "open", "src/sezam/vault/rekey_trash.py",
        "    return client._signer_id(held) in removed\n",
        "    return True\n",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "x1 data loss (review 3 B1): a write a withheld grant allows (Carol, a member the log did not remove) counts as refused for good and is superseded",
    ),
    Mutant(
        "DS27", "revert", "src/sezam/vault/rekey_trash.py",
        "    return client._signer_id(held) in removed\n",
        "    return False\n",
        ("tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: a folder a removed member signed after the removal (above every device's copy) is never superseded; what waits below it waits for good",
    ),
    Mutant(
        "DS28", "open", "src/sezam/vault/rekey_trash.py",
        "{uid for uid, member in team.members.items() if not member.active}",
        "{uid for uid, member in team.members.items() if member.active}",
        ("tests/test_r13_d14_sa_r3_log_withheld.py", "tests/test_r13_d14_sa_r2_waits_end_synced.py",),
        "x1: an active member's write the withheld log allows is superseded, a removed member's waits for good",
    ),
    Mutant(
        "DS29", "revert", "src/sezam/vault/resync_went_back.py",
        "        return True  # one account: no one else writes here\n",
        "        return False\n",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "x1 (review 3 R1): a device with no team log never sends again a folder the server went back on; it loses that folder and what is in it",
    ),
    Mutant(
        "DS30", "open", "src/sezam/vault/resync_went_back.py",
        "    return folder is not None and teamlog.may_write(team, folder, client._user_id)\n",
        "    return folder is None or teamlog.may_write(team, folder, client._user_id)\n",
        ("tests/test_r13_d14_sa_r3_log_withheld.py",),
        "stuck (review 3 R2): outside every team folder an account that is not the log's admin (its role handed over) sends a folder again; the server refuses it on every push",
    ),
    Mutant(
        "DS31", "revert", "src/sezam/vault/resync_went_back.py",
        "             or (obj[\"id\"] in on_its_own and refused_for_good(client, team, obj[\"id\"])))\n",
        "             )\n",
        ("tests/test_r13_d14_sa_r4_lost_downgrade.py",),
        "x1 stuck (review 4 B1): a lost downgrade's folder that the member renamed on the retired key goes back from no device; an edit below it stays queued, 'sezam push' named and sending nothing",
    ),
    Mutant(
        "DS32", "open", "src/sezam/vault/resync_went_back.py",
        "    on_its_own = set(unauthorized) - not_judged\n",
        "    on_its_own = set(unauthorized)\n",
        ("tests/test_r13_d14_sa_r4_lost_downgrade.py",),
        "x1 data loss (review 4 B1): a newer copy refused only for the folder above it (another device's rename, never judged) is sent over with this device's older one",
    ),
    Mutant(
        "DS33", "revert", "src/sezam/vault/rekey_trash.py",
        "    if held is None:\n        return True\n",
        "    if held is None:\n        return False\n",
        ("tests/test_r13_d14_sa_r4_lost_downgrade.py",),
        "x1 stuck (review 4 B2, Q1): a refusal with no log meta (a retired key, another folder's key, a cycle) is never refused for good; neither way out sends the folder again",
    ),
    Mutant(
        "DW1", "revert", "web/static/js/app.js",
        "            const changed = after?.version !== before?.version && after?.content !== before?.content;\n",
        "            const changed = after?.version !== before?.version;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "stuck (deep d15-tl): a web edit of an item the landed re-key sealed again is not saved: it goes out over the copy the user opened and ends in a conflict the user never had",
    ),
    Mutant(
        "DW2", "open", "web/static/js/app.js",
        "            const changed = after?.version !== before?.version && after?.content !== before?.content;\n",
        "            const changed = after?.version !== before?.version && !after;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (deep d15-tl): the web's save after its pull overwrites another device's edit of the item it never showed",
    ),
    Mutant(
        "DW3", "open", "web/static/js/app.js",
        "                    content: webCanonicalContent([held.parent_ref || null, asStored(payload, opened || payload)]) } : null;\n",
        "                    content: webCanonicalContent(asStored(payload, opened || payload)) } : null;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "lost change (deep d15-tl): the web's save after its pull moves back an item another device moved meanwhile",
    ),
    Mutant(
        "DW4", "open", "web/static/js/app.js",
        "            const changed = after?.version !== before?.version && after?.content !== before?.content;\n",
        "            const changed = after && after?.version !== before?.version && after?.content !== before?.content;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "lost delete (d15-tl review 1 B2): the web's save after its pull brings back an entry another device deleted meanwhile, no conflict shown",
    ),
    Mutant(
        "DW5", "revert", "web/static/js/app.js",
        "            if (changed && !(before && openedBase.base_version != null)) throw err;\n",
        "            if (changed) throw err;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "stuck (d15-tl review 1 B1): an item another device changed after the landed re-key: the page tells the user to wait for that re-key, nothing is queued, no way out",
    ),
    Mutant(
        "DW6", "open", "web/static/js/app.js",
        "    const base = openedOn || (['node', 'entry'].includes(obj.object_type) ? webBaseNow(obj.id) : {});\n",
        "    const base = (['node', 'entry'].includes(obj.object_type) ? webBaseNow(obj.id) : {});\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (d15-tl review 1 B1): the web's edit goes out on the base of the pulled copy and overwrites another device's change unseen",
    ),
    Mutant(
        "DW7", "revert", "web/static/js/app.js",
        "                    content: webCanonicalContent([held.parent_ref || null, asStored(payload, opened || payload)]) } : null;\n",
        "                    content: webCanonicalContent([held.parent_ref || null, payload]) } : null;\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (d15-tl review 2 B1): the desktop's re-seal of an entry the web or the phone wrote last counts as another device's change: a false conflict whose only way out drops the web's edit",
    ),
    Mutant(
        "DW8", "open", "web/static/js/app.js",
        "                if (Array.isArray(p.fields)) out.fields = p.fields.map(f =>\n"
        "                    (f && typeof f === 'object' && f.sort_order === undefined ? { ...f, sort_order: 0 } : f));\n",
        "                if (Array.isArray(p.fields)) out.fields = p.fields.map((f, i) =>\n"
        "                    (f && typeof f === 'object' && Number(f.sort_order) === i ? (({ sort_order: _s, ...g }) => g)(f) : f));\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (d15-tl review 2 B1): sort_order read as the field's place, not the desktop's default 0: a re-sealed entry of two or more fields the web wrote is a false conflict that drops the web's edit",
    ),
    Mutant(
        "DW9", "revert", "web/static/js/app.js",
        "                for (const k of ['created_at', 'modified_at']) if (!(k in opened)) delete out[k];\n",
        "                for (const k of ['created_at', 'modified_at']) if (false && !(k in opened)) delete out[k];\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (d15-tl review 2 B1): the times the desktop's re-seal writes into an entry the phone wrote count as another device's change: a false conflict whose only way out drops the web's edit",
    ),
    Mutant(
        "DW10", "open", "web/static/js/app.js",
        "                if (Array.isArray(p.fields)) out.fields = p.fields.map(f =>\n",
        "                if (Array.isArray(p.fields)) out.fields = [].map(f =>\n",
        ("tests/test_r13_web_edit_after_rekey_landed.py",),
        "data loss (d15-tl review 2 B1, attack): the normalisation hides the fields: another device's edit of a value meanwhile is overwritten unseen",
    ),
    Mutant(
        "DT1", "revert", "src/sezam/vault/sync_push.py",
        "        put_back_lost_own_rekeys(self)  # R13 d15-sa: the records a lost log took\n",
        "",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "x1 (d15-sa): a re-key the server took while its team log records were lost stays out of the log; the new admin cannot open the folder's key the log names and every sync of theirs raises CryptoError",
    ),
    Mutant(
        "DT2", "open", "src/sezam/vault/lost_rekey_record.py",
        "        not (team.access.get(folder, {}).get(user_id) or teamlog.is_admin(team, user_id)) for user_id in holders\n",
        "        False for user_id in holders\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa): a key sealed to an account the log gives no access becomes the folder's current key",
    ),
    Mutant(
        "DT3", "open", "src/sezam/vault/lost_rekey_record.py",
        "if hmac.compare_digest(replaced, current_raw)]\n",
        "if True]\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa): an own key whose archive does not open to the folder's current key is logged as that folder's next key",
    ),
    Mutant(
        "DT4", "open", "src/sezam/vault/lost_rekey_record.py",
        "        for obj in reply.get(\"objects\") or []\n    ):\n        return []\n",
        "        for obj in reply.get(\"objects\") or []\n    ) and False:\n        return []\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "x1 data loss (d15-sa): a key the server never took (an abandoned batch) is logged current; what the server holds is sealed with the key before it",
    ),
    Mutant(
        "DT5", "revert", "src/sezam/vault/lost_rekey_record.py",
        "    removals = [[\"member.remove\", {\"user_id\": user_id}] for user_id in removed]\n",
        "    removals = []\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa): the re-key goes back without the removal it made; the removed member keeps write access in the log and may hold the new key",
    ),
    Mutant(
        "DT6", "open", "src/sezam/vault/lost_rekey_record.py",
        "        if new_id in team.dek_index or new_id in batch_new:\n",
        "        if new_id in team.dek_index:\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck (d15-sa): a key this device's pending batch still sends with its record is logged a second time; the batch's folder.key is refused (dek_reused) on every push",
    ),
    Mutant(
        "DT7", "open", "src/sezam/vault/lost_rekey_record.py",
        "    if not removed and not tagged & (stale | unnamed_removal.unnamed(db)):\n",
        "    if False:\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck (d15-sa, pinned SecondAdminMachine@46, @60, d9-sa93): a handover's re-key the log does not owe goes back over another device's pending re-key of the same folder, refused (folder_key_moved) on every push",
    ),
    Mutant(
        "DT8", "open", "src/sezam/vault/lost_rekey_record.py",
        "    if stale - tagged or any(\n",
        "    if any(\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 1 B1): a lost re-key goes back over a folder that waits for a re-key for a member removed since, whom the lost batch sealed the new key to: the log says the folder was re-keyed past them, the admin's own revocation re-key is dropped as moved, and the removed member holds the folder's current key for good",
    ),
    Mutant(
        "DT9", "open", "src/sezam/vault/lost_rekey_record.py",
        "    pending = client.pending_team_changes()\n    if not pending:\n        return team\n",
        "    pending = client.pending_team_changes()\n    if True:\n        return team\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 1 B1): the put-back reads the log without this device's queued changes: a removal waiting in the queue does not stop the lost key from becoming current (the removed member keeps it), a removal queued twice is refused, and a put-back goes over a queued folder.key",
    ),
    Mutant(
        "DT10", "open", "src/sezam/vault/lost_rekey_record.py",
        "    if holders & set(removed):\n",
        "    if False:\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa): a key sealed again to the member its re-key removed (a readmission the log lost) is logged with that member removed, or becomes current while the removed member holds it",
    ),
    Mutant(
        "DT11", "open", "src/sezam/vault/lost_rekey_record.py",
        "    if len(found) != 1:\n",
        "    if not found:\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck/security (d15-sa review 1 B2 A2): with two own keys that replaced the same current key an arbitrary one is logged (one the folder's data may not be under, or a push that raises on a key that does not open)",
    ),
    Mutant(
        "DT12", "open", "src/sezam/vault/lost_rekey_record.py",
        'and not obj.get("is_deleted")\n',
        "\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "x1 data loss (d15-sa review 1 B2 A5): a key the server holds only as a tombstone is logged current; what the server holds is sealed with the key before it",
    ),
    Mutant(
        "DT13", "open", "src/sezam/vault/lost_rekey_record.py",
        "    removed = sorted(user_id for user_id in tagged if team.members[user_id].active)\n",
        "    removed = sorted(tagged)\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck (d15-sa review 1 B2 A7): a member the log already removed is removed again; the core refuses the duplicate member.remove and the folder's lost re-key never goes back",
    ),
    Mutant(
        "DT14", "open", "src/sezam/vault/lost_rekey_record.py",
        "    if team is None or not teamlog.is_admin(team, me) or not client.team_log_trusted(team):\n",
        "    if team is None or not teamlog.is_admin(team, me):\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck (d15-sa review 1 B2 A1): on a log whose founder this device has not confirmed the put-back queues records that can never be signed; every push raises",
    ),
    Mutant(
        "DT15", "open", "src/sezam/vault/lost_rekey_record.py",
        "        if user_id != me and user_id == recorded\n",
        "        if user_id == recorded\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "stuck (d15-sa review 1 B2 A8): a removal tag that names this account itself queues the admin's own member.remove; the core refuses it and the folder's lost re-key never goes back",
    ),
    Mutant(
        "DT16", "open", "src/sezam/vault/lost_rekey_record.py",
        'obj.get("object_type") == "dek" and ',
        "",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "x1 data loss (d15-sa review 1 B2 A9): an object of the key's id that is not a key (the server's word) counts as the key held; a key the server never took is logged current",
    ),
    Mutant(
        "DT20", "open", "src/sezam/vault/lost_rekey_record.py",
        "        if user_id != me and user_id == recorded\n",
        "        if user_id != me\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): a removal tag counts without this account's own signed record of the re-key naming that member; a reseed re-signs a member's forged archive as the admin's and a new admin device removes the member the forger chose",
    ),
    Mutant(
        "DT21", "open", "src/sezam/vault/lost_rekey_record.py",
        "        start = ULID.from_str(new_id).milliseconds\n",
        "        start = 0\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): an own record made before the new key (an earlier removal of a member readmitted since) counts for the re-key; a forged tag removes that member again",
    ),
    Mutant(
        "DT22", "open", "src/sezam/vault/lost_rekey_record.py",
        "    return named[0] if named else None\n",
        "    return named[-1] if named else None\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): a later own record, not the re-key's own, decides whom the re-key removed",
    ),
    Mutant(
        "DT23", "open", "src/sezam/vault/lost_rekey_record.py",
        'record = client._verify_audit_payload(row["id"], client._serialize_audit_row(row))',
        'record = client._parse_audit_payload(row["id"], client._serialize_audit_row(row))',
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): a re-key record whose signature does not verify names the member the re-key removed",
    ),
    Mutant(
        "DT24", "open", "src/sezam/vault/lost_rekey_record.py",
        "    end = start + REKEY_RECORD_WINDOW_MS\n",
        "    end = start + 10 * REKEY_RECORD_WINDOW_MS\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): an own record made long after the new key (another removal) counts as the re-key's own",
    ),
    Mutant(
        "DT25", "open", "src/sezam/vault/lost_rekey_record.py",
        "WHERE actor_id = ? AND action = 'rekey'",
        "WHERE (actor_id = ? OR 1) AND action = 'rekey'",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 3 B1): another account's signed 'rekey' record (a member holding the new key) names whom the admin's re-key removed",
    ),
    Mutant(
        "DT26", "open", "src/sezam/vault/lost_rekey_record.py",
        "        named.append(removed if isinstance(removed, str) else None)\n",
        "        if isinstance(removed, str):\n            named.append(removed)\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py",),
        "security (d15-sa review 4 B1): a handover re-key's own record ({\"former_admin\": ...}) no longer decides 'nobody'; a later removal record in the window, with a tag forged by a holder of the handover key, puts the handover re-key back as a removal it never made",
    ),
    Mutant(
        "DT27", "revert", "web/static/js/app.js",
        "    if (auditKeyId) {\n",
        "    if (auditKeyId && false) {\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 5 B1): the page's re-key signs no 'rekey' record; its removal lost with the log is never put back and the new admin, a reader who had not pulled, cannot sync",
    ),
    Mutant(
        "DT28", "revert", "web/static/js/app.js",
        "(sealedWith === oldDekId ? notToSeal.has(syncObj.id) : !lostCopy)) continue;",
        "(sealedWith !== oldDekId || notToSeal.has(syncObj.id))) continue;",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 5 B2): a new tab revoking again re-keys from the old key and leaves the copies the lost re-key sealed on its key for good",
    ),
    Mutant(
        "DT29", "open", "web/static/js/app.js",
        "const lostCopy = lostSuccessors.has(sealedWith) && syncObj.signer === state.userId &&",
        "const lostCopy = lostSuccessors.has(sealedWith) &&",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 5 B2): a member's copy under the lost key is signed again as the admin's own",
    ),
    Mutant(
        "DT30", "open", "web/static/js/app.js",
        "if (archive.object_type !== 'dek_archive' || archive.is_deleted || archive.signer !== state.userId ||",
        "if (archive.object_type !== 'dek_archive' || archive.is_deleted ||",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 5 B2): an archive another account signed under the key proves the successor",
    ),
    Mutant(
        "DT31", "open", "web/static/js/app.js",
        "keyId === oldDekId || lostSuccessors.has(keyId) || !ownKeyIds.has(keyId) ||",
        "keyId === oldDekId || lostSuccessors.has(keyId) ||",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 5 B2): a key held only through an envelope (not this account's) counts as its own lost successor",
    ),
    Mutant(
        "DT32", "open", "web/static/js/app.js",
        "                    ![folder, null, undefined].includes(view.syncObjects[keyId]?.parent_ref)) continue;",
        "                    false) continue;",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 5 B2): another folder's key counts as this folder's lost successor",
    ),
    Mutant(
        "DT33", "open", "web/static/js/app.js",
        "                    !notToSeal.has(syncObj.parent_ref);",
        "                    true;",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 5 B2): a copy below a folder the authority check holds back is signed again",
    ),
    Mutant(
        "DT34", "revert", "src/sezam/vault/team_migration.py",
        "        or not vault.db.fetchone(\n            \"SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?\", (key, user_id))\n",
        "",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 5 B1): the handover seals nothing for a key the new admin may hold by access but lost the envelope of",
    ),
    Mutant(
        "DT35", "revert", "src/sezam/vault/crud.py",
        "        makes = [r for r in rows if self.opens_key(r[\"dek_id\"]) or not self._db.fetchone(\n",
        "        makes = [r for r in rows if True or not self._db.fetchone(\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 5 B1): a re-key the admin cannot make raises CryptoError out of every push",
    ),
    Mutant(
        "DT36", "revert", "src/sezam/vault/revocation.py",
        "        ) and vault.opens_key(teamlog.current_key(team, folder)):\n",
        "        ):\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 5 B1: a removed member whose folder this device cannot re-key is queued again on every push",
    ),
    Mutant(
        "DT37", "revert", "src/sezam/vault/team_migration.py",
        "            vault.holds_unopenable_key(key := teamlog.current_key(state, folder))\n            and teamlog.may_hold_key(state, user_id, key))\n",
        "            False)\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 5 B1): a folder waiting for a re-key this device cannot make refuses the handover to the member who can (no way out)",
    ),
    Mutant(
        "DT38", "revert", "web/static/js/app.js",
        "        heldOwnKey(state.rootDekId) ? state.rootDekId : null;\n",
        "        null;\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 6 B1): with no labelled audit key (a server from before the label, an account made on the web) the page signs no re-key record; the item its lost re-key sealed is lost after a handover",
    ),
    Mutant(
        "DT39", "open", "web/static/js/app.js",
        "heldOwnKey(state.rootDekId) ? state.rootDekId",
        "state.deks[state.rootDekId] ? state.rootDekId",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 6 B1): a root key that is not this account's own (an admin's shared root) seals the removal details",
    ),
    Mutant(
        "DT40", "open", "web/static/js/app.js",
        "const heldOwnKey = id => ownKekKeys.has(id) && view.deks[id]",
        "const heldOwnKey = id => view.deks[id]",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 6 B2, Z5): a key held through an envelope, labelled 'audit' by the server, seals the removal details to its other holders",
    ),
    Mutant(
        "DT41", "open", "web/static/js/app.js",
        "obj.scope === 'audit' && !obj.parent_ref && heldOwnKey(obj.id)",
        "obj.scope === 'audit' && heldOwnKey(obj.id)",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 6 B2, Z5): a folder's key of this account, labelled 'audit' by a lying server, seals the removal details to that folder's members",
    ),
    Mutant(
        "DT42", "open", "web/static/js/app.js",
        "!obj.is_deleted && obj.scope === 'audit' && !obj.parent_ref",
        "obj.scope === 'audit' && !obj.parent_ref",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z11): a deleted audit key seals the removal details",
    ),
    Mutant(
        "DT43", "open", "web/static/js/app.js",
        "ownKekKeys.has(id) && view.deks[id] instanceof Uint8Array && view.deks[id].length === 32;",
        "ownKekKeys.has(id);",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z12): an audit key the page does not hold is taken; sealing under it throws and the whole revocation fails",
    ),
    Mutant(
        "DT44", "open", "web/static/js/app.js",
        "const auditKeyId = !objects.length ? null :",
        "const auditKeyId = false ? null :",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z6): an empty rebuilt batch (nothing re-keyed) signs a re-key record",
    ),
    Mutant(
        "DT45", "open", "web/static/js/app.js",
        ".map(audit => audit.id).filter(id => !children.has(id)).sort()",
        ".map(audit => audit.id).sort()",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z7): the record's parents are every audit record, not the leaves",
    ),
    Mutant(
        "DT46", "revert", "web/static/js/app.js",
        "                replaced.push(key);\n",
        "",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "x1 (d15-sa review 6 B2, Z8): two own re-keys lost with the log (K1 -> K2 -> K3): a fresh-tab revoke leaves the copies under K3 for good",
    ),
    Mutant(
        "DT47", "open", "web/static/js/app.js",
        "const same = archived.length === wrapped.length && _sodium.memcmp(archived, wrapped);",
        "const same = true;",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "security (d15-sa review 6 B2, Z9): an own archive that opens to another key proves a lost successor of the old key",
    ),
    Mutant(
        "DT48", "open", "src/sezam/vault/team_migration.py",
        "            and teamlog.may_hold_key(state, user_id, key))\n",
        "            )\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z1): with a folder waiting for a re-key this device cannot make, the role goes to a member who cannot make it either",
    ),
    Mutant(
        "DT49", "open", "src/sezam/vault/crud.py",
        "return bool(self._db.fetchone(\"SELECT 1 FROM deks WHERE id = ?\", (dek_id,))) and not self.opens_key(dek_id)",
        "return not self.opens_key(dek_id)",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z2): no row of a key (it may still come with a pull) counts as a key this device can never open: the handover goes on a re-key this device could make",
    ),
    Mutant(
        "DT50", "open", "src/sezam/vault/revocation.py",
        "    if team is None or not teamlog.is_admin(team, me):\n        return {}\n    waiting = {}",
        "    if team is None:\n        return {}\n    waiting = {}",
        ("tests/test_r13_d15_sa_web_lost_rekey.py",),
        "d15-sa review 6 B2 (Z3): a member is told to hand over an admin role it does not hold",
    ),
    Mutant(
        "IG1", "open", "web/static/js/app.js",
        "        return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${webCanonicalContent(value[key])}`).join(',')}}`;\n",
        "        return `{${Object.keys(value).map(key => `${JSON.stringify(key)}:${webCanonicalContent(value[key])}`).join(',')}}`;\n",
        ("tests/test_r13_web_canonical_content.py",),
        "data loss (int8-fix): the save after the pull compares the copies in the order their writer gave the keys: the desktop's re-seal of an entry the web wrote is a false conflict whose only way out drops the web's edit",
    ),
    Mutant(
        "IG2", "open", "web/static/js/app.js",
        "    if (Array.isArray(value)) return `[${value.map(webCanonicalContent).join(',')}]`;\n",
        "    if (Array.isArray(value)) return `[${value.map(webCanonicalContent).sort().join(',')}]`;\n",
        ("tests/test_r13_web_canonical_content.py",),
        "lost change (int8-fix): a list's order is no content: another device's reorder of an item's fields meanwhile counts as the re-key's re-seal and the web's save undoes it unseen",
    ),
    # phone-demote (web-p7 review 6, N2): a member lowered from write keeps,
    # until the folder's next key, what she sealed with its current key, and
    # her envelope of that key says write until the re-key.
    Mutant(
        "PD1", "revert", RULES,
        "            && (former_admin(state, folder, user_id) || former_writer(state, folder, user_id)))\n",
        "            && former_admin(state, folder, user_id))\n",
        CORE_VECTORS,
        "x1 (phone-demote): what a member wrote before she was made a reader is refused by every device that "
        "judges it again (the phone at each load, a full resync, a new page); the re-key leaves it on the old key",
        py=("tests/test_team_log_vectors.py", DEMOTED + "::test_the_admins_full_resync_keeps_it_and_the_rekey_seals_it_again"),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors", DEMOTED + "::test_the_page_shows_what_she_wrote_before_she_was_made_a_reader"),
    ),
    Mutant(
        "PD2", "revert", REPLAY,
        "            if current.as_deref() == Some(\"write\") && level != Some(\"write\") {\n"
        "                new.former_writers\n",
        "            if false {\n"
        "                new.former_writers\n",
        CORE_VECTORS,
        "x1 (phone-demote): the log forgets who lost write while the folder's key was current",
        py=("tests/test_team_log_vectors.py", DEMOTED + "::test_the_admins_full_resync_keeps_it_and_the_rekey_seals_it_again"),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD3", "open", REPLAY,
        "            new.former_writers.remove(folder);\n",
        "",
        CORE_VECTORS,
        "security (phone-demote): after the folder's next key a demoted member's pulled copy under it still "
        "counts as written while she could write",
        py=("tests/test_team_log_vectors.py", DEMOTED + "::test_a_reader_made_from_a_writer_still_writes_nothing_new"),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD4", "open", RULES,
        "            && (former_admin(state, folder, user_id) || former_writer(state, folder, user_id)))\n",
        "            && former_admin(state, folder, user_id))\n"
        "        || (state.members.get(user_id).is_some_and(|m| m.active) && former_writer(state, folder, user_id))\n",
        CORE_VECTORS,
        "security (phone-demote): a member made a reader may push new writes (her own key, a removal) there",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD5", "open", RULES,
        "            && (former_admin(state, folder, user_id) || former_writer(state, folder, user_id)))\n",
        "            && former_admin(state, folder, user_id))\n"
        "        || (!sealing && former_writer(state, folder, user_id))\n",
        CORE_VECTORS,
        "security (phone-demote): a removed member's pulled copies count as written while she could write",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD6", "open", REPLAY,
        "            if current.as_deref() == Some(\"write\") && level != Some(\"write\") {\n",
        "            if level != Some(\"write\") {\n",
        CORE_VECTORS,
        "security (phone-demote): a member who only ever read the folder counts as one who wrote there",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD7", "revert", REPLAY,
        "            if current.as_deref() == Some(\"write\") && level != Some(\"write\") {\n",
        "            if current.as_deref() == Some(\"write\") && level == Some(\"read\") {\n",
        CORE_VECTORS,
        "x1 (phone-demote): what a writer taken out of the folder wrote there is refused before its re-key",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD8", "revert", RULES,
        "    logged == level\n        || (logged == Some(\"read\")\n",
        "    logged == level\n        || (false\n",
        CORE_VECTORS,
        "x1 (phone-demote): a member made a reader opens nothing in the folder on a new page, phone or desktop "
        "until the downgrade's re-key (her envelope says write)",
        py=("tests/test_team_log_vectors.py",
            DEMOTED + "::test_the_admins_full_resync_keeps_it_and_the_rekey_seals_it_again"),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors", DEMOTED + "::test_the_page_shows_what_she_wrote_before_she_was_made_a_reader"),
    ),
    Mutant(
        "PD9", "open", RULES,
        "            && level == Some(\"write\")\n            && former_writer(state, folder, target_id))\n",
        "            && level == Some(\"write\"))\n",
        CORE_VECTORS,
        "security (phone-demote): a write envelope for any reader of the folder is valid",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD10", "revert", RULES,
        '                && !wrote_there(state, old, user_id, sealing)\n',
        '                && !may_write(state, old, user_id)\n',
        CORE_VECTORS,
        "x1 (phone-demote review 1 B1): a move a member made out of the folder before she was made a reader is refused by every device still holding the item there (her phone, Carol's pull and full resync)",
        py=("tests/test_team_log_vectors.py", MOVED + "::test_carol_follows_the_move_in_the_window_and_after_the_rekey",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD11", "open", RULES,
        '                && !wrote_there(state, old, user_id, sealing)\n',
        '                && !wrote_there(state, old, user_id, false)\n',
        CORE_VECTORS,
        'security (phone-demote review 1 B1): a member made a reader may push a move out of the folder',
        py=("tests/test_team_log_vectors.py", MOVED + "::test_her_move_out_of_the_folder_after_she_was_made_a_reader_is_refused",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD12", "revert", RULES,
        '            key_generation(state, folder, dek_id).0 == "current"\n',
        '            true\n',
        CORE_VECTORS,
        "x1 (phone-demote review 1 B1): after the re-key a device still holding the item under the folder's replaced key refuses her earlier move out of it and every later version (gone from her phone for good)",
        py=("tests/test_team_log_vectors.py", MOVED + "::test_carol_pulling_only_after_the_rekey_follows_the_move",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD13", "open", RULES,
        '            key_generation(state, folder, dek_id).0 == "current"\n',
        '            false\n',
        CORE_VECTORS,
        "security (phone-demote review 1 B1): a reader's move out of the folder of an item under its current key is taken",
        py=("tests/test_team_log_vectors.py", MOVED + "::test_a_readers_move_out_of_the_folder_stays_refused",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD14", "open", RULES,
        '        Some(_) => true,\n',
        '        Some(_) => false,\n',
        CORE_VECTORS,
        "security (phone-demote review 1 B1): leaving a copy under another folder's key removes nothing from the folder",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD15", "revert", RULES,
        '        None => signer.is_none_or(|s| wrote_there(state, folder, s, false)),\n',
        '        None => true,\n',
        CORE_VECTORS,
        'x1 (phone-demote review 1 B1): after the re-key a held copy of her own key in the folder she left while she could write keeps her move out refused',
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD16", "open", RULES,
        '        None => signer.is_none_or(|s| wrote_there(state, folder, s, false)),\n',
        '        None => false,\n',
        CORE_VECTORS,
        "security (phone-demote review 1 B1): leaving a copy of a writer's own key removes nothing from the folder (a reader's move out taken)",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD17", "open", RULES,
        '                && (sealing || held.is_none_or(|(s, d)| held_there(state, old, s, d))) =>\n',
        '                && held.is_none_or(|(s, d)| held_there(state, old, s, d)) =>\n',
        CORE_VECTORS,
        "security (phone-demote review 1 B1): a push's move out of a copy under the folder's replaced key is taken",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD18", "open", RULES,
        '    let Some(dek_id) = dek_id else { return true };\n',
        '    let Some(dek_id) = dek_id else { return false };\n',
        CORE_VECTORS,
        'security (phone-demote review 1 B1): leaving a held copy that names no key removes nothing from the folder',
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD19", "open", RULES,
        '                && (sealing || held.is_none_or(|(s, d)| held_there(state, old, s, d))) =>\n',
        '                && (sealing || held.is_some_and(|(s, d)| held_there(state, old, s, d))) =>\n',
        CORE_VECTORS,
        'security (phone-demote review 1 B1): a pulled move out of a team folder with no held copy given is taken',
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD20", "revert", RULES,
        '    (!own_rekey && !wrote_there(state, folder, user_id, sealing))\n',
        '    (!own_rekey && !may_write(state, folder, user_id))\n',
        CORE_VECTORS,
        'phone-demote review 1 B2: a deletion a member made before she was made a reader is refused by every device that pulls it after (Carol keeps the item live)',
        py=("tests/test_team_log_vectors.py", MOVED + "::test_a_deletion_she_made_before_she_was_made_a_reader_is_followed",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD21", "open", "core/src/authority.rs",
        '        own_personal,\n        push.is_some(),\n        left_copy,\n    ) {\n',
        '        own_personal,\n        false,\n        left_copy,\n    ) {\n',
        ("authority_write",),
        "security (phone-demote review 1 B1): a push's move out of a team folder is judged as a pulled copy (a member made a reader moves her items out)",
        py=(MOVE_RULE + "::test_the_python_binding_follows_a_move_made_while_she_could_write",
            MOVED + "::test_her_move_out_of_the_folder_after_she_was_made_a_reader_is_refused"),
        web=(MOVE_RULE + "::test_the_page_follows_a_move_made_while_she_could_write",),
    ),
    Mutant(
        "PD22", "revert", "core/src/authority.rs",
        '        push.is_some(),\n        left_copy,\n    ) {\n',
        '        push.is_some(),\n        None,\n    ) {\n',
        ("authority_write",),
        'x1 (phone-demote review 1 B1): a pulled move is judged without the copy it left: after the re-key her earlier move out stays refused',
        py=(MOVE_RULE + "::test_the_python_binding_follows_a_move_made_while_she_could_write",
            MOVED + "::test_carol_pulling_only_after_the_rekey_follows_the_move"),
        web=(MOVE_RULE + "::test_the_page_follows_a_move_made_while_she_could_write",
             "tests/test_authority_vectors.py::test_the_web_gives_the_vectors_answers"),
    ),
    Mutant(
        "PD23", "open", RULES,
        '        None => signer.is_none_or(|s| wrote_there(state, folder, s, false)),\n',
        '        None => signer.is_none_or(|s| wrote_there(state, folder, s, true)),\n',
        CORE_VECTORS + ("authority_write",),
        "security (phone-demote review 2 B1, AMb): in the window a former writer's own-key copy is no part of the folder (a reader's move out of it taken)",
        py=("tests/test_team_log_vectors.py", HELD_SIGNER + "::test_the_python_binding_judges_a_held_own_key_copy_by_its_keys_signer"),
        web=(HELD_SIGNER + "::test_the_page_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "PD24", "open", "core/src/authority.rs",
        '            h.signer\n                .as_deref()\n                .or_else(|| self.sealed_by(h)?.as_deref())\n',
        '            rec.signer\n                .as_deref()\n                .or_else(|| self.sealed_by(h)?.as_deref())\n',
        ("authority_write",),
        "security (phone-demote review 2 B1, AMk): the held copy is judged as signed by the move's author (a reader's move out of a writer's own-key copy taken)",
        py=(HELD_SIGNER + "::test_the_python_binding_judges_a_held_own_key_copy_by_its_keys_signer",),
        web=(HELD_SIGNER + "::test_the_page_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "PD25", "revert", "core/src/authority.rs",
        '                .or_else(|| self.sealed_by(h)?.as_deref())\n',
        '                .or_else(|| None)\n',
        ("authority_write",),
        "x1 (phone-demote review 2 B1): a desktop's held own-key copy names no signer and stays part of the folder: her move out made while she could write is refused after the re-key",
        py=(HELD_SIGNER + "::test_the_python_binding_judges_a_held_own_key_copy_by_its_keys_signer",
            HELD_SIGNER + "::test_her_own_move_made_while_she_could_write_is_followed_after_the_rekey"),
        web=(HELD_SIGNER + "::test_the_page_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "PD26", "open", RULES,
        '        None => signer.is_none_or(|s| wrote_there(state, folder, s, false)),\n',
        '        None => signer.is_some_and(|s| wrote_there(state, folder, s, false)),\n',
        ("authority_write",),
        "security (phone-demote review 2 B1): a held own-key copy whose signer is not known is no part of the folder (a missing signer defaults to allow)",
        py=(HELD_SIGNER + "::test_the_python_binding_judges_a_held_own_key_copy_by_its_keys_signer",),
        web=(HELD_SIGNER + "::test_the_page_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "PD27", "revert", "core/src/authority.rs",
        '                        .filter(|k| k.parent().is_none())\n',
        '                        .filter(|_| false)\n',
        ("authority_write",),
        "x1 (phone-demote review 2 B1): authority_write_refusal's pulled rule takes a held own-key copy naming no signer as part of the folder: her move out made while she could write is refused after the re-key",
        py=(HELD_SIGNER + "::test_the_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer",),
        web=(HELD_SIGNER + "::test_the_pages_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "PD28", "open", "core/src/teamlog/ops.rs",
        '                arg_bool(args, 4, name, Some(true))?,\n',
        '                arg_bool(args, 4, name, Some(false))?,\n',
        CORE_VECTORS,
        "security (phone-demote review 2 N2, AMm): move_refusal asked without `sealing` is judged as a pulled move (a member made a reader may push her move out)",
        py=(HELD_SIGNER + "::test_a_move_asked_without_sealing_is_a_push_on_the_python_binding",),
        web=(HELD_SIGNER + "::test_a_move_asked_without_sealing_is_a_push_on_the_page",),
    ),
    Mutant(
        "PD29", "open", RULES,
        '        || (logged == Some("read")\n            && level == Some("write")\n',
        '        || (level == Some("write")\n',
        CORE_VECTORS,
        "security (phone-demote review 3 B1, AM1): a former writer the log gives no level (a former admin who made the key, lowered from write to none) opens the folder's key with a write-level envelope",
        py=("tests/test_team_log_vectors.py",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "PD30", "open", "core/src/authority.rs",
        '                        .filter(|k| k.parent().is_none())\n',
        '                        .filter(|_| true)\n',
        ("authority_write",),
        "security (phone-demote review 3 N1, AM2): authority_write_refusal takes a key record with a parent as the signer of a held copy naming none (a reader's pulled move out of the folder taken)",
        py=(HELD_SIGNER + "::test_the_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer",),
        web=(HELD_SIGNER + "::test_the_pages_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer",),
    ),
    Mutant(
        "DS34", "revert", "src/sezam/vault/sync_writers.py",
        '            self._audit_when_a_move_goes_too_deep([obj for obj in judged if obj["id"] not in taken], previous)\n',
        "            self._audit_when_a_move_goes_too_deep(judged, previous)\n",
        (f"{DESK_DEEP_CHAIN}::test_a_forged_chain_of_63_refused_moves_deletes_nothing",),
        "web-p7 review 4 B2: the depth check counts refused forged moves and has the pull judge the server's whole state again",
    ),
    Mutant(
        "DS35", "revert", "src/sezam/vault/sync_writers.py",
        "            judged, noted = self._without_copies_refused_here(objects)\n",
        "            judged, noted = objects, {}\n",
        (f"{DESK_DEEP_CHAIN}::test_the_audit_judges_the_refused_copies_in_the_tree_held",),
        "x1 data loss (web-p7 review 4 B2): the audit judges the forged copies a pull refused and deletes the member's own Sub and x",
    ),
    Mutant(
        "DS36", "revert", "src/sezam/vault/sync_writers.py",
        "            for key, rows in noted.items():\n                if rows:\n",
        "            for key, rows in noted.items():\n                if False:\n",
        (f"{DESK_DEEP_CHAIN}::test_the_audit_judges_the_refused_copies_in_the_tree_held",),
        "web-p7 review 4 B2: the audit forgets the refusals the pulls noted: the change below the forged move is named no conflict (stuck)",
    ),
    Mutant(
        "DS37", "revert", "src/sezam/vault/sync_writers.py",
        "            if held is not None and held != server:\n",
        "            if False:\n",
        (f"{DESK_AUDIT_NOT_HELD}::test_the_audit_keeps_a_row_whose_server_copy_it_never_applied",
         f"{DESK_AUDIT_NOT_HELD}::test_the_audit_after_a_taken_deep_move_removes_only_what_is_too_deep"),
        "x1 data loss (web-p7 review 5 B1): the audit judges a server copy this device never applied and deletes the member's own row and its history for good",
    ),
    Mutant(
        "DS38", "revert", "src/sezam/vault/sync_writers.py",
        '            taken = held | set(verdict["blocked"])\n',
        '            taken = set(verdict["blocked"])\n',
        (f"{DESK_AUDIT_NOT_HELD}::test_a_held_back_move_of_a_deep_subtree_does_not_audit",),
        "web-p7 review 5 B2: the depth check counts moves held back below an unknown folder, which never land",
    ),
    Mutant(
        "DS39", "revert", "src/sezam/vault/sync_writers.py",
        '        if outbox.has_write(self._db, obj["id"]):\n            return [row["base_version"], row["base_hash"]]\n',
        '        if False:\n            return [row["base_version"], row["base_hash"]]\n',
        (f"{DESK_AUDIT_NOT_HELD}::test_the_audit_removes_a_forgery_an_older_client_applied_under_a_queued_edit",),
        "web-p7 review 5 B1: a queued edit on a forgery an older client applied hides it from the audit (the row, not its base, is taken as the copy held)",
    ),
    Mutant(
        "DS40", "revert", "src/sezam/vault/sync_writers.py",
        "            if held is not None and held != server:\n",
        "            if held is not None and held[0] != server[0]:\n",
        (f"{DESK_AUDIT_NOT_HELD}::test_the_audit_keeps_a_row_whose_server_copy_it_never_applied",),
        "x1 data loss (web-p7 review 6 B1, review 6's AM3): the audit compares the held copy's version only; a forged copy at the row's own version (a new payload) is judged and the member's own row deleted for good",
    ),
    # web-p7 review 7 B2: the desktop drops a change below a refused copy.
    Mutant(
        "DS41", "revert", "src/sezam/vault/rekey_trash.py",
        '    again = [i for i, n in noted.items() if n.get("kept") and obj["id"] in (i, *n["kept"])]\n',
        "    again = []\n",
        (f"{DESK_DROP}::test_keep_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B2: a change kept and refused again is named no longer while every push fails",
    ),
    Mutant(
        "DS42", "revert", "src/sezam/vault/rekey_trash.py",
        '        return (noted["kept"][0], row) if noted.get("refused_again") else None\n',
        '        return None\n',
        (f"{DESK_DROP}::test_keep_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B2: after --keep local the conflict vanishes while the server refuses it on every push",
    ),
    Mutant(
        "DS43", "open", "src/sezam/vault/rekey_trash.py",
        '    if noted.get("kept"):  # review 7 B2: the server refused it again\n',
        "    if False:\n",
        (f"{DESK_DROP}::test_keep_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B2: --keep local of a change the server refused again re-seals it once more (a loop, no way out named)",
    ),
    Mutant(
        "DS44", "revert", "src/sezam/vault/drop_refused.py",
        '    targets = [object_id] + [f for f in noted.get("kept") or () if outbox.has_write(db, f)]\n',
        "    targets = [object_id]\n",
        (f"{DESK_DROP}::test_keep_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B2: the folder --keep local put back stays queued after --keep server, refused for good",
    ),
    Mutant(
        "DS45", "revert", "src/sezam/vault/db.py",
        "        if set(queued_base.NEEDED_TABLES) <= tables:  # web-p7 review 7 B2\n",
        "        if False:\n",
        (f"{DESK_DROP}::test_keep_server_drops_the_change_and_ends_synced",),
        "web-p7 review 7 B2: no copy held for a change: --keep server of an item forged too finds nothing to go back to (stuck)",
    ),
    Mutant(
        "DS46", "revert", "src/sezam/vault/queued_base.py",
        '    if held.get("sent"):\n',
        "    if False:\n",
        (f"{DESK_DROP}::test_a_full_resync_after_the_drop_keeps_s2",),
        "web-p7 review 7 B2: after --keep local and --keep server a full resync drops the member's own folder S2",
    ),
    Mutant(
        "DS47", "revert", "src/sezam/vault/sync_resync.py",
        "                        server_copy is not None and resync_went_back.resend_refused(self, server_copy, objects)\n",
        "                        False\n",
        (f"{DESK_DROP}::test_the_full_resync_queues_no_refused_copy_and_ends_synced",
         f"{DESK_DROP}::test_the_admin_keeps_the_put_back_after_a_resync"),
        "web-p7 review 7 B2: the full resync queues the member's own S2 again over the refused copy: refused for good",
    ),
    Mutant(
        "DS48", "revert", "src/sezam/vault/resync_went_back.py",
        "    return left != into and teamlog.move_refusal(team, client._user_id, left, into) is not None\n",
        "    return left != into\n",
        (f"{DESK_DROP}::test_the_admin_keeps_the_put_back_after_a_resync",),
        "web-p7 review 7 B2: the full resync sends no folder back even for a writer of both trees (the admin's S2 stays in Ops on the server)",
    ),
    Mutant(
        "DS49", "revert", "src/sezam/vault/sync_resync.py",
        "        put_back = drop_refused.put_back_for_resync(self)\n",
        '        put_back = {"nodes": {}, "entries": {}}\n',
        (f"{DESK_DROP}::test_the_full_resync_queues_no_refused_copy_and_ends_synced",),
        "web-p7 review 7 B2: the full resync leaves the unsent edit shown, not queued, and S2 put back queued",
    ),
    Mutant(
        "DS50", "revert", "src/sezam/vault/drop_refused.py",
        '                if (row["object_id"] in refused | noted\n',
        '                if (row["object_id"] in noted\n',
        (f"{DESK_RESYNC_UNPUSHED}::test_a_full_resync_puts_back_an_unpushed_change_of_a_refused_copy",),
        "x1 (web-p7 review 8 B2, AH1): an unpushed edit of a copy the pull refused in place is not put back; the full resync drops x2 from the device",
    ),
    Mutant(
        "DS51", "revert", "src/sezam/vault/drop_refused.py",
        '                    or _refused_folder_held_above(db, row["object_id"], local=True) is not None)\n',
        "                    or False)\n",
        (f"{DESK_RESYNC_UNPUSHED}::test_a_full_resync_puts_back_an_unpushed_change_of_a_refused_copy",),
        "x1 (web-p7 review 8 B2, AH2): an unpushed edit below a refused folder is not put back; the full resync drops x2 from the device",
    ),
    Mutant(
        "DS52", "revert", "src/sezam/vault/queued_base.py",
        '    if row is not None and row["object_type"] in ("node", "entry"):\n',
        "    if False:\n",
        (f"{DESK_FOLLOWS}::test_the_drop_takes_the_admins_repair",),
        "web-p7 review 8 B1 (a): the drop goes back to the copy held at queue time over the verified copy the pull holds (the admin's repair): Alice stale for good",
    ),
    Mutant(
        "DS53", "revert", "src/sezam/vault/sync_pull.py",
        '        queued_base.follow(self._db, object_id, question["object_type"], version,\n'
        '                           bytes(question["server_payload"]), parent, question["server_is_deleted"], server_hash)\n',
        "",
        ("tests/test_r13_desktop_drop_follows_base.py::test_the_drop_after_a_rebase_takes_the_copy_it_was_rebased_on",),
        "web-p7 review 8 B1 (b): --keep local over an honest conflict does not move the copy held; the drop goes back to v1 while the server holds v2",
    ),
    Mutant(
        "DS54", "revert", "src/sezam/vault/sync_apply.py",
        "                    queued_base.follow(self._db, obj_id, object_type, version, payload, parent_ref,\n"
        "                                       is_deleted, payload_hash)\n",
        "",
        (f"{DESK_FOLLOWS}::test_the_drop_after_an_own_push_whose_reply_was_lost",),
        "web-p7 review 8 B1 (c): a pull that adopts the device's own landed write as the base does not move the copy held; the drop goes back to v1",
    ),
    Mutant(
        "DS55", "revert", "src/sezam/vault/rekey_trash.py",
        "    if _shadowed(db, object_id):  # review 8 B1: the pull conflict names it (listed once)\n",
        "    if False:\n",
        (f"{DESK_FOLLOWS}::test_the_drop_takes_the_admins_repair",),
        "web-p7 review 8 B1 (a): get_pull_conflicts() lists the change twice (the shadow and below the refused folder)",
    ),
    Mutant(
        "DS56", "revert", "src/sezam/vault/rekey_trash.py",
        '    if noted is not None and keep == "server" and _shadowed(db, object_id):\n',
        "    if False:\n",
        (f"{DESK_FOLLOWS}::test_the_drop_takes_the_admins_repair",),
        "web-p7 review 8 B1 (a): --keep server of a kept change over the admin's repair saves no file and leaves the folders --keep local put back to the regular path",
    ),
    Mutant(
        "DS57", "revert", "src/sezam/vault/sync_resync.py",
        "            kept_back = drop_refused.kept_put_back(put_back, unauthorized)\n",
        '            kept_back = {"nodes": {}, "entries": {}}\n',
        (f"{DESK_FOLLOWS}::test_the_drop_after_a_rebase_takes_the_copy_it_was_rebased_on",),
        "x1 (web-p7 review 8 B1 (b)): the full resync prunes the verified copy put back below the refused folder: x2 gone from the device",
    ),
    Mutant(
        "DS58", "revert", "src/sezam/vault/drop_refused.py",
        "    return {t: {i: v for i, v in put_back[t].items() if i in refused} for t in put_back}\n",
        "    return {t: dict(put_back[t]) for t in put_back}\n",
        (f"{DESK_FOLLOWS}::test_a_full_resync_before_the_pull_takes_the_admins_repair",),
        "web-p7 review 8 B1: the full resync keeps the older copy put back over the server copy the snapshot takes (its version, not the server's)",
    ),
    Mutant(
        "DS59", "revert", "src/sezam/vault/drop_refused.py",
        '    if "server" not in held:\n',
        "    if True:\n",
        (f"{DESK_FOLLOWS}::test_the_drop_after_a_rebase_takes_the_copy_it_was_rebased_on",),
        "web-p7 review 8 B1: a verified server copy held is put back as a row (no such fields): the drop fails",
    ),
    Mutant(
        "DS60", "revert", "src/sezam/vault/rekey_trash.py",
        '    if noted is not None and keep == "server" and _shadowed(db, object_id):\n',
        "    if noted is not None and _shadowed(db, object_id):\n",
        (f"{DESK_GUARDS9}::test_keep_local_over_the_admins_repair_sends_her_change",),
        "web-p7 review 9 B1 (AM1): '--keep local' of a kept change over the admin's repair drops it into a file; the admin reads 'admin-v2', nothing tells her",
    ),
    Mutant(
        "DS61", "revert", "src/sezam/vault/drop_refused.py",
        "                held = queued_base.verified_copy(db, object_id)\n",
        "                held = queued_base.copy_of(db, object_id)\n",
        (f"{DESK_GUARDS9}::test_an_open_honest_conflict_then_the_forgery_drops_to_the_shadow",),
        "web-p7 review 9 B2 (AM7): the full resync puts x2 back to v1 'a1' over the open conflict's shadow 'admin-v2': falsely synced, stale for good",
    ),
    Mutant(
        "DS62", "revert", "src/sezam/vault/drop_refused.py",
        '                and queued_base.verified_copy(db, row["object_id"]) is not None\n',
        '                and queued_base.copy_of(db, row["object_id"]) is not None\n',
        (f"{DESK_GUARDS9}::test_an_older_sezams_queue_with_an_open_conflict_drops_to_the_shadow",),
        "web-p7 review 9 N2 (AM10): an older Sezam's queued change with an open conflict is left to the resync: x2 shows the unsent edit, nothing queued",
    ),
    Mutant(
        "OS1", "revert", "src/sezam/vault/queued_base.py",
        "    DELETE FROM vault_meta WHERE key = '{PREFIX}' || OLD.object_id;\n",
        "    DELETE FROM main.vault_meta WHERE key = '{PREFIX}' || OLD.object_id;\n",
        ("tests/test_r13_triggers_on_older_sqlite.py::test_no_trigger_of_an_open_vault_writes_a_qualified_table",),
        "CI of 86b9f2a: a trigger writes a qualified table; an older SQLite then makes and opens no vault at all",
    ),
    Mutant(
        "DS63", "revert", "src/sezam/vault/drop_refused.py",
        "            \"Sezam). 'sezam pull --full-resync' saves your changes to a file and keeps the copies held.\"\n",
        "            \"Sezam). 'sezam sync --full-resync' saves your changes to a file and keeps the copies held.\"\n",
        ("tests/test_r18_pending_states_name_real_commands.py::test_every_command_a_message_names_exists",),
        "web-p7 revision 9: the drop's refusal for an older Sezam's queue names 'sezam sync', a command the CLI does not have",
    ),
    # R13 int9-fix: d15-sa's re-key of a lost re-key's copies meets web-p7's
    # refused copies kept apart (the page's buildWebRekeyBatch).
    Mutant(
        "IH1", "revert", "web/static/js/app.js",
        "            const sealable = [...activeObjects.filter(obj => !lostRefused.has(obj.id)), ...lostRefused.values()];\n",
        "            const sealable = activeObjects;\n",
        ("tests/test_r13_d15_sa_web_lost_rekey.py::test_a_new_tab_revoking_again_keeps_what_the_lost_re_key_sealed",
         f"{INT9}::test_an_own_lost_copy_kept_apart_is_sealed_again_in_place_of_the_copy_taken",
         f"{INT9}::test_a_tab_that_took_the_copy_before_revokes_again_and_seals_the_servers_copy"),
        "x1 (int9-fix): the re-key reads only the copies the page took; the lost re-key's copy the log refused stays on its key for good (Bob reads nothing), and a tab that took the old copy cannot revoke ('Atomic batch conflict')",
    ),
    Mutant(
        "IH2", "open", "web/static/js/app.js",
        "                if (!byTeamLog || copy.is_deleted) continue;\n",
        "                if (copy.is_deleted) continue;\n",
        (f"{INT9}::test_no_other_refused_copy_takes_the_place_of_the_copy_taken",),
        "int9-fix: a copy refused for another reason than the team log is signed again as the server's copy",
    ),
    Mutant(
        "IH3", "open", "web/static/js/app.js",
        "                if (!byTeamLog || copy.is_deleted) continue;\n",
        "                if (!byTeamLog) continue;\n",
        (f"{INT9}::test_no_other_refused_copy_takes_the_place_of_the_copy_taken",),
        "x1 (int9-fix): a refused tombstone of an own lost copy is sealed again live: a deleted item comes back",
    ),
    Mutant(
        "IH4", "open", "web/static/js/app.js",
        "                if (isLostCopy(copy)) lostRefused.set(id, copy);\n",
        "                lostRefused.set(id, copy);\n",
        (f"{INT9}::test_no_other_refused_copy_takes_the_place_of_the_copy_taken",),
        "security (int9-fix): any copy the log refused replaces the copy taken: an own copy under the old key below a folder held back is signed again there, the copy taken is not",
    ),
    Mutant(
        "IH6", "revert", "web/static/js/app.js",
        '                const apart = view.refusedCopies?.[syncObj.id];  // an own lost copy: itself\n',
        '                const apart = null;\n',
        (f"{INT9R}::test_an_old_tab_revokes_again_over_a_members_write_under_the_lost_key",
         f"{INT9R}::test_an_old_tab_revokes_the_forger_and_writes_the_forged_move_back",
         f"{INT9R}::test_a_members_or_own_copy_under_the_lost_key_is_left_alone",
         f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base"),
        "lockout (int9-fix review 1 B1, B2): the copy taken is sealed again on its own version while the server holds the refused copy above it: 'Atomic batch conflict' on every try and after a reload; the member is never removed",
    ),
    Mutant(
        "IH7", "open", "web/static/js/app.js",
        '                    if (!apart.byTeamLog) continue;\n',
        '',
        (f"{INT9R}::test_a_copy_refused_for_another_reason_than_the_log_is_left_alone",),
        'int9-fix review 1: a copy refused for another reason than the log is written over',
    ),
    # R13 int9-fix review 2 (B1): written back only when refused for good.
    Mutant(
        "IH17", "open", "web/static/js/app.js",
        '                    if (!refusedForGood) continue;\n',
        '',
        (f"{INT9R}::test_a_copy_refused_not_for_good_is_left_alone",
         f"{INT9R}::test_a_members_or_own_copy_under_the_lost_key_is_left_alone",
         f"{INT9RM}::test_an_old_tab_revoking_leaves_a_members_real_move_the_lost_log_refuses",
         f"{INT9R}::test_an_old_tab_revokes_again_over_a_members_write_under_the_lost_key"),
        "x1 (int9-fix review 2 B1): Dave's real move and edit, refused only by the log the server lost, are written over by the admin's older copy: his edit is lost on every device",
    ),
    Mutant(
        "IH18", "open", "web/static/js/app.js",
        '                    const refusedForGood = refusedSigner === revokedUserId ||\n',
        '                    const refusedForGood =\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",
         f"{INT9R}::test_an_old_tab_revokes_the_forger_and_writes_the_forged_move_back"),
        "int9-fix review 2 B1: the forged move of the member being removed is left on the server: Sub stays in Ops, re-signed by the forger",
    ),
    Mutant(
        "IH19", "open", "web/static/js/app.js",
        '                    const refusedForGood = refusedSigner === revokedUserId ||\n                        team?.members?.[refusedSigner]?.active === false;\n',
        '                    const refusedForGood = refusedSigner === revokedUserId;\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        "int9-fix review 2 B1: a forged move signed by a member the log holds as removed stays the server's copy",
    ),
    Mutant(
        "IH20", "open", "web/static/js/app.js",
        '                        team?.members?.[refusedSigner]?.active === false;\n',
        '                        !team?.members?.[refusedSigner]?.active;\n',
        (f"{INT9R}::test_a_copy_refused_not_for_good_is_left_alone",),
        "x1 (int9-fix review 2 B1): a real move signed by a member the log the server held back does not hold yet is written over",
    ),
    Mutant(
        "IH21", "open", "web/static/js/app.js",
        '                    const refusedSigner = apart.copy.signer;  // verified at the pull\n',
        '                    const refusedSigner = syncObj.signer;\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        "int9-fix review 2 B1: the signer of the copy taken, not of the refused copy, decides: the removed member's forged copy over the admin's copy stays the server's copy",
    ),
    Mutant(
        "IH12", "open", "web/static/js/app.js",
        '                if (apart && (Number(apart.copy.version) !== Number(syncObj.version) ||\n                        apart.copy.payload_hash !== syncObj.payload_hash)) {\n',
        '                if (apart && (Number(apart.copy.version) !== Number(syncObj.version))) {\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        'lockout (int9-fix review 1 B2): a refused copy at the version taken with another hash: the batch is built on the hash taken and refused',
    ),
    Mutant(
        "IH13", "open", "web/static/js/app.js",
        '                if (apart && (Number(apart.copy.version) !== Number(syncObj.version) ||\n                        apart.copy.payload_hash !== syncObj.payload_hash)) {\n',
        '                if (apart && (apart.copy.payload_hash !== syncObj.payload_hash)) {\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        'lockout (int9-fix review 1 B2): a refused copy one version up with the hash taken: the batch is built on the version taken and refused',
    ),
    Mutant(
        "IH14", "open", "web/static/js/app.js",
        '                    Number(syncObj.version), ...(state.outboxSent?.[syncObj.id] || []).map(([v]) => Number(v))) + 1;\n',
        '                    Number(syncObj.version)) + 1;\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        'int9-fix review 1 B2: the copy written back takes a version this browser already sent',
    ),
    Mutant(
        "IH15", "open", "web/static/js/app.js",
        "            if (!Number.isSafeInteger(version) || version > WEB_MAX_OBJECT_VERSION) throw new Error('last version');\n",
        '',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",),
        'lockout (int9-fix review 1 B2): a refused copy at the last version: the copy written back is past it and the server refuses the batch',
    ),
    Mutant(
        "IH16", "revert", "web/static/js/app.js",
        '                    base_version: Number(base.version),\n                    base_payload_hash: base.payload_hash,\n',
        '                    base_version: syncObj.version,\n                    base_payload_hash: syncObj.payload_hash,\n',
        (f"{INT9R}::test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base",
         f"{INT9R}::test_an_old_tab_revokes_the_forger_and_writes_the_forged_move_back"),
        "lockout (int9-fix review 1 B2): the copy written back is built on the version taken: 'Atomic batch conflict'",
    ),
    # Rule R1: the database is whole or the server does not serve; an upgrade
    # keeps the database (app/whole.py, app/upgrade.py) ----------------------
    Mutant(
        "DBW1", "revert", DATABASE,
        '            if conn not in self._seen_whole:',
        '            if False:',
        (f"{S1W}::test_a_reconnect_looks_before_it_serves",),
        'R1: what MariaDB comes back without is served',
    ),
    Mutant(
        "DBW2", "open", "server/app/main.py",
        '    app.include_router(_router, dependencies=[Depends(whole_database)])\n',
        '    app.include_router(_router)\n',
        (f"{S1W}::test_every_api_route_asks_first_whether_the_database_is_whole",),
        'R1: a refusing server answers by the token first',
    ),
    Mutant(
        "DBW3", "revert", WHOLE,
        '    if cur.rowcount != 1:\n        raise NotWhole(f"the team log ends',
        '    if False:\n        raise NotWhole(f"the team log ends',
        (f"{S1W}::test_a_log_cut_under_a_running_server_is_found_at_the_next_push",),
        'R1: a push judged by a log cut by hand is stored',
    ),
    Mutant(
        "DBW4", "revert", WHOLE,
        '    if cur.rowcount != 1:\n        raise NotWhole(f"the team log ended',
        '    if False:\n        raise NotWhole(f"the team log ended',
        (f"{S1W}::test_records_put_back_onto_a_cut_log_are_not_the_new_truth",),
        'R1: records put onto a log cut by hand make it the truth',
    ),
    Mutant(
        "DBW5", "open", SERVER,
        '                       "append (member.role) instead of adding a second admin",\n        })\n    await whole.log_grew(cur, prepared.before, current)\n',
        '                       "append (member.role) instead of adding a second admin",\n        })\n',
        (f"{S1W}::test_every_change_of_the_team_moves_the_recorded_end",),
        'lockout: an append leaves the recorded end behind, every push after it is refused',
    ),
    Mutant(
        "DBW6", "open", SERVER,
        'uploader_team_admin, lock=True)\n    await whole.log_grew(cur, prepared.before, current)\n',
        'uploader_team_admin, lock=True)\n',
        (f"{S1W}::test_what_a_device_puts_back_after_a_whole_restore_moves_the_recorded_end",),
        'lockout: a put-back leaves the recorded end behind, every push after it is refused',
    ),
    Mutant(
        "DBW7", "revert", WHOLE,
        '    if recorded[0] >= 0 and at_the_end != recorded[1]:\n',
        '    if False:\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[the team log]", f"{S1W}::test_a_database_that_lost_something_is_not_served[the end of the team log]",),
        'R1: a server that lost its team log serves the rest',
    ),
    Mutant(
        "DBW8", "open", WHOLE,
        'at_the_end != recorded[1]:\n',
        'at_the_end is None:\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[another end of the log]",),
        'R1: another log of the same length is served',
    ),
    Mutant(
        "DBW9", "open", WHOLE,
        '    if records != end[0] + 1:\n',
        '    if False:\n',
        (f"{S1W}::test_a_record_lost_in_the_middle_is_found_by_a_worker_that_knows_the_log",),
        'R1: a hole behind the replayed end is served',
    ),
    Mutant(
        "DBW10", "open", WHOLE,
        '    if listed != last:\n',
        '    if False:\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[the last push of the list]",),
        'R1: the list of pushes ends before the last push',
    ),
    Mutant(
        "DBW11", "open", WHOLE,
        '    if last > 0:\n',
        '    if False:\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[the vault objects]",),
        'R1: a server that lost the vault objects serves the rest',
    ),
    Mutant(
        "DBW13", "open", WHOLE,
        '    if lost := (senders | owners) - accounts:\n',
        '    if lost := set():\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[the accounts]", f"{S1W}::test_a_database_that_lost_something_is_not_served[one account]",),
        'takeover: a server that lost its accounts lets the next comer found the team',
    ),
    Mutant(
        "DBW14", "open", WHOLE,
        '    if records and not accounts:\n',
        '    if False:\n',
        (f"{S1W}::test_a_log_and_no_account_at_all_is_refused",),
        'takeover: a team log without any account, the next comer founds a team',
    ),
    Mutant(
        "DBW15", "open", WHOLE,
        '    if lost := owners - senders:\n',
        '    if lost := set():\n',
        (f"{S1W}::test_a_database_that_lost_something_is_not_served[who sent what]",),
        'R1: sync_state (key epochs) lost and served',
    ),
    Mutant(
        "DBW16", "revert", "server/app/main.py",
        '        # one that ended here was started again twice a second.\n        pass\n',
        '        # one that ended here was started again twice a second.\n        raise\n',
        (f"{S1W}::test_a_refusing_worker_stays_and_says_so",),
        'a refusing worker crashes and uvicorn starts it again twice a second',
    ),
    Mutant(
        "DBW17", "open", DATABASE,
        '                if isinstance(exc, NotWhole):\n                    self.refuse(exc)\n',
        '',
        (f"{S1W}::test_a_log_cut_under_a_running_server_is_found_at_the_next_push",),
        'R1: the push is refused and everything else goes on being served',
    ),
    Mutant(
        "DBW18", "open", DATABASE,
        '                if self.instance_id is not None and found != (',
        '                if False and found != (',
        (f"{S1W}::test_a_reconnect_to_another_database_waits_for_a_new_start",),
        "another database under a running worker is served with the old one's keys",
    ),
    Mutant(
        "DBW19", "open", DATABASE,
        '                    self._seen_whole.discard(conn)  # look again before the next use\n',
        '                    pass\n',
        (f"{S1W}::test_a_table_dropped_under_a_running_server_is_found_by_the_request_that_needs_it",),
        'a table dropped under a running server: 500 for good, no reason said',
    ),
    Mutant(
        "DBW20", "revert", WHOLE,
        '    if end != recorded:\n',
        '    if False:\n',
        (f"{S1W}::test_a_log_that_goes_on_after_its_recorded_end_is_not_taken",),
        'a log somebody made longer by hand is served, and every push then refused',
    ),
    Mutant(
        "UP1", "open", DATABASE,
        '        if version is not None and version > upgrade.SCHEMA_VERSION:\n',
        '        if False:\n',
        (f"{S1U}::test_a_database_of_a_newer_sezam_is_refused_and_not_touched",),
        'an older Sezam runs on a newer database',
    ),
    Mutant(
        "UP2", "open", DATABASE,
        '                await upgrade.backup_before_upgrade(self._config, version)\n',
        '                pass\n',
        (f"{S1U}::test_the_backup_comes_before_the_first_step_and_only_for_an_upgrade", f"{S1U}::test_no_step_runs_without_a_good_backup",),
        'an upgrade without a backup',
    ),
    Mutant(
        "UP3", "revert", DATABASE,
        '            await upgrade.run_steps(cur, version or upgrade.FIRST)\n',
        '            pass\n',
        (f"{S1U}::test_an_upgraded_database_has_the_tables_of_a_new_one_and_keeps_its_data",),
        'R1: a database of an older Sezam is refused',
    ),
    Mutant(
        "UP4", "revert", "server/app/upgrade.py",
        '        for statement in step:\n            await cur.execute(statement)\n        await cur.execute("UPDATE server_instance SET schema_version = %s WHERE id = 1", (number,))\n',
        '        for statement in step[-1:] + step[:-1]:\n            await cur.execute(statement)\n            await cur.execute("UPDATE server_instance SET schema_version = %s WHERE id = 1", (number,))\n',
        (f"{S1U}::test_a_server_killed_anywhere_in_a_step_finishes_it_at_its_next_start",),
        'a server killed in a step takes the half of it for the whole',
    ),
    Mutant(
        "UP5", "branch", "server/app/upgrade.py",
        'enumerate(STEPS[version - FIRST:], version + 1)',
        'enumerate(STEPS, FIRST + 1)',
        (f"{S1U}::test_the_steps_run_in_order_and_only_the_missing_ones",),
        'every upgrade runs every step again',
    ),
    Mutant(
        "UP6", "open", DATABASE,
        '        elif lost := sorted(SCHEMA_SHAPE.keys() - tables.keys() - upgrade.new_tables(version)):\n',
        '        elif lost := []:\n',
        (f"{S1U}::test_an_old_database_that_lost_a_table_is_refused_before_anything_changes",),
        'an old database that lost a table is changed before it is refused',
    ),
    Mutant(
        "UP7", "open", DATABASE,
        '            raise NotWhole(f"server_instance has lost its row, while {table} has data")\n',
        '            pass\n',
        (f"{S1U}::test_a_database_that_lost_its_number_is_not_taken_for_a_new_one",),
        'a full database without its number gets a new id and goes on',
    ),
    Mutant(
        "UP8", "revert", "server/app/upgrade.py",
        '    if not numbered or int(row[0]) < FIRST:\n',
        '    if False:\n',
        (f"{S1U}::test_a_database_of_a_trial_version_gets_one_sentence_and_stays_as_it_was",),
        'a database of a trial version is taken for one of this program, or changed',
    ),
    Mutant(
        "UP9", "open", DATABASE,
        '        version = await upgrade.version_of(cur, tables)\n',
        '        await drop_leftovers(cur)\n        version = await upgrade.version_of(cur, tables)\n',
        (f"{S1U}::test_a_database_of_a_trial_version_gets_one_sentence_and_stays_as_it_was",),
        'a database that is refused loses the tables of a restore first',
    ),
    Mutant(
        "UP10", "revert", "server/app/restore.py",
        '    if head["version"] < upgrade.FIRST:\n',
        '    if False:\n',
        ("tests/test_s2_backup.py::test_a_backup_of_a_trial_version_gets_one_sentence_and_nothing_is_touched",),
        'a backup of a trial version stops the service before it is refused, or is served',
    ),
    Mutant(
        "UP11", "revert", "server/app/upgrade.py",
        'STEPS[version - FIRST:], ()',
        'STEPS[version:], ()',
        (f"{S1U}::test_an_upgraded_database_has_the_tables_of_a_new_one_and_keeps_its_data",),
        'the table an upgrade makes counts as a lost one: no database is ever upgraded',
    ),
    Mutant(
        "UP12", "revert", DATABASE,
        '            if await _lacking(cur):\n',
        '            if False:\n',
        ("tests/test_r12_one_current_schema.py::test_an_unfinished_schema_with_a_changed_column_is_refused",),
        'an empty database another version began is numbered as finished, then said to have lost data',
    ),
    Mutant(
        "SB1", "open", "server/app/routers/sync.py",
        'return obj.base_version == version and obj.base_payload_hash == payload_hash',
        'return obj.base_version == version and obj.base_payload_hash in (None, payload_hash)',
        ("tests/test_sync_s1_version_identity.py::test_same_number_other_content_is_a_conflict",),
        'an edit that names its base by the number only goes over a copy it was not made on',
    ),
    Mutant(
        "HS1", "open", "server/app/config.py",
        'if len(hmac_server_secret.encode("utf-8")) < MIN_HMAC_SECRET_BYTES:',
        'if not hmac_server_secret:',
        ("tests/test_r17_server_hardening.py::test_a_short_hmac_secret_stops_the_server",),
        'a server starts with a secret so short that it can be guessed from what it answers',
    ),
    Mutant(
        "NN1", "open", "server/app/database.py",
        '    client_signature BLOB NOT NULL,\n    signature_user_id',
        '    client_signature BLOB,\n    signature_user_id',
        ("tests/test_r12_one_current_schema.py::test_a_column_of_another_type_length_or_nullability_is_refused",),
        'an object can be stored without its signature, and every pull of everybody then fails',
    ),
)

# The server backs itself up and restores with one command (app/backup.py).
S2 = "tests/test_s2_backup.py"
S2B, S2C, S2R = "server/app/backup.py", "server/app/team_changes.py", "server/app/restore.py"
MUTANTS += (
    Mutant(
        "BK1", "revert", 'server/app/upgrade.py',
        '    await backup.before_upgrade(config, version)\n',
        '    backup.before_upgrade\n',
        (f"{S2}::test_an_upgrade_leaves_the_database_of_before_it_in_a_file",),
        'an upgrade leaves no way back',
    ),
    Mutant(
        "BK2", "open", S2B,
        '            if head and now.items() <= head.items():\n                return\n',
        '            pass\n',
        (f"{S2}::test_a_step_that_stopped_half_way_keeps_the_backup_of_before_it",),
        'a half upgraded database is backed up as the one of before',
    ),
    Mutant(
        "BK3", "open", S2B,
        '                if label != "-before-restore":\n                    raise',
        '                if False:\n                    raise',
        (f"{S2}::test_a_database_that_is_not_whole_makes_no_backup_and_is_not_served",),
        'damaged databases push the good backups out, one a day',
    ),
    Mutant(
        "BK4", "open", S2B,
        '            await cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")\n',
        '',
        (f"{S2}::test_a_backup_is_what_one_moment_saw",),
        'a backup with half of a push in it',
    ),
    Mutant(
        "BK5", "open", S2B,
        '                    if line != _LAST + seen.hexdigest().encode() + b"\\n" or source.read(1):\n',
        '                    if False:\n',
        (f"{S2}::test_a_damaged_backup_is_refused_before_anything_is_touched[changed]", f"{S2}::test_a_damaged_backup_is_refused_before_anything_is_touched[with a statement more]",),
        'a changed backup is restored',
    ),
    Mutant(
        "BK6", "open", S2B,
        '            | set(list(of_day.values())[:KEEP_DAILY]) | set(plain[-KEEP_ALWAYS:])\n',
        '            | set(plain[-KEEP_ALWAYS:])\n',
        (f"{S2}::test_what_is_kept",),
        'nothing older than two days is kept',
    ),
    Mutant(
        "BK7", "open", S2B,
        ' | set(plain[-KEEP_ALWAYS:])\n',
        '\n',
        (f"{S2}::test_never_fewer_than_three",),
        'fewer than three backups',
    ),
    Mutant(
        "BK8", "open", S2B,
        '        held += [b for b in some if not b.label][-KEEP_ALWAYS:] + [b for b in some if b.label][-1:]\n',
        '        pass\n',
        (f"{S2}::test_the_last_three_are_not_given_for_a_fourth",),
        'a full disk costs the last three backups',
    ),
    Mutant(
        "BK9", "open", S2B,
        '    if _free(directory) + sum(b.path.stat().st_size for b in may_go) < needed:\n',
        '    if False:\n',
        (f"{S2}::test_a_disk_too_full_for_a_backup_leaves_all_there_are",),
        'old backups are deleted for one that does not fit even so',
    ),
    Mutant(
        "BK10", "open", S2B,
        '                    if _free(directory, part=2) < 0:\n',
        '                    if False:\n',
        (f"{S2}::test_a_disk_that_fills_up_meanwhile_leaves_no_half_backup",),
        'a backup takes the last space from the database',
    ),
    Mutant(
        "BK11", "open", S2B,
        '    held = [hold]\n',
        '    held = []\n',
        (f"{S2}::test_a_full_disk_never_costs_the_backup_that_is_restored",),
        'the restore deletes the backup it restores',
    ),
    Mutant(
        "BK12", "branch", S2B,
        '        if conn is not None and newest(config.backup_dir) == last:\n',
        '        if conn is not None:\n',
        (f"{S2}::test_workers_that_see_the_same_make_one",),
        'every worker makes its own backup',
    ),
    Mutant(
        "BK13", "branch", S2B,
        'time.monotonic() - self.changed_at >= JOIN_S)',
        'True)',
        (f"{S2}::test_ten_changes_of_the_team_make_one_backup",),
        'every change of the team is a backup of its own',
    ),
    Mutant(
        "BK14", "open", S2B,
        '        if (last is None or time.time() - last.made >= DAY_S\n',
        '        if (last is None\n',
        (f"{S2}::test_one_backup_a_day",),
        'one backup, and never another one',
    ),
    Mutant(
        "BK15", "open", S2B,
        'not b.from_the_future and b.head',
        'b.head',
        (f"{S2}::test_a_clock_that_jumped_deletes_nothing_and_stops_nothing",),
        'a wrong clock stops the backups for years',
    ),
    Mutant(
        "BK16", "open", S2B,
        '        except upgrade.FAILURES as exc:\n            hours',
        '        except ZeroDivisionError as exc:\n            hours',
        (f"{S2}::test_a_disk_too_full_for_a_backup_leaves_all_there_are",),
        'one failed backup ends all later ones, and nothing is said',
    ),
    Mutant(
        "BK17", "open", 'server/app/main.py',
        '        tasks.append(asyncio.create_task(backup.keep(db, config)))\n',
        '',
        (f"{S1W}::test_a_serving_worker_runs_its_tasks",),
        'the server makes no backups',
    ),
    Mutant(
        "BK18", "revert", S2B,
        '        await _pour(name, rows, put)\n',
        '        async with rows:\n            await _pour(name, rows, put)\n',
        (f"{S2}::test_mariadb_that_dies_in_the_middle_ends_one_backup_and_not_all_later_ones",),
        'MariaDB restarts once during a backup, and there is never another one',
    ),
    # Review 1 of s1 and s2.
    Mutant(
        "BK19", "revert", S2B,
        '    future = {b for b in found if b.from_the_future}\n',
        '    future = set()\n',
        (f"{S2}::test_a_clock_that_was_wrong_once_costs_no_backup",),
        'one backup made while the clock was ahead costs those of the last days',
    ),
    Mutant(
        "BK20", "open", S2B,
        ' | set(labelled[-1:]) | future)\n',
        ' | set(labelled[-1:]))\n',
        (f"{S2}::test_a_clock_set_back_deletes_nothing_and_not_the_backup_just_made",),
        'a clock set back deletes every backup there is',
    ),
    Mutant(
        "BK21", "open", S2B,
        ' | set(labelled[-1:]) | future)\n',
        ' | future)\n',
        (f"{S2}::test_a_clock_that_is_ahead_leaves_the_way_back_from_the_last_upgrade",),
        'a clock that is ahead deletes the only way back from an upgrade',
    ),
    Mutant(
        "BK22", "revert", S2B,
        '        if b != hold and b.path != final:',
        '        if b != hold:',
        (f"{S2}::test_no_rule_deletes_the_backup_just_made_or_the_one_being_restored",),
        'the backup just made is deleted, and "Made ..." is printed',
    ),
    Mutant(
        "BK23", "open", S2B,
        '        if b != hold and b.path != final:',
        '        if b.path != final:',
        (f"{S2}::test_no_rule_deletes_the_backup_just_made_or_the_one_being_restored",),
        'the backup that is being restored is deleted',
    ),
    Mutant(
        "BK24", "revert", S2B,
        '    for some in (found, [b for b in found if not b.from_the_future]):\n',
        '    for some in (found,):\n',
        (f"{S2}::test_a_full_disk_does_not_cost_the_last_three_for_those_from_the_future",),
        'a full disk costs the last good backups and keeps those of a wrong clock',
    ),
    Mutant(
        "BK25", "branch", S2B,
        '    for some in (found, [b for b in found if not b.from_the_future]):\n',
        '    for some in ([b for b in found if not b.from_the_future],):\n',
        (f"{S2}::test_a_full_disk_and_a_clock_set_back_leave_the_last_three",),
        'a clock set back and a full disk cost every backup there is',
    ),
    Mutant(
        "BK26", "revert", S2B,
        '        if team is None:\n            return  #',
        '        if team is None:\n            pass  #',
        (f"{S2}::test_a_new_empty_database_makes_no_backup_by_itself",),
        'an empty database is the newest good backup and pushes the real ones out',
    ),
    Mutant(
        "BK27", "open", S2B,
        '[] if head["team"] else ["EMPTY: no account in it"]',
        '[]',
        (f"{S2}::test_a_new_empty_database_makes_no_backup_by_itself",),
        'the list does not say that a backup is empty',
    ),
    Mutant(
        "BK28", "revert", S2B,
        '        if pending and size + len(values) > INSERT_BYTES:\n',
        '        if size >= INSERT_BYTES:\n',
        (f"{S2}::test_a_large_row_is_a_statement_of_its_own",),
        'two share links of a member, and no backup can be restored',
    ),
    Mutant(
        "BK29", "open", S2B,
        'now = {"version": version, **await _identity(cur)}',
        'now = {"version": version}',
        (f"{S2}::test_an_upgrade_tried_again_after_the_old_sezam_went_on_makes_another_backup",),
        'the way back from an upgrade loses all since its first try',
    ),
    Mutant(
        "BK30", "revert", S2B,
        '    if (row := await cur.fetchone()) is None:\n',
        '    if (row := await cur.fetchone()) is False:\n',
        (f"{S2}::test_an_old_database_without_its_counter_is_refused_with_a_reason",),
        'the server ends with a TypeError and names no way out',
    ),
    Mutant(
        "BK31", "open", S2B,
        '        verify(part)\n',
        '',
        (f"{S2}::test_a_backup_the_disk_did_not_keep_is_none",),
        'a backup that was never read back is taken for a good one',
    ),
    Mutant(
        "DBW21", "revert", DATABASE,
        '    await cur.execute("SHOW FULL TABLES WHERE Table_type = \'BASE TABLE\'")\n',
        '    await cur.execute("SHOW FULL TABLES")\n',
        (f"{S2}::test_a_view_the_operator_made_is_not_in_the_way",),
        'a view the operator made, and no backup can be restored',
    ),
    Mutant(
        "BK32", "revert", "server/app/main.py",
        'backup.age_hours(db.last_backup)',
        'backup.age_hours(await asyncio.to_thread(backup.newest, db._config.backup_dir))',
        (f"{S2}::test_a_disk_that_hangs_for_longer_stops_no_push",),
        'each check of /health leaves a thread with a network disk that hangs, until no push gets one',
    ),
    Mutant(
        "BK33", "revert", S2B,
        '        last = self.db.last_backup = await asyncio.to_thread(newest, self.config.backup_dir)\n',
        '        last = self.db.last_backup = newest(self.config.backup_dir)\n',
        (f"{S2}::test_a_disk_that_hangs_does_not_hold_the_requests_up",),
        'a network disk that hangs stops the whole server',
    ),
    Mutant(
        "BK34", "revert", S2B,
        '            except OSError as exc:  # somebody protected it, say;',
        '            except ZeroDivisionError as exc:  # somebody protected it, say;',
        (f"{S2}::test_an_old_backup_that_cannot_be_deleted_costs_no_new_one",),
        'one old backup that cannot be deleted, and no restore works',
    ),
    Mutant(
        "TC5", "open", S2C,
        '    if state == [(-1, ""), []]:\n',
        '    if not state[1]:\n',
        (f"{S2}::test_a_database_that_lost_its_accounts_is_no_new_one",),
        'a database that lost its accounts is taken for a new one, in silence',
    ),
    Mutant(
        "BI1", "revert", 'compose.yaml',
        'chown sezam:sezam . && chmod go-w .',
        'chown -R sezam:sezam . && chmod go-w .',
        ("tests/test_deployment.py::test_the_backups_never_stop_the_server_and_a_shared_directory_keeps_its_files",),
        'every file in the directory of the backups gets a new owner',
    ),
    Mutant(
        "BI2", "revert", 'compose.yaml',
        "-exec chmod 600 '{}' +\n        exit 0\n",
        "-exec chmod 600 '{}' +\n",
        ("tests/test_deployment.py::test_the_backups_never_stop_the_server_and_a_shared_directory_keeps_its_files",),
        'a disk for the backups that is read-only stops the whole server',
    ),
    Mutant(
        "BI3", "open", 'compose.yaml',
        'chmod 700 /app/data || exit 1\n',
        'chmod 700 /app/data\n',
        ("tests/test_deployment.py::test_the_backups_never_stop_the_server_and_a_shared_directory_keeps_its_files",),
        'a server without its own data starts, and nobody hears why it fails',
    ),
    Mutant(
        "TC1", "open", S2C,
        'sorted((a["account"], a["login"]) for a in (await _accounts(cur)).values())',
        '[]',
        (f"{S2}::test_a_new_password_makes_a_backup",),
        'the restored server knows only the old password',
    ),
    Mutant(
        "TC2", "open", S2C,
        '"hash": record_hash, "record": record}',
        '"hash": record_hash}',
        (f"{S2}::test_the_file_beside_the_backups_says_who_was_removed",),
        'anybody who can write to the file invents a removal',
    ),
    Mutant(
        "TC3", "open", S2C,
        'if c.isprintable() and c not in "{}" else "?"',
        '',
        (f"{S2}::test_a_name_makes_no_line_of_its_own",),
        "an account's name writes a line about somebody else",
    ),
    Mutant(
        "TC4", "open", S2C,
        '            if file.read(1) != b"\\n":  # a crash left half a line\n                file.write(b"\\n")\n',
        '            pass\n',
        (f"{S2}::test_the_file_is_only_ever_added_to_and_heals_after_a_crash",),
        'the change after a crash is lost in a broken line',
    ),
    Mutant(
        "BR1", "open", DATABASE,
        '                if (await cur.fetchone())[0]:\n                    raise NotWhole("a backup is being restored"',
        '                if False:\n                    raise NotWhole("a backup is being restored"',
        (f"{S2}::test_the_service_serves_nothing_while_a_backup_is_restored",),
        'a push is taken into the database that goes away',
    ),
    Mutant(
        "BR2", "open", S2R,
        '    backup.verify(b.path)\n',
        '',
        (f"{S2}::test_a_damaged_backup_is_refused_before_anything_is_touched[cut]",),
        'the service is stopped for a backup that is damaged',
    ),
    Mutant(
        "BR3", "branch", S2R,
        '    if head["whole"].startswith("no:"):\n',
        '    if False:\n',
        (f"{S2}::test_a_backup_the_server_could_not_serve_is_refused_at_once[says1-not whole]",),
        'the service is stopped for a database that was not whole',
    ),
    Mutant(
        "BR4", "open", S2R,
        '    if head["version"] > upgrade.SCHEMA_VERSION:\n',
        '    if False:\n',
        (f"{S2}::test_a_backup_the_server_could_not_serve_is_refused_at_once[says0-newer Sezam]",),
        "a newer Sezam's backup is poured into an older one",
    ),
    Mutant(
        "BR5", "open", S2R,
        '                if (await cur.fetchone())[0] != was["next_seq"]:\n',
        '                if False:\n',
        (f"{S2}::test_a_write_past_the_stopped_service_stops_the_restore",),
        'what another program wrote during the restore is lost without a word',
    ),
    Mutant(
        "BR6", "open", S2R,
        '                await _swap(cur, NEW, OLD)\n',
        '',
        (f"{S2}::test_a_backup_that_turns_out_not_whole_gives_the_old_database_back",),
        'a backup that cannot be served leaves no database',
    ),
    Mutant(
        "BR7", "open", S2R,
        '                    kept = await backup.write(conn, directory, "-before-restore", hold=b)\n',
        '                    kept = b.path\n',
        (f"{S2}::test_a_restore_brings_the_whole_database_of_then_back",),
        'a restore of the wrong backup cannot be taken back',
    ),
    Mutant(
        "BR8", "open", DATABASE,
        '            await drop_leftovers(cur)\n',
        '            pass\n',
        (f"{S2}::test_a_restore_killed_anywhere_leaves_the_old_or_the_new_database[INSERT INTO `restoring__users`]",),
        'a killed restore holds the disk for good',
    ),
    Mutant(
        "BR9", "open", S2R,
        '        raise BackupError("another restore is running")\n',
        '        pass\n',
        (f"{S2}::test_two_restores_at_once",),
        'two restores at once',
    ),
    Mutant(
        "BR10", "open", S2R,
        '    await cur.execute("RENAME TABLE " + ", ".join(\n        [f"`{name}` TO `{away}{name}`" for name in present] + [',
        '    await cur.execute("RENAME TABLE " + ", ".join([f"`{name}` TO `{away}{name}`" for name in present]))\n    await cur.execute("RENAME TABLE " + ", ".join([',
        (f"{S2}::test_a_restore_brings_the_whole_database_of_then_back",),
        'killed in the middle of a restore: no database',
    ),
    Mutant(
        "BR11", "revert", S2R,
        'db.prepare(conn, cur, backed_up=True, keep=named)',
        'db.prepare(conn, cur, keep=named)',
        (f"{S2}::test_a_backup_of_an_older_sezam_is_upgraded",),
        'the backup of before an upgrade cannot be restored',
    ),
    Mutant(
        "BR12", "open", S2R,
        '            await cur.execute(f"KILL {int(number)}")\n',
        '            pass\n',
        (f"{S2}::test_a_restore_brings_the_whole_database_of_then_back",),
        'a request under way writes into the database that goes away',
    ),
    Mutant(
        "BR13", "open", S2R,
        '    for name in (SCHEMA_LOCK_NAME, backup.LOCK):\n',
        '    for name in (backup.LOCK,):\n',
        (f"{S2}::test_a_start_and_a_backup_wait_for_the_restore_under_way",),
        'a worker that starts drops the tables a restore is filling',
    ),
    Mutant(
        "BR14", "open", S2R,
        '    for name in (SCHEMA_LOCK_NAME, backup.LOCK):\n',
        '    for name in (SCHEMA_LOCK_NAME,):\n',
        (f"{S2}::test_a_start_and_a_backup_wait_for_the_restore_under_way",),
        'a backup of a half restored database',
    ),
    Mutant(
        "BR15", "open", S2R,
        '    raise BackupError("the backup holds a statement that is not one of a backup")\n',
        '    return line\n',
        (f"{S2}::test_a_statement_that_is_none_of_a_backup_is_not_run",),
        'any SQL in a file with a right checksum runs on the present database',
    ),
    Mutant(
        "BR16", "revert", S2R,
        '            except OSError as exc:  # a full disk, say;',
        '            except ZeroDivisionError as exc:  # a full disk, say;',
        (f"{S2}::test_a_restore_that_worked_says_so_when_the_readable_file_cannot_be_written",),
        'a restore that worked says that it failed, and not what to do now',
    ),
)

# A password changed since the backup, back out of team-changes.log (package 3.0).
LR = "tests/test_s2_login_records.py"
MUTANTS += (
    Mutant(
        "LR1", "open", S2C,
        'entry["at"] >= since_ms)]',
        'True)]',
        (f"{LR}::test_a_file_that_is_older_than_the_database_changes_nothing",),
        'a file that does not know the password in the database takes it for an old one',
    ),
    Mutant(
        "LR2", "open", S2C,
        'in _newer(lines, here, since * 1000)]',
        'in _newer(lines, here, since * 1000) if _["at"] >= since * 1000]',
        (f"{LR}::test_a_clock_set_back_hides_no_removal",),
        'a clock set back hides who was removed since the backup',
    ),
    Mutant(
        "LR3", "open", S2C,
        'if entry.get("sum") == _sum(entry) else None',
        'if "sum" in entry else None',
        (f"{LR}::test_a_line_with_one_wrong_character_is_no_login",),
        'one wrong character in the file, and no password opens the account',
    ),
    Mutant(
        "LR4", "branch", S2C,
        '    except ValueError:\n        return None\n',
        '    except ZeroDivisionError:\n        return None\n',
        (f"{LR}::test_a_login_that_does_not_fit_changes_nothing_and_is_named[_not_as_it_was_written]",),
        'one line of nonsense stops the restore',
    ),
    Mutant(
        "LR5", "open", S2C,
        'if (new.signing_pk, new.encryption_pk) != (now["signing_pk"], now["encryption_pk"]):',
        'if new.signing_pk != now["signing_pk"]:',
        (f"{LR}::test_a_login_that_does_not_fit_changes_nothing_and_is_named[_another_encryption_key]",),
        "a keypair that is not the account's in the database",
    ),
    Mutant(
        "LR6", "open", S2C,
        'if (new.signing_pk, new.encryption_pk) != (now["signing_pk"], now["encryption_pk"]):',
        'if new.encryption_pk != now["encryption_pk"]:',
        (f"{LR}::test_a_login_that_does_not_fit_changes_nothing_and_is_named[_other_identity_keys]",),
        "a keypair that is not the account's in the database",
    ),
    Mutant(
        "LR7", "open", S2C,
        'if key is None:\n            return None\n        if (key.version, key.payload_hash)',
        'if key is None:\n            continue\n        if (key.version, key.payload_hash)',
        (f"{LR}::test_a_login_that_does_not_fit_changes_nothing_and_is_named[_without_a_key]",),
        'a private folder stays under the old password and nobody opens it again',
    ),
    Mutant(
        "LR8", "open", S2C,
        'if key.version <= mine["version"] or not checked[id(key)].verified.get(signer):',
        'if key.version <= mine["version"]:',
        (f"{LR}::test_a_login_that_does_not_fit_changes_nothing_and_is_named[_a_key_somebody_wrote]",),
        'a key nobody signed gets into the database',
    ),
    Mutant(
        "LR9", "open", S2C,
        'if key.version <= mine["version"] or not checked[id(key)].verified.get(signer):\n            return None\n',
        'if key.version <= mine["version"]:\n            continue\n        if not checked[id(key)].verified.get(signer):\n            return None\n',
        (f"{LR}::test_a_key_as_new_as_the_newer_one_is_not_given_up",),
        'a key that stays under another password than the keypair',
    ),
    Mutant(
        "LR9b", "revert", S2C,
        '        if (key.version, key.payload_hash) == (mine["version"], mine["payload_hash"]):',
        '        if (key.version, key.payload_hash) == (mine["version"], mine["payload_hash"]) and checked[id(key)].verified.get(signer):',
        (f"{LR}::test_a_key_no_password_opens_brings_the_leaked_one_not_back[True]",),
        'one damaged key, and a restore brings the leaked password back',
    ),
    Mutant(
        "LR10", "branch", S2C,
        'if (key.version, key.payload_hash) == (mine["version"], mine["payload_hash"]):\n',
        'if False:\n',
        (f"{LR}::test_a_key_the_password_change_left_as_it_was_is_no_obstacle",),
        'one key nobody can open, and the leaked password is back',
    ),
    Mutant(
        "LR11", "branch", S2C,
        'in reversed(_newer(',
        'in list(_newer(',
        (f"{LR}::test_the_last_of_several_passwords_is_the_one",),
        'not the last password comes back, but the first one since the backup',
    ),
    Mutant(
        "LR12", "open", S2C,
        'epoch = max(new.epoch, now["epoch"] + 1)',
        'epoch = new.epoch',
        (f"{LR}::test_the_number_of_the_key_change_never_repeats",),
        'a device takes other keys for its own: the number is one it had',
    ),
    Mutant(
        "LR13", "open", S2C,
        ' + epoch - now["epoch"]\n',
        ' + 1\n',
        (f"{LR}::test_the_last_of_several_passwords_is_the_one",),
        'a session opened with a password that is dead goes on',
    ),
    Mutant(
        "LR14", "open", S2C,
        '            if next_seq > first:\n',
        '            if False:\n',
        (f"{LR}::test_the_new_password_stays_and_the_leaked_one_is_dead",),
        'no device learns that its keys are sealed anew',
    ),
    Mutant(
        "LR15", "open", S2C,
        '        await cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")\n',
        '',
        (f"{LR}::test_a_line_is_never_of_two_passwords",),
        'a line with the keypair of one password and the keys of another',
    ),
    Mutant(
        "LR16", "open", S2C,
        '            await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")\n            first = next_seq = int((await cur.fetchone())[0])\n            now_ms, who = int(time.time() * 1000), []\n            for now, new, keys in await _found(cur, lines):\n',
        '            seen = await _found(cur, lines)\n            await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")\n            first = next_seq = int((await cur.fetchone())[0])\n            now_ms, who = int(time.time() * 1000), []\n            for now, new, keys in seen:\n',
        (f"{LR}::test_a_password_changed_while_the_file_is_looked_at_stays",),
        'a password changed this moment is overwritten',
    ),
    Mutant(
        "LR18", "open", S2C,
        'older = account["login"] in hashes or ',
        'older = ',
        (f"{LR}::test_the_way_out_holds_when_the_database_of_before_was_there_for_a_moment",),
        'a wrong backup and a restore, and the password nobody knows is back',
    ),
    Mutant(
        "LR19", "branch", S2C,
        'except (ValueError, RecursionError):',
        'except ValueError:',
        (f"{LR}::test_no_line_stops_a_start",),
        'one line stops every start of the server',
    ),
    Mutant(
        "LR20", "branch", S2B,
        '        await team_changes.put_back(conn, team_changes.entries(directory))\n',
        '',
        (f"{LR}::test_the_background_task_finds_an_older_database_under_a_running_server",),
        'an older disk under a running server brings the leaked password back',
    ),
    Mutant(
        "LR21", "branch", S2B,
        '        self.noted = None  # the next look goes over the file again\n',
        '',
        (f"{LR}::test_the_background_task_finds_an_older_database_under_a_running_server",),
        'an older disk under a running server brings the leaked password back',
    ),
    Mutant(
        "LR22", "branch", S2B,
        'timeout=NOTE_WAIT_S)',
        'timeout=None)',
        (f"{LR}::test_a_hanging_disk_stops_no_password_change_and_holds_one_thread",),
        'a disk that hangs stops every password change',
    ),
    Mutant(
        "LR23", "open", S2B,
        '_note(self.config, NOTE_WAIT_S)',
        '_note(self.config)',
        (f"{LR}::test_it_waits_for_another_that_writes_the_file_just_now",),
        'of two passwords changed in one moment the second is lost with the database',
    ),
    Mutant(
        "LR24", "branch", S2B,
        'keeper = db.keeper = Keeper(',
        'keeper = Keeper(',
        (f"{LR}::test_a_server_that_runs_writes_it_down_at_once",),
        'a password changed in the last 15 seconds is lost with the database',
    ),
    Mutant(
        "LR25", "open", "server/app/routers/sync.py",
        'if req.key_rotation is not None and db.keeper is not None:',
        'if False:',
        (f"{LR}::test_the_login_is_in_the_file_before_the_change_is_answered",),
        'a password changed in the last 15 seconds is lost with the database',
    ),
    Mutant(
        "LR26", "open", DATABASE,
        '        return await self._newer_logins(conn, keep)\n',
        '        return []\n',
        (f"{LR}::test_the_new_password_stays_and_the_leaked_one_is_dead",),
        'a restore brings the leaked password back',
    ),
    Mutant(
        "LR27", "branch", DATABASE,
        'self._config.backup_dir), FILE_WAIT_S)',
        'self._config.backup_dir), None)',
        (f"{LR}::test_a_file_on_a_disk_that_hangs_stops_no_start",),
        'a disk for the backups that hangs stops the whole server',
    ),
    Mutant(
        "LR28", "branch", DATABASE,
        '        except (OSError, pymysql.err.MySQLError) as exc:\n            logger.error("Whether',
        '        except ZeroDivisionError as exc:\n            logger.error("Whether',
        (f"{LR}::test_a_file_that_cannot_be_read_stops_no_start_and_is_read_later",),
        'a disk for the backups with an error stops the whole server',
    ),
    Mutant(
        "LR29", "open", S2R,
        'if Backup(kept, 0, "").head["whole"] == "yes":',
        'if True:',
        (f"{LR}::test_a_damaged_database_is_not_written_down_before_a_restore",),
        'a damaged database cannot be replaced by a backup',
    ),
    Mutant(
        "LR30", "branch", S2R,
        'await team_changes.write_new(conn, directory, settled=())',
        'pass',
        (f"{LR}::test_a_full_disk_does_not_stop_a_password_change",),
        'a password the full disk did not take is lost with the restore',
    ),
    Mutant(
        "LR31", "open", S2C,
        '            await conn.rollback()  # nothing any more after the commit\n',
        '            pass\n',
        (f"{LR}::test_an_error_in_the_middle_leaves_no_half_of_a_login",),
        'the keypair of one password and the keys of another: nobody opens the vault',
    ),
    Mutant(
        "LR32", "open", S2C,
        ' or account["epoch"] < last.get("epoch", 0)\n',
        '\n',
        (f"{LR}::test_an_image_from_before_the_file_began_is_not_the_newer_one",),
        'an old disk image and a restore, and the leaked password is back',
    ),
    Mutant(
        "LR33", "open", DATABASE,
        'if line[1].get("account") not in keep]',
        'if not keep]',
        (f"{LR}::test_the_way_out_for_one_brings_nobody_elses_leaked_password_back",),
        "one person's way out gives everybody the leaked password back",
    ),
    Mutant(
        "LR34", "branch", DATABASE,
        'if line[1].get("account") not in keep]',
        ']',
        (f"{LR}::test_the_way_out_for_one_brings_nobody_elses_leaked_password_back",),
        'the way out leads nowhere: the password nobody knows stays',
    ),
    Mutant(
        "LR35", "branch", S2R,
        'await team_changes.write_new(conn, directory, settled=named)',
        'pass',
        (f"{LR}::test_the_way_out_for_one_brings_nobody_elses_leaked_password_back",),
        'at the next start the password nobody knows is back',
    ),
    Mutant(
        "LR36", "open", S2R,
        'await team_changes.write_new(conn, directory, settled=named)',
        'await team_changes.write_new(conn, directory)',
        (f"{LR}::test_the_way_out_for_one_loses_nobody_elses_when_the_others_cannot_be_put_back_yet",),
        "one person's way out and a short error, and somebody else's leaked password is the last one for good",
    ),
    Mutant(
        "LR37", "branch", S2R,
        'await team_changes.write_new(conn, directory, settled=named)',
        'await asyncio.gather(team_changes.write_new(conn, directory, settled=named), return_exceptions=True)',
        (f"{LR}::test_a_full_disk_and_the_way_out_was_not_taken",),
        'at the next start the password nobody knows is back, and nobody was told',
    ),
    Mutant(
        "LR38", "branch", S2R,
        'if unknown := [name for name in names if name not in there]:',
        'names = [name for name in names if name in there]\n    if unknown := []:',
        (f"{LR}::test_the_operators_command_takes_several_names_and_only_those_it_knows",),
        'a name with a slip of the pen, and nobody is told that his password was not taken back',
    ),
    Mutant(
        "LR39", "branch", S2R,
        ' WHERE encrypted_keypair IS NOT NULL"',
        '"',
        (f"{LR}::test_the_operators_command_takes_several_names_and_only_those_it_knows",),
        'an account is left without any password',
    ),
)

# R13 lost grant (A): members removed while the server's log did not name them.
RU = "tests/test_r13_removal_unnamed.py::"
RUS = "tests/test_r13_removal_unnamed_server.py::"
RU_PY = "src/sezam/vault/unnamed_removal.py"
RU_JS = "web/static/js/app.js"
RU_TL = "web/static/js/teamlog.js"
RU_DART = "mobile/lib/services/team_log_client.dart"
MUTANTS += (
    Mutant(
        "RU4", "revert", "src/sezam/vault/revocation.py",
        "            _remove_unnamed(vault, client, team, user_id)\n",
        "            client.revoke_user(user_id)\n",
        (RU + "test_a_member_the_log_does_not_name_reads_nothing_after_the_removal[short desktop]",),
        "leak: a removal the log cannot name leaves no record, and the desktop re-keys nothing",
    ),
    Mutant(
        "RU5", "revert", "src/sezam/vault/sync_apply.py",
        "unnamed_removal.goes_with_their_rekey(self, team, created_by, user_id, dek_id)\n",
        "created_by == self._user_id and target is not None and not target.active\n",
        (RU + "test_another_admins_grant_on_the_folders_own_key_goes_too[grant not pulled]",),
        "leak: another admin's lost grant is kept for the log, not taken for the re-key of the member's removal",
    ),
    Mutant(
        "RU6", "revert", "src/sezam/vault/sync_writers.py",
        "            return obj.get(\"parent_ref\") in team.dek_index and unnamed_removal.goes_with_their_rekey(\n"
        "                self, team, self._signer_id(obj), obj.get(\"target_user_id\") or \"\", obj[\"parent_ref\"])\n",
        "            target = team.members.get(obj.get(\"target_user_id\") or \"\")\n"
        "            return target is not None and not target.active and self._signer_id(obj) == self._user_id\n",
        (RU + "test_another_admins_grant_on_the_folders_own_key_goes_too[grant pulled]",),
        "leak: the envelope refused before the removal is not judged again",
    ),
    Mutant(
        "RU7", "open", RU_PY,
        "    return user_id in unnamed(client._db) and _opens(client, dek_id)\n",
        "    return _opens(client, dek_id)\n",
        (RU + "test_a_grant_the_log_lost_is_kept_for_a_member_nobody_removed",),
        "a member nobody removed loses the grant this device keeps until the log names them",
    ),
    Mutant(
        "RU8", "open", RU_PY,
        "    return user_id in unnamed(client._db) and _opens(client, dek_id)\n",
        "    return user_id in unnamed(client._db)\n",
        (RU + "test_an_envelope_on_a_key_this_device_does_not_open_is_left_alone",),
        "lockout (review 1 B6): a re-key is owed of a key this device does not open",
    ),
    Mutant(
        "RU9", "open", RU_PY,
        "    if not _opens(client, current):\n"
        "        return\n",
        "",
        (RU + "test_an_envelope_on_a_key_this_device_does_not_open_is_left_alone",),
        "lockout (review 1 B6): so is one for a lost key behind it",
    ),
    Mutant(
        "RU10", "revert", RU_PY,
        "behind.get(envelope_id, current)",
        "current",
        (RU + "test_another_admins_lost_grant_goes_with_the_removal[grant pulled]",),
        "the folder is re-keyed again whenever the envelope comes",
    ),
    Mutant(
        "RU11", "revert", "src/sezam/vault/sync_apply.py",
        "            self._db.set_meta_json(UNKNOWN_KEY_ENVELOPES_META, waiting)\n"
        "            unnamed_removal.note_received_behind(self, team, obj_id, dek_id, user_id)\n",
        "            self._db.set_meta_json(UNKNOWN_KEY_ENVELOPES_META, waiting)\n",
        (RU + "test_another_admins_lost_grant_goes_with_the_removal[grant not pulled]",),
        "leak: an envelope on a lost key that comes after the removal re-keys nothing",
    ),
    Mutant(
        "RU12", "revert", "src/sezam/vault/revocation.py",
        '    unnamed_removal.note_removed_keys(client, team, user_id)\n'
        '    status = ',
        '    status = ',
        (RU + 'test_another_admins_lost_grant_goes_with_the_removal[grant pulled]',),
        'leak: nor does one that came before it',
    ),
    Mutant(
        "RU13", "revert", "src/sezam/vault/revocation.py",
        "            unnamed_removal.note_removed_keys(client, team, user_id)\n"
        "            _handover",
        "            _handover",
        (RU + "test_a_named_members_lost_grant_on_a_lost_key",),
        "leak (review 1 B4): nor does one of a member the log names",
    ),
    Mutant(
        "RU14", "revert", "src/sezam/vault/lost_rekey_record.py",
        "tagged & (stale | unnamed_removal.unnamed(db))",
        "tagged & stale",
        (RU + "test_a_folder_the_log_lost_with_them_is_not_frozen[short desktop]",),
        "freeze (review 1 B1): a folder the log lost with the member is logged with its old key, and no write to it lands",
    ),
    Mutant(
        "RU15", "revert", "src/sezam/vault/team_log_fork.py",
        "sorted(given_up(db) | moot | _settled",
        "sorted(given_up(db) | _settled",
        (RU + "test_another_member_who_saw_the_lost_part_follows[laptop]",),
        "lockout (review 1 B2): a member who saw the lost grants waits for them for good",
    ),
    Mutant(
        "RU16", "open", RU_PY,
        ' and data["user_id"] in removed\n',
        '\n',
        (RU + 'test_another_member_still_waits_for_the_other_lost_changes[laptop]',),
        'R16-H1: a device follows a log that lost what somebody else was given',
    ),
    Mutant(
        "RU17", "revert", "src/sezam/vault/team_log_fork.py",
        "            or body[\"type\"] == \"member.remove\" and body[\"data\"][\"user_id\"] in unnamed])\n",
        "            ])\n",
        (RU + "test_a_readmission_the_log_lost_is_not_made_again[laptop]",),
        "the laptop lets them in again when the lost part removed them once before",
    ),
    Mutant(
        "RU18", "branch", "src/sezam/vault/team_log_fork.py",
        "unnamed_removal.pairs(teamlog.parse_body(record[\"body\"]) for record in records)",
        "unnamed_removal.pairs(body for _record, body in made)",
        (RU + "test_a_readmission_lost_right_after_one_the_pair_repeats[laptop]",),
        "so when the fork lies between the two records of the removal",
    ),
    Mutant(
        "RU19", "revert", "src/sezam/vault/team_log_local.py",
        " or kind == \"member.add\" and \"_seen\" not in data\n",
        "\n",
        (RU + "test_a_grant_queued_before_the_removal_goes_with_it",
         RU + "test_no_device_lets_them_in_again[laptop-honest]",),
        "leak (review 1 B3): a member.add queued again before the removal goes out after it",
    ),
    Mutant(
        "RU20", "open", "src/sezam/vault/team_log_local.py",
        " and \"_seen\" not in data\n",
        "\n",
        ("tests/test_review10_team_queue.py",
         "tests/test_r18_m5_retry_drops_moot.py",
         "tests/test_r13_stale_team_change_while_rotation_waits.py",),
        "a user's own waiting member.add vanishes, where the core refuses it and says why",
    ),
    Mutant(
        "RU21", "revert", "src/sezam/vault/team_log_local.py",
        "\n"
        "                    or kind == \"member.role\")\n",
        ")\n",
        (RU + "test_a_hand_over_to_the_removed_member_goes_whole[laptop]",),
        "the hand-over to the removed member takes the other lost changes with it",
    ),
    Mutant(
        "RU22", "revert", "src/sezam/vault/team_log_local.py",
        "user_id == own_id and batch in handed - {None}:",
        "False:",
        (RU + "test_a_hand_over_to_the_removed_member_goes_whole[laptop]",),
        "half of the hand-over is made again: no admin, refused with the rest",
    ),
    Mutant(
        "RU23", "revert", "src/sezam/vault/team_log_local.py",
        "{\"_seen\": \"removed\" if user_id in removed_here else seen(user_id), **data}",
        "{**data, \"_seen\": \"removed\" if user_id in removed_here else seen(user_id)}",
        (RU + "test_a_waiting_removal_is_not_refused_when_another_device_made_it",),
        "a waiting removal is set aside once another device let them in and removed them",
    ),
    Mutant(
        "RU24", "open", "src/sezam/vault/revocation.py",
        '(status in (None, "pending") and not holds_a_key):',
        'False:',
        (RU + 'test_an_invitation_nobody_approved_leaves_no_record[short desktop]',),
        'an invitation nobody approved leaves a record in the log',
    ),
    Mutant(
        "RU25", "revert", "src/sezam/vault/revocation.py",
        "        keep_aside(vault.db, pair, refusal)\n",
        "        pass\n",
        (RU + "test_a_removal_the_log_does_not_take_is_said_and_rekeyed",),
        "a removal the log does not take leaves no trace on the device",
    ),
    Mutant(
        "RU26", "revert", "src/sezam/vault/revocation.py",
        "    if refusal is None:\n"
        "        _forget_set_aside_removals(vault, user_id)\n"
        "        return\n"
        "    client.revoke_user(user_id)\n",
        "    return\n",
        (RU + "test_a_removal_the_log_does_not_take_is_said_and_rekeyed",),
        "a removal the log does not take is reported as made",
    ),
    Mutant(
        "RU27", "open", RU_PY,
        "        if body[\"type\"] == \"member.add\":\n"
        "            found.discard(body[\"data\"][\"user_id\"])\n",
        "",
        (RU + "test_letting_them_in_again_gives_them_the_keys",),
        "a member let in again stays one the log did not name",
    ),
    Mutant(
        "RU28", "revert", "src/sezam/vault/revocation.py",
        "        _forget_set_aside_removals(vault, user_id)\n        return\n",
        "        return\n",
        (RU + "test_a_removal_the_log_does_not_take_is_said_and_rekeyed[still unnamed-an older server]",),
        "the refused removal stays aside once the log holds it, and withholds the keys from the member let in again",
    ),
    Mutant(
        "RU29", "revert", "src/sezam/vault/revocation.py",
        "            _forget_set_aside_removals(vault, user_id)\n        elif",
        "        elif",
        (RU + "test_a_removal_the_log_does_not_take_is_said_and_rekeyed[named meanwhile-an older server]",),
        "so when the log named the member meanwhile",
    ),
    Mutant(
        "RU30", "revert", "src/sezam/vault/revocation.py",
        '    if (status in (None, "revoked")) if known else',
        '    if True if known else',
        (RU + 'test_a_member_the_log_removed_once_is_removed_again[short desktop]',),
        'leak: a member let in again in the lost part, whom the log holds as removed, is let in once more',
    ),
    Mutant(
        "RU31", "open", "src/sezam/vault/revocation.py",
        '    if (status in (None, "revoked")) if known else',
        '    if False if known else',
        (RU + 'test_a_member_the_log_removed_once_is_removed_again[short desktop]',),
        'a removal the log and the server both hold is signed again',
    ),
    Mutant(
        "RU32", "revert", "src/sezam/vault/revocation.py",
        '(status in (None, "pending") and not holds_a_key):',
        '(status in (None, "pending")):',
        (RU + 'test_an_account_that_holds_a_key_is_no_invitation[short desktop-pending]',),
        'leak (review 2 B4): a member the server calls an invitation is revoked without a record, and nothing is re-keyed',
    ),
    Mutant(
        "RU33", "open", "src/sezam/vault/revocation.py",
        '(status in (None, "pending") and not holds_a_key):',
        '(status == "pending" and not holds_a_key):',
        (RU + 'test_an_account_nobody_knows_leaves_no_record[short desktop]',),
        'an id neither the log nor the server knows, and which holds no key, gets a record in the log',
    ),
    Mutant(
        "RU34", "revert", "src/sezam/vault/revocation.py",
        'vault.db.fetchone("SELECT 1 FROM access_envelopes WHERE user_id = ?", (user_id,)) or any(',
        'any(',
        (RU + 'test_wherever_the_device_keeps_their_envelope[stored]',),
        'so when the device stores their envelope',
    ),
    Mutant(
        "RU35", "revert", "src/sezam/vault/revocation.py",
        '(LOG_REFUSED_ENVELOPES_META, UNKNOWN_KEY_ENVELOPES_META)\n'
        '        for obj in',
        '(LOG_REFUSED_ENVELOPES_META,)\n'
        '        for obj in',
        (RU + 'test_wherever_the_device_keeps_their_envelope[with an unknown key]',),
        'so when it waits for a key the log does not know',
    ),
    Mutant(
        "RU36", "revert", "src/sezam/vault/revocation.py",
        'keys = teamlog.removal_keys(user_id) if known is None else {',
        'keys = client._request("GET", f"/api/users/{user_id}/keys", auth=True) if known is None else {',
        (RU + 'test_half_of_the_removal_gives_nobody_a_key[short desktop]', RU + "test_a_wrong_answer_about_the_keys_reaches_no_record[short desktop-Erik's]",),
        "leak and lockout (review 2 B1, B2): the server's word for the removed account's keys is in the log for good",
    ),
    Mutant(
        "RU37", "open", "src/sezam/vault/revocation.py",
        'keys = teamlog.removal_keys(user_id) if known is None else {',
        'keys = teamlog.removal_keys(user_id) if True else {',
        (RU + 'test_a_member_the_log_removed_once_is_removed_again[short desktop]',),
        'a member the log named loses the keys it named: they are retired',
    ),
    Mutant(
        "RU38", "revert", "src/sezam/vault/revocation.py",
        '    unnamed_removal.refuse_half_a_removal(projected, user_id)\n',
        "",
        (RU + 'test_half_of_the_removal_gives_nobody_a_key[short desktop]',),
        'half a removal: a share to the removed member is taken as made',
    ),
    Mutant(
        "RU39", "revert", "src/sezam/vault/team_migration.py",
        '    unnamed_removal.refuse_half_a_removal(state, user_id)\n',
        "",
        (RU + 'test_half_of_the_removal_gives_nobody_a_key[short desktop]',),
        'half a removal: the role goes to an account whose keys nobody holds',
    ),
    Mutant(
        "RU40", "revert", "src/sezam/teamlog.py",
        'is not None and member.active:\n'
        '        return None  # the log names them now',
        'is not None and False:\n'
        '        return None  # the log names them now',
        (RU + 'test_a_removal_made_again_when_the_log_names_them[laptop]',),
        'lockout: a removal made again is set aside when the log names the member (member_exists)',
    ),
    Mutant(
        "RU41", "open", "src/sezam/vault/team_log_local.py",
        'teamlog.member_with_keys(state, user_id) if trusted',
        'state.members.get(user_id) if trusted',
        (RU + 'test_a_wrong_answer_about_the_keys_reaches_no_record[short desktop-made up]',),
        'keys nobody holds decide whose signature is right',
    ),
    Mutant(
        "RU42", "open", "src/sezam/vault/sync_client.py",
        'teamlog.member_with_keys(state, user_id) if trusted',
        'state.members.get(user_id) if trusted',
        (RU + 'test_a_wrong_answer_about_the_keys_reaches_no_record[short desktop-made up]',),
        'a new device pins keys nobody holds',
    ),
    Mutant(
        "RU43", "revert", RU_PY,
        '        if gave or body["type"] == "member.role" and data["user_id"] == author == handed_by:\n',
        '        if gave:\n',
        (RU + 'test_another_member_who_saw_the_hand_over_follows[laptop]',),
        'lockout (review 2 B3): a member who saw the hand-over waits for its other half for good',
    ),
    Mutant(
        "RU44", "open", RU_PY,
        'author if gave and data.get("role") == "admin" else None',
        'author if data.get("role") == "admin" else None',
        (RU + 'test_half_a_hand_over_to_a_member_still_there_is_waited_for[laptop]',),
        'half of a hand-over to a member nobody removed is given up',
    ),
    Mutant(
        "RU45", "revert", "server/app/team_log.py",
        '        if index not in unnamed:\n'
        '            await _check_against_users(cur, body, pending_identity, step)\n',
        '        await _check_against_users(cur, body, pending_identity, step)\n',
        (RUS + 'test_the_removal_is_taken_whatever_the_users_table_says[append-active]', RU + 'test_a_member_the_log_does_not_name_reads_nothing_after_the_removal[short desktop]',),
        "the server refuses the removal: the keys are not the account's",
    ),
    Mutant(
        "RU46", "revert", "server/app/team_log.py",
        '        if index not in unnamed:\n'
        '            await _check_against_users(cur, body, None, step, history=True)\n',
        '        await _check_against_users(cur, body, None, step, history=True)\n',
        (RUS + 'test_the_removal_is_taken_whatever_the_users_table_says[restore-pending]',),
        'a server that lost the removal does not take it back',
    ),
    Mutant(
        "RU47", "revert", "server/app/team_log.py",
        '([v for i, v in enumerate(values) if i not in unnamed] for values in (bodies, steps))',
        '(bodies, steps)',
        (RUS + 'test_the_removal_is_taken_whatever_the_users_table_says[restore-active]',),
        'so: keys the account does not sign in with',
    ),
    Mutant(
        "RU48", "open", "server/app/team_log.py",
        'nobodys and restore if after is None',
        'nobodys if after is None',
        (RUS + 'test_nothing_else_is_taken_on_keys_the_account_does_not_hold[alone]',),
        'an append names a member on keys nobody holds',
    ),
    Mutant(
        "RU49", "revert", "server/app/team_log.py",
        'nobodys and restore if after is None',
        'False if after is None',
        (RUS + 'test_a_restore_in_parts_brings_it_back[1]',),
        'a restore whose part ends between the two records is refused for good',
    ),
    Mutant(
        "RU50", "open", "server/app/team_log.py",
        '            after["type"] == "member.remove" and after["data"]["user_id"] == member_id)\n',
        '            after["type"] == "member.remove")\n',
        (RUS + 'test_nothing_else_is_taken_on_keys_the_account_does_not_hold[somebody else removed next]',),
        'so when somebody else is removed next',
    ),
    Mutant(
        "RU51", "open", "server/app/team_log.py",
        ' and (nobodys or keys == named.get(member_id)):',
        ':',
        (RUS + 'test_nothing_else_is_taken_on_keys_the_account_does_not_hold[other keys]',),
        "keys that are somebody's, but not the account's, are in the log",
    ),
    Mutant(
        "RU52", "revert", "server/app/team_log.py",
        '(nobodys or keys == named.get(member_id))',
        'nobodys',
        (RUS + 'test_a_member_removed_before_is_removed_again_on_the_logs_own_keys',),
        'a member the log removed once, whose keys changed in the lost part, cannot be removed again',
    ),
    Mutant(
        "RUw1", "revert", RU_JS,
        "new Set([...ledger.givenUp, ...removals.moot, ",
        "new Set([...ledger.givenUp, ",
        (RU + "test_another_member_who_saw_the_lost_part_follows[page]",),
        "lockout (review 1 B2), page: a member's page waits for the lost grants for good",
    ),
    Mutant(
        "RUw2", "open", RU_TL,
        'const gave = given.includes(type) && out.has(data.user_id);',
        'const gave = given.includes(type);',
        (RU + 'test_another_member_still_waits_for_the_other_lost_changes[page]',),
        'page: it follows a log that lost what somebody else was given',
    ),
    Mutant(
        "RUw3", "revert", RU_TL,
        "if (unnamed || !known",
        "if (!known",
        (RU + "test_a_readmission_the_log_lost_is_not_made_again[page]",),
        "page: it lets them in again when the lost part removed them once before",
    ),
    Mutant(
        "RUw4", "branch", RU_TL,
        "const before = theirs[i - 1]?.[1];",
        "const before = i && !both.has(theirs[i - 1][0]) ? theirs[i - 1][1] : null;",
        (RU + "test_a_readmission_lost_right_after_one_the_pair_repeats[page]",),
        "page: so when the fork lies between the two records of the removal",
    ),
    Mutant(
        "RUw5", "revert", RU_JS,
        "const remake = removals.remakes(take.follow.remake);",
        "const { remake } = take.follow;",
        (RU + "test_a_readmission_the_log_lost_is_not_made_again[page]",
         RU + "test_a_hand_over_to_the_removed_member_goes_whole[page]",),
        "page: lost changes for the removed member are made again",
    ),
    Mutant(
        "RUw6", "revert", RU_TL,
        "!(handed && type === 'member.role' && data.user_id === userId && data.role !== 'admin')",
        "true",
        (RU + "test_a_hand_over_to_the_removed_member_goes_whole[page]",),
        "page: half of the hand-over is made again",
    ),
    Mutant(
        "RUw7", "open", RU_TL,
        "if (unnamed || !known.has(changeKey(body))) ",
        "",
        (RU + "test_a_readmission_past_a_removal_the_log_names_is_made_again_as_before[page]",),
        "page: a readmission is left out for a removal this account made itself before it",
    ),
    Mutant(
        "RUw8", "revert", RU_JS,
        '        plan = webTeamRekeyPlan(team, revokedUserId, _sodium, true);\n',
        "",
        (RU + 'test_a_member_the_log_does_not_name_reads_nothing_after_the_removal[new tab]', RU + 'test_the_laptop_does_not_let_them_in_again[new tab-laptop behind-honest]',),
        'leak: the page removes a member the log does not name without a record',
    ),
    Mutant(
        "RUw9", "open", RU_JS,
        "        : (!status || status === 'pending') && !revokedEnvelopes.length;",
        '        : false;',
        (RU + 'test_an_invitation_nobody_approved_leaves_no_record[new tab]',),
        'page: an invitation nobody approved leaves a record in the log',
    ),
    Mutant(
        "RUw10", "revert", RU_JS,
        "        if (behind && Object.hasOwn(team.folders, behind)",
        "        if (false && Object.hasOwn(team.folders, behind)",
        (RU + "test_the_page_removes_another_admins_lost_grant",),
        "leak, page: a lost key whose archive opens the current one re-keys nothing",
    ),
    Mutant(
        "RUw11", "open", RU_JS,
        " &&\n"
        "                view.deks[TL.currentKey(team, behind)]) logFolders.push(behind);",
        ") logFolders.push(behind);",
        (RU + "test_the_page_removes_a_member_whose_folder_it_cannot_rekey",),
        "page: a member cannot be removed for a re-key the page cannot build",
    ),
    Mutant(
        "RUw12", "revert", "web/static/js/app.js",
        "known ? (!status || status === 'revoked')",
        'known ? true',
        (RU + "test_a_member_the_log_removed_once_is_removed_again[new tab]",),
        "leak, page: a member let in again in the lost part, whom the log holds as removed, is let in once more",
    ),
    Mutant(
        "RUw13", "open", "web/static/js/app.js",
        "known ? (!status || status === 'revoked')",
        'known ? false',
        (RU + "test_a_member_the_log_removed_once_is_removed_again[new tab]",),
        "page: a removal the log and the server both hold is signed again",
    ),
    Mutant(
        "RUw14", "revert", RU_JS,
        "        : (!status || status === 'pending') && !revokedEnvelopes.length;",
        "        : (!status || status === 'pending');",
        (RU + 'test_an_account_that_holds_a_key_is_no_invitation[new tab-pending]',),
        'leak (review 2 B4), page: it reports a removal and signs none when the server calls the member an invitation',
    ),
    Mutant(
        "RUw15", "open", RU_JS,
        'const keys = known ? { signing_pk: known.signingPk, encryption_pk: known.encryptionPk }\n'
        '            : TL.removalKeys(revokedUserId);',
        'const keys = TL.removalKeys(revokedUserId);',
        (RU + 'test_a_member_the_log_removed_once_is_removed_again[new tab]',),
        'page: a member the log named loses the keys it named: they are retired',
    ),
    Mutant(
        "RUw16", "revert", RU_TL,
        'return gave || stepDown;',
        'return gave;',
        (RU + 'test_another_member_who_saw_the_hand_over_follows[page]',),
        'lockout (review 2 B3), page: a member who saw the hand-over waits for its other half for good',
    ),
    Mutant(
        "RUw17", "open", RU_TL,
        "handedBy = gave && data.role === 'admin'",
        "handedBy = data.role === 'admin'",
        (RU + 'test_half_a_hand_over_to_a_member_still_there_is_waited_for[page]',),
        'page: half of a hand-over to a member nobody removed is given up',
    ),
    Mutant(
        "RUw18", "revert", RU_TL,
        'data.signing_pk === removalKeys(data.user_id).signing_pk) return null;',
        'false) return null;',
        (RU + 'test_a_removal_made_again_when_the_log_names_them[page]',),
        'page: a removal made again is refused when the log names the member (member_exists)',
    ),
    Mutant(
        "RUw19", "open", RU_JS,
        "        : (!status || status === 'pending') && !revokedEnvelopes.length;",
        "        : (status === 'pending') && !revokedEnvelopes.length;",
        (RU + "test_an_account_nobody_knows_leaves_no_record[new tab]",),
        "page: an id neither the log nor the server knows, and which holds no key, gets a record in the log",
    ),
    Mutant(
        "RUp1", "revert", RU_DART,
        "givenUp: {...givenUp, ...removals.moot, ...settled},",
        "givenUp: {...givenUp, ...settled},",
        (RU + "test_another_member_who_saw_the_lost_part_follows[phone]",),
        "lockout (review 1 B2), phone: a member's phone waits for the lost grants for good",
    ),
    Mutant(
        "RUp2", "open", RU_DART,
        "given.contains(body['type']) && removed.contains(data['user_id']);",
        "given.contains(body['type']);",
        (RU + 'test_another_member_still_waits_for_the_other_lost_changes[phone]',),
        'phone: it follows a log that lost what somebody else was given',
    ),
    Mutant(
        "RUp3", "revert", RU_DART,
        "if (unnamed || !known",
        "if (!known",
        (RU + "test_a_readmission_the_log_lost_is_not_made_again[phone]",),
        "phone: it lets them in again when the lost part removed them once before",
    ),
    Mutant(
        "RUp4", "branch", RU_DART,
        "      before = body;\n"
        "      continue;\n",
        "      continue;\n",
        (RU + "test_a_readmission_lost_right_after_one_the_pair_repeats[phone]",),
        "phone: so when the fork lies between the two records of the removal",
    ),
    Mutant(
        "RUp5", "revert", RU_DART,
        "if (!taken && !ownHalf) out.add(body);",
        "out.add(body);",
        (RU + "test_a_readmission_the_log_lost_is_not_made_again[phone]",
         RU + "test_a_hand_over_to_the_removed_member_goes_whole[phone]",),
        "phone: lost changes for the removed member are made again",
    ),
    Mutant(
        "RUp6", "revert", RU_DART,
        "if (!taken && !ownHalf) out.add(body);",
        "if (!taken) out.add(body);",
        (RU + "test_a_hand_over_to_the_removed_member_goes_whole[phone]",),
        "phone: half of the hand-over is made again",
    ),
    Mutant(
        "RUp7", "open", RU_DART,
        "      if (unnamed || !known.contains(TeamLog.changeKey(body)))\n"
        "        fresh.add(userId);",
        "      if (unnamed || known.isNotEmpty) fresh.add(userId);",
        (RU + "test_a_readmission_past_a_removal_the_log_names_is_made_again_as_before[phone]",),
        "phone: a readmission is left out for a removal this account made itself before it",
    ),
    Mutant(
        "RUp8", "revert", RU_DART,
        'if (gave || stepDown) moot.add(hash);',
        'if (gave) moot.add(hash);',
        (RU + 'test_another_member_who_saw_the_hand_over_follows[phone]',),
        'lockout (review 2 B3), phone: a member who saw the hand-over waits for its other half for good',
    ),
    Mutant(
        "RUp9", "open", RU_DART,
        "handedBy = gave && data['role'] == 'admin'",
        "handedBy = data['role'] == 'admin'",
        (RU + 'test_half_a_hand_over_to_a_member_still_there_is_waited_for[phone]',),
        'phone: half of a hand-over to a member nobody removed is given up',
    ),
    Mutant(
        "RUp10", "revert", "mobile/lib/services/team_log.dart",
        "data['signing_pk'] == removalSigningKey(userId as String)",
        'false',
        (RU + 'test_a_removal_made_again_when_the_log_names_them[phone]',),
        'phone: a removal made again is refused when the log names the member (member_exists)',
    ),
    Mutant(
        "RS1", "revert", "src/sezam/vault/sync_resync.py",
        '            self._drop_rekeys_the_server_lost(ids_by_type["dek"])\n',
        "",
        (f"{RESTORE_REKEY}::test_a_removal_the_restore_lost_is_made_again_with_a_new_key",),
        "restore-fix H1: after a whole restore the log names a folder key the server lost: F is lost to all but one device",
    ),
    Mutant(
        "RS2", "branch", "src/sezam/vault/sync_resync.py",
        'if kind == "folder.key" and data["prev_dek_id"] is not None:\n                if data["folder"] not in named',
        'if kind == "folder.key":\n                if data["folder"] not in named',
        (f"{RESTORE_REKEY}::test_a_folder_shared_first_after_the_backup_does_not_hold_back_the_removal",),
        "restore-fix H1: a new folder's first key is dropped: its grant is refused and the removal set aside with it",
    ),
    Mutant(
        "RS3", "branch", "src/sezam/vault/sync_resync.py",
        ' and data["dek_id"] not in served_dek_ids and not self._db.fetchone(',
        " and not self._db.fetchone(",
        (f"{RESTORE_REKEY}::test_a_re_key_the_server_still_holds_is_named_again",),
        "restore-fix H1: only the log went back: the key the server's items are sealed with is never named again",
    ),
    Mutant(
        "RS4", "revert", "web/static/js/app.js",
        "            if (lostKeys.has(body.data.dek_id)) continue;\n",
        "",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_no_key_the_server_lost[page]",),
        "restore-fix H1: the page names a folder key the restored server lost: nobody can write in the folder",
    ),
    Mutant(
        "RS5", "branch", "web/static/js/app.js",
        "bodies.filter(b => b.type === 'folder.key' && b.data.prev_dek_id !== null)",
        "bodies.filter(b => b.type === 'folder.key')",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_no_key_the_server_lost[page]",),
        "restore-fix H1: the page drops a new folder's first key: the removal is set aside with its refused grant",
    ),
    Mutant(
        "RS6", "branch", "web/static/js/app.js",
        "        for (const obj of held.objects) lost.delete(obj.id);\n",
        "",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_a_key_the_server_holds[page]",),
        "restore-fix H1: the page never names again a key the server still holds",
    ),
    Mutant(
        "RS7", "branch", "web/static/js/app.js",
        "body: { ids: ids.slice(i, i + 200) } });\n        for (const obj of held.objects)",
        "body: { ids } });\n        for (const obj of held.objects)",
        (f"{RESTORE_REKEY}::test_the_page_asks_for_no_more_keys_at_once_than_the_server_answers",),
        "restore-fix H1: over 200 lost re-keys the server answers 422 on every pull of the page",
    ),
    Mutant(
        "RS8", "revert", "mobile/lib/services/team_log_client.dart",
        "      if (lostKeys.contains((body['data'] as Map)['dek_id'])) continue;\n",
        "",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_no_key_the_server_lost[phone]",),
        "restore-fix H1: the phone names a folder key the restored server lost: nobody can write in the folder",
    ),
    Mutant(
        "RS9", "branch", "mobile/lib/services/team_log_client.dart",
        "      if (body['type'] == 'folder.key' &&\n          (body['data'] as Map)['prev_dek_id'] != null)\n",
        "      if (body['type'] == 'folder.key')\n",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_no_key_the_server_lost[phone]",),
        "restore-fix H1: the phone drops a new folder's first key: the removal is set aside with its refused grant",
    ),
    Mutant(
        "RS10", "branch", "mobile/lib/services/sync_service.dart",
        "            lost.remove(obj['id']);\n",
        "",
        (f"{RESTORE_REKEY}::test_the_page_and_the_phone_name_a_key_the_server_holds[phone]",),
        "restore-fix H1: the phone never names again a key the server still holds",
    ),
    Mutant(
        "RS11", "revert", "src/sezam/vault/sync_push.py",
        "                if leave_out_absent_accounts(self._db, pending_rekey, refused):\n",
        "                if False:\n",
        (f"{ABSENT}::test_a_removal_completes_while_a_member_has_not_rejoined",),
        "restore-fix H3: a re-key waits for every member's rejoin, for good when one never comes back",
    ),
    Mutant(
        "RS12", "open", "src/sezam/vault/rekey_absent_accounts.py",
        'c.get("error") == "unknown target user" and c.get("id") in recipients',
        'c.get("id") in recipients',
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3: a member's envelope leaves the re-key on any refusal",
    ),
    Mutant(
        "RS13", "branch", "src/sezam/vault/rekey_absent_accounts.py",
        'c.get("error") == "unknown target user" and c.get("id") in recipients',
        'c.get("error") == "unknown target user"',
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3: a refused object that is no envelope of the batch raises KeyError out of the push",
    ),
    Mutant(
        "RS14", "branch", "src/sezam/vault/rekey_absent_accounts.py",
        "    if not refused or not all(\n",
        "    if not all(\n",
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3: a password change refused with a 409 that names nothing leaves an empty re-key pending",
    ),
    Mutant(
        "RS15", "open", "src/sezam/vault/rekey_absent_accounts.py",
        "    out = {i for i, user_id in recipients.items() if user_id in absent}\n",
        "    out = set(recipients)\n",
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3: the envelopes of members the server knows, their withdrawals too, leave the re-key",
    ),
    Mutant(
        "RS16", "branch", "src/sezam/vault/rekey_absent_accounts.py",
        "    out = {i for i, user_id in recipients.items() if user_id in absent}\n",
        '    out = {c["id"] for c in refused}\n',
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3: one envelope of an absent member leaves per push attempt: over 100 folders the push fails",
    ),
    Mutant(
        "RS17", "revert", "src/sezam/vault/rekey_absent_accounts.py",
        "            outbox.sent(db, outbox.ENVELOPE, envelope_id)  # SA2@75: else it waited for a rejoin\n",
        "            pass\n",
        (f"{ABSENT}::test_only_the_accounts_the_server_named_leave_the_batch",),
        "restore-fix H3 (SA2@75): the withdrawal that went out of the batch waits for a rejoin for good",
    ),
    Mutant(
        "RS18", "branch", "src/sezam/vault/sync_resync.py",
        '"SELECT 1 FROM nodes WHERE id = ? AND dek_id = ?", (data["folder"], data["dek_id"])\n                ):\n'
        "                    continue",
        '"SELECT 1 FROM deks WHERE id = ?", (data["dek_id"],)\n                ):\n                    continue',
        (f"{RESTORE_REKEY}::test_an_item_kept_under_the_lost_key_names_it_no_more",),
        "restore-fix review 1 B2: a lost key only an item is kept under is named: no server ever gets it, F is lost; "
        "of two only the last, and both removals are set aside",
    ),
    Mutant(
        "RS19", "branch", "src/sezam/vault/sync_resync.py",
        ' not in served_dek_ids and not self._db.fetchone(\n                    "SELECT 1 FROM nodes WHERE id = ? AND '
        'dek_id = ?", (data["folder"], data["dek_id"])\n                ):\n                    continue',
        " not in served_dek_ids:\n                    continue",
        (f"{RESTORE_REKEY}::test_a_lost_re_key_stays_with_those_before_it",
         "tests/test_sync_state_machine.py::test_sync_state_machine_saved_program"
         "[TeamLogMachine-r13-d14-tlb-role-handed-over-a-restored-log]"),
        "restore-fix review 1 B2: the folder is kept on a key no record names: 'folder key missing from the team log'",
    ),
    Mutant(
        "RS20", "branch", "src/sezam/vault/sync_resync.py",
        'if data["folder"] not in named and data["dek_id"]',
        'if data["dek_id"]',
        (f"{RESTORE_REKEY}::test_a_lost_re_key_stays_with_those_before_it",),
        "restore-fix review 1 B2: a re-key is named without the one before it: the log refuses it and the removals beside",
    ),
    Mutant(
        "RS21", "revert", "src/sezam/vault/team_log_fork.py",
        '    gone = sorted(given_up(db) | moot | _settled_there(local, whole, records, state))\n',
        '    gone = sorted(given_up(db) | moot)\n',
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_who_synced_two_lost_re_keys_follows[desktop]",),
        'restore-fix review 1 B1, desktop: a member who synced two lost re-keys of a folder waits for the second for good: nothing syncs',
    ),
    Mutant(
        "RS22", "open", "src/sezam/vault/team_log_fork.py",
        ' if teamlog.is_admin(local, body["author"])]\n',
        ']\n',
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, desktop: an admin only the server's side names settles a folder: a hand-over the server kept is followed (R16-H1)",
    ),
    Mutant(
        "RS23", "open", "src/sezam/vault/team_log_fork.py",
        'for record in served if teamlog.record_hash(record) not in lost\n',
        'for record in served\n',
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, desktop: a folder's key from before the fork settles it: a lost re-key nothing replaced is not waited for",
    ),
    Mutant(
        "RS24", "open", "src/sezam/vault/team_log_fork.py",
        'body["type"] == "folder.key" and body["data"]["folder"] in keyed}',
        'body["type"] == "folder.key" and keyed}',
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        'restore-fix review 1 B1, desktop: a re-key of one folder settles every folder',
    ),
    Mutant(
        "RS26", "revert", "web/static/js/app.js",
        'new Set([...ledger.givenUp, ...removals.moot, ...settled])',
        'new Set([...ledger.givenUp, ...removals.moot])',
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_who_synced_two_lost_re_keys_follows[page]",),
        'restore-fix review 1 B1, page: a member who synced two lost re-keys of a folder waits for the second for good: nothing syncs',
    ),
    Mutant(
        "RS27", "open", "web/static/js/app.js",
        '\n        .filter(b => TL.isAdmin(local.team, b.author));\n',
        ';\n',
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, page: an admin only the server's side names settles a folder: a hand-over the server kept is followed (R16-H1)",
    ),
    Mutant(
        "RS28", "open", "web/static/js/app.js",
        'const theirs = served.filter(r => !lost.has(TL.recordHash(r, _sodium))).map(',
        'const theirs = served.map(',
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, page: a folder's key from before the fork settles it: a lost re-key nothing replaced is not waited for",
    ),
    Mutant(
        "RS29", "open", "web/static/js/app.js",
        "b.type === 'folder.key' && keyed.has(b.data.folder)",
        "b.type === 'folder.key' && keyed.size",
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        'restore-fix review 1 B1, page: a re-key of one folder settles every folder',
    ),
    Mutant(
        "RS31", "revert", "mobile/lib/services/team_log_client.dart",
        'givenUp: {...givenUp, ...removals.moot, ...settled},',
        'givenUp: {...givenUp, ...removals.moot},',
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_who_synced_two_lost_re_keys_follows[phone]",),
        'restore-fix review 1 B1, phone: a member who synced two lost re-keys of a folder waits for the second for good: nothing syncs',
    ),
    Mutant(
        "RS32", "open", "mobile/lib/services/team_log_client.dart",
        "    if (!TeamLog.isAdmin(local.team, body['author'] as String)) continue;\n",
        '',
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, phone: an admin only the server's side names settles a folder: a hand-over the server kept is followed (R16-H1)",
    ),
    Mutant(
        "RS33", "open", "mobile/lib/services/team_log_client.dart",
        '    if (lost.containsKey(TeamLog.recordHash(r))) continue;\n',
        '',
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        "restore-fix review 1 B1, phone: a folder's key from before the fork settles it: a lost re-key nothing replaced is not waited for",
    ),
    Mutant(
        "RS34", "open", "mobile/lib/services/team_log_client.dart",
        "body['type'] == 'folder.key' &&\n          keyed.contains((body['data'] as Map)['folder'])",
        "body['type'] == 'folder.key' && keyed.isNotEmpty",
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        'restore-fix review 1 B1, phone: a re-key of one folder settles every folder',
    ),
    Mutant(
        "RS36", "revert", "src/sezam/vault/team_log_fork.py",
        "    if all(teamlog.is_admin(local, uid) for uid in there.members if teamlog.is_admin(there, uid)):\n",
        "    if False:\n",
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_follows_when_the_lost_re_keys_reason_is_gone[lowered-read-desktop]"),
        "restore-fix review 2 B1, desktop: a lost re-key whose reason is gone there is waited for, for good: nothing syncs",
    ),
    Mutant(
        "RS37", "open", "src/sezam/vault/team_log_fork.py",
        "    if all(teamlog.is_admin(local, uid) for uid in there.members if teamlog.is_admin(there, uid)):\n",
        "    if True:\n",
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, desktop: a hand-over only the server's side names settles a lost re-key (R16-H1)",
    ),
    Mutant(
        "RS38", "open", "src/sezam/vault/team_log_fork.py",
        "if teamlog.may_seal(there, f) and not",
        "if not",
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, desktop: a removal served without its re-key: the device goes back to the removed member's key",
    ),
    Mutant(
        "RS39", "open", "src/sezam/vault/team_log_fork.py",
        " and not there.former_admins.get(f)}",
        "}",
        (f"{FORK_FOLLOWING}::test_a_members_desktop_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, desktop: a hand-over's re-key left out: the device goes back to the former admin's key",
    ),
    Mutant(
        "RS40", "revert", "web/static/js/app.js",
        "    if (Object.keys(team.members).every(id => !TL.isAdmin(team, id) || TL.isAdmin(local.team, id))) {\n",
        "    if (false) {\n",
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_follows_when_the_lost_re_keys_reason_is_gone[lowered-read-page]"),
        "restore-fix review 2 B1, page: a lost re-key whose reason is gone there is waited for, for good: nothing syncs",
    ),
    Mutant(
        "RS41", "open", "web/static/js/app.js",
        "    if (Object.keys(team.members).every(id => !TL.isAdmin(team, id) || TL.isAdmin(local.team, id))) {\n",
        "    if (true) {\n",
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, page: a hand-over only the server's side names settles a lost re-key (R16-H1)",
    ),
    Mutant(
        "RS42", "open", "web/static/js/app.js",
        "if (TL.maySeal(team, folder) && !team",
        "if (!team",
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, page: a removal served without its re-key: the device goes back to the removed member's key",
    ),
    Mutant(
        "RS43", "open", "web/static/js/app.js",
        " && !team.formerAdmins[folder]) keyed",
        ") keyed",
        (f"{FORK_FOLLOWING}::test_a_members_page_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, page: a hand-over's re-key left out: the device goes back to the former admin's key",
    ),
    Mutant(
        "RS44", "revert", "mobile/lib/services/team_log_client.dart",
        "  if (team.members.keys.every(\n    (id) => !TeamLog.isAdmin(team, id) || TeamLog.isAdmin(local.team, id),\n  )) {\n",
        "  if (false) {\n",
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",
         f"{RESTORE_REKEY}::test_a_member_follows_when_the_lost_re_keys_reason_is_gone[lowered-read-phone]"),
        "restore-fix review 2 B1, phone: a lost re-key whose reason is gone there is waited for, for good: nothing syncs",
    ),
    Mutant(
        "RS45", "open", "mobile/lib/services/team_log_client.dart",
        "  if (team.members.keys.every(\n    (id) => !TeamLog.isAdmin(team, id) || TeamLog.isAdmin(local.team, id),\n  )) {\n",
        "  if (true) {\n",
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, phone: a hand-over only the server's side names settles a lost re-key (R16-H1)",
    ),
    Mutant(
        "RS46", "open", "mobile/lib/services/team_log_client.dart",
        "TeamLog.maySeal(team, f) && team",
        "team",
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, phone: a removal served without its re-key: the device goes back to the removed member's key",
    ),
    Mutant(
        "RS47", "open", "mobile/lib/services/team_log_client.dart",
        " && team.formerAdmins[f] == null,",
        ",",
        (f"{FORK_FOLLOWING}::test_a_members_phone_goes_on_without_what_is_settled_there",),
        "restore-fix review 2 B1, phone: a hand-over's re-key left out: the device goes back to the former admin's key",
    ),
    Mutant(
        "RS48", "revert", "src/sezam/vault/team_log_fork.py",
        "        _note_who_held_the_replaced_keys(db, client._user_id, whole[fork:])\n",
        "",
        (f"{RESTORE_REKEY}::test_who_took_the_replaced_key_after_the_backup_does_not_keep_it",),
        "restore-fix review 3 B1: a member let in after the backup, removed since, keeps the folder's current key",
    ),
    Mutant(
        "RS49", "open", "src/sezam/vault/team_log_fork.py",
        ' for body in [teamlog.parse_body(record["body"])] if body["author"] == user_id]\n',
        ' for body in [teamlog.parse_body(record["body"])]]\n',
        (f"{RESTORE_REKEY}::test_only_who_was_let_into_a_re_keyed_folder_is_noted",),
        "restore-fix review 3 B1: a member's device notes a re-key it cannot make, and makes it once it is the admin's",
    ),
    Mutant(
        "RS50", "open", "src/sezam/vault/team_log_fork.py",
        'if key is not None and folder == grant["folder"]:\n',
        "if key is not None:\n",
        (f"{RESTORE_REKEY}::test_only_who_was_let_into_a_re_keyed_folder_is_noted",),
        "restore-fix review 3 B1: a member let into another folder has this one re-keyed",
    ),
    Mutant(
        "RS51", "open", "src/sezam/vault/team_log_fork.py",
        'if key is not None and folder == grant["folder"]:\n',
        'if folder == grant["folder"]:\n',
        (f"{RESTORE_REKEY}::test_only_who_was_let_into_a_re_keyed_folder_is_noted",),
        "restore-fix review 3 B1: a folder's first key, which replaces none, is noted as a key held",
    ),
    # R13 int10-fix: a grant this device lost with the removal that took it is not made again.
    Mutant(
        "IJ1", "revert", "src/sezam/vault/team_log_fork.py",
        'in _without_what_a_lost_removal_took(plan["remake"], lost, there, client._user_id)]\n',
        'in plan["remake"]]\n',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took", f"{RESTORE_REKEY}::test_a_level_a_lost_removal_took_does_not_come_back[laptop]",),
        'int10-b review 1 B1, desktop: a removed member gets the folder back from a grant made before the removal, which is not made again',
    ),
    Mutant(
        "IJ2", "open", "src/sezam/vault/team_log_fork.py",
        'taken = member in gone and body["seq"]',
        'taken = body["seq"]',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        "int10-b review 1 B1, desktop: a member the server's log never named is removed without a record: their member.add is left out",
    ),
    Mutant(
        "IJ3", "branch", "src/sezam/vault/team_log_fork.py",
        ' and body["seq"] < last.get(member, 0)\n',
        '\n',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, desktop: what a member let in again was given after the removal is lost',
    ),
    Mutant(
        "IJ4", "branch", "src/sezam/vault/team_log_fork.py",
        'for body in lost if body["type"] == "member.remove"}\n',
        'for body in reversed(lost) if body["type"] == "member.remove"}\n',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, desktop: a member let in between two lost removals is let in again',
    ),
    Mutant(
        "IJ5", "revert", "src/sezam/vault/team_log_fork.py",
        '        if not taken and not (handed and member == user_id and role == "member"):\n',
        '        if not taken:\n',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, desktop: half of a hand-over to the removed member is made again: no admin, refused with the rest',
    ),
    Mutant(
        "IJ6", "branch", "src/sezam/vault/team_log_fork.py",
        'not (handed and member == user_id and role == "member")',
        'not (member == user_id and role == "member")',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, desktop: a hand-over to a member nobody removed is made again by half',
    ),
    Mutant(
        "IJ7", "branch", "src/sezam/vault/team_log_fork.py",
        'handed and member == user_id and role == "member"',
        'handed and role == "member"',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, desktop: a member added after such a hand-over is not added again',
    ),
    Mutant(
        "IJ8", "branch", "src/sezam/vault/team_log_fork.py",
        'handed and member == user_id and role == "member"',
        'handed and member == user_id',
        (f"{FORK_FOLLOWING}::test_the_desktop_makes_nothing_again_that_its_lost_removal_took",),
        "int10-b review 1 B1, desktop: the admin's own access after such a hand-over is not made again",
    ),
    Mutant(
        "IJ9", "revert", "web/static/js/teamlog.js",
        '(fresh.has(data.user_id) || seq < removedAt[data.user_id])',
        'fresh.has(data.user_id)',
        (f"{FORK_FOLLOWING}::test_the_page_makes_nothing_again_that_its_lost_removal_took", f"{RESTORE_REKEY}::test_a_level_a_lost_removal_took_does_not_come_back[page]",),
        'int10-b review 1 B1, page: a removed member gets the folder back from a grant made before the removal, which is not made again',
    ),
    Mutant(
        "IJ10", "open", "web/static/js/teamlog.js",
        "if (type === 'member.remove' && out.has(data.user_id)) removedAt",
        "if (type === 'member.remove') removedAt",
        (f"{FORK_FOLLOWING}::test_the_page_makes_nothing_again_that_its_lost_removal_took",),
        "int10-b review 1 B1, page: a member the server's log never named is removed without a record: their member.add is left out",
    ),
    Mutant(
        "IJ11", "branch", "web/static/js/teamlog.js",
        '|| seq < removedAt[data.user_id])',
        '|| data.user_id in removedAt)',
        (f"{FORK_FOLLOWING}::test_the_page_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, page: what a member let in again was given after the removal is lost',
    ),
    Mutant(
        "IJ12", "branch", "web/static/js/teamlog.js",
        'removedAt[data.user_id] = seq;',
        'removedAt[data.user_id] ??= seq;',
        (f"{FORK_FOLLOWING}::test_the_page_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, page: a member let in between two lost removals is let in again',
    ),
    Mutant(
        "IJ13", "revert", "mobile/lib/services/team_log_client.dart",
        "(_fresh.contains(data['user_id']) ||\n              (body['seq'] as int) < (_removedAt[data['user_id']] ?? 0)) &&",
        "_fresh.contains(data['user_id']) &&",
        (f"{FORK_FOLLOWING}::test_the_phone_makes_nothing_again_that_its_lost_removal_took", f"{RESTORE_REKEY}::test_a_level_a_lost_removal_took_does_not_come_back[phone]",),
        'int10-b review 1 B1, phone: a removed member gets the folder back from a grant made before the removal, which is not made again',
    ),
    Mutant(
        "IJ14", "open", "mobile/lib/services/team_log_client.dart",
        "      if (body['type'] == 'member.remove' &&\n          removed.contains((body['data'] as Map)['user_id']))\n",
        "      if (body['type'] == 'member.remove')\n",
        (f"{FORK_FOLLOWING}::test_the_phone_makes_nothing_again_that_its_lost_removal_took",),
        "int10-b review 1 B1, phone: a member the server's log never named is removed without a record: their member.add is left out",
    ),
    Mutant(
        "IJ15", "branch", "mobile/lib/services/team_log_client.dart",
        "(body['seq'] as int) < (_removedAt[data['user_id']] ?? 0)",
        "_removedAt.containsKey(data['user_id'])",
        (f"{FORK_FOLLOWING}::test_the_phone_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, phone: what a member let in again was given after the removal is lost',
    ),
    Mutant(
        "IJ16", "branch", "mobile/lib/services/team_log_client.dart",
        '  final removedAt = {\n    for (final body in lost.values)\n',
        '  final removedAt = {\n    for (final body in lost.values.toList().reversed)\n',
        (f"{FORK_FOLLOWING}::test_the_phone_makes_nothing_again_that_its_lost_removal_took",),
        'int10-b review 1 B1, phone: a member let in between two lost removals is let in again',
    ),
    # R13 restore-2: after a whole restore every folder can be written again.
    Mutant(
        "RT1", "revert", "src/sezam/vault/lost_log_key.py",
        '    for folder in sorted(team.folders):\n',
        '    for folder in sorted(team.former_admins):\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new laptop]',),
        "D4 (1): only a former admin's lost key is replaced; after a removal on the page the folder takes no write for good",
    ),
    Mutant(
        "RT2", "revert", "src/sezam/vault/revocation.py",
        '            client.pull()\n            finish_lost_key_rekeys(vault, client)  # else',
        '            client.pull()\n            # else',
        ('tests/test_r13_restore_lost_key.py::test_a_removal_right_after_the_log_was_put_back',),
        "a removal's re-key waits for a key nobody has",
    ),
    Mutant(
        "RT3", "revert", "src/sezam/vault/revocation.py",
        '        if not _rekey_and_push(vault, client, made_by,',
        '        if made_by == vault.db.get_meta("user_id") or not _rekey_and_push(vault, client, made_by,',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new laptop]',),
        "a key this account's own page made is not replaced",
    ),
    Mutant(
        "RT4", "revert", "src/sezam/vault/sync_resync.py",
        '                kept_sent[table].update(kept)\n',
        '                pass\n',
        ('tests/test_r13_restore_lost_key.py::test_what_an_admin_device_held_of_the_removed_member_comes_back[new laptop,laptop]',),
        "data lost: the removed member's items go with the full resync of the admin's desktops",
    ),
    Mutant(
        "RT5", "open", "src/sezam/vault/sync_resync.py",
        '            lost = current not in here and teamlog.is_admin(team, self._user_id)\n',
        '            lost = current not in here\n',
        ('tests/test_r13_restore_lost_key.py::test_which_refused_copy_a_desktop_takes',),
        "a member's device takes back a copy the log refuses, which it cannot seal again",
    ),
    Mutant(
        "RT6", "open", "src/sezam/vault/sync_resync.py",
        '            lost = current not in here and teamlog.is_admin(team, self._user_id)\n',
        '            lost = teamlog.is_admin(team, self._user_id)\n',
        ('tests/test_r13_rekey_net_page.py::test_an_item_of_a_member_who_may_only_read_now_is_not_waited_for',),
        "a member's edit under the replaced key wins over the copy the page sealed, no key being lost",
    ),
    Mutant(
        "RT7", "open", "src/sezam/vault/resync_went_back.py",
        '                    or teamlog.may_write(team, folder, client._signer_id(served))):\n',
        '                    ):\n',
        ('tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy',),
        "a member's newer change, not yet sealed again, is replaced by the copy a desktop holds",
    ),
    Mutant(
        "RT44", "open", "src/sezam/vault/resync_went_back.py",
        'teamlog.key_generation(team, folder, key)[0] != "old"',
        'False',
        ('tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy',),
        'data lost: a write granted a moment ago, which the log read before it does not name, is replaced by an older copy',
    ),
    Mutant(
        "RT45", "revert", "src/sezam/vault/sync_resync.py",
        ' and (dek_id in held and current in held or lost and dek_id in here)\n',
        ' and dek_id in held and current in held\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new laptop]',),
        'a new desktop refuses every item of the folder, and nothing brings them back',
    ),
    Mutant(
        "RT46", "open", "src/sezam/vault/sync_resync.py",
        '            lost = current not in here and teamlog.is_admin(team, self._user_id)\n',
        '            lost = current not in held and teamlog.is_admin(team, self._user_id)\n',
        ('tests/test_r13_rekey_net_page.py::test_an_item_of_a_member_who_may_only_read_now_is_not_waited_for',),
        "a member's edit under the replaced key, whose folder was re-keyed meanwhile, wins over the copy the page sealed",
    ),
    Mutant(
        "RT47", "revert", "src/sezam/vault/sync_resync.py",
        ' and (dek_id in held and current in held or lost and dek_id in here)\n',
        ' and dek_id in held and (current in held or lost)\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new laptop]',),
        'a new desktop refuses every item of the folder: it judges before the keys of the same batch are in',
    ),
    Mutant(
        "RT9", "revert", "src/sezam/vault/revocation.py",
        '        lost = finish_lost_key_rekeys(vault, client)  # else the queue',
        '        lost = {}  # else the queue',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new laptop]',),
        "a new desktop re-keys for the removed member first, and waits for a key nobody has",
    ),
    Mutant(
        "RT49", "revert", "web/static/js/app.js",
        "    const view = lost?.view || state;",
        "    const view = lost?.view || { ...state };",
        ('tests/test_r18_m6_web_rekey_archive_survives_pull.py',),
        "R18-M6: a pull that ends during the page's re-key replaces the keys it still reads",
    ),
    Mutant(
        "RT48", "revert", "src/sezam/vault/revocation.py",
        '    except TeamLogMismatch:\n        lost = {}',
        '    except ZeroDivisionError:\n        lost = {}',
        ('tests/test_r17_n4_admin_push_while_refused.py',),
        "INV-7: a refused team log stops the admin's personal tree too",
    ),
    Mutant(
        "RT8", "revert", "src/sezam/vault/team_log_state.py",
        '; if no "\n                    "device holds the key any more: \'sezam abandon-rekey\', then \'sezam push\'."',
        '"\n                    "."',
        ('tests/test_r13_restore_lost_key.py::test_a_waiting_re_key_names_the_way_out',),
        'a re-key waits for good for a key no device holds, and nothing names the way out',
    ),
    Mutant(
        "RT10", "revert", "web/static/js/app.js",
        '            if (takeoverHeld?.[id]) candidateSyncObjects[id] = { ...takeoverHeld[id], before_restore: true };\n',
        '',
        ('tests/test_r13_restore_page.py::test_a_browser_that_took_the_restored_server_shows_its_copy',),
        "lockout: a browser that took the restored server keeps its lost copy for good and calls the server's an equivocation",
    ),
    Mutant(
        "RT11", "open", "web/static/js/app.js",
        "    if (held.before_restore) return 'apply';\n",
        "    if (held) return 'apply';\n",
        ('tests/test_r13_restore_page.py::test_a_server_that_equivocates_afterwards_is_still_reported',),
        'security: a server that serves two contents of one version is not reported',
    ),
    Mutant(
        "RT79", "open", "web/static/js/app.js",
        "            if (takeoverHeld?.[id]) candidateSyncObjects[id] = { ...takeoverHeld[id], before_restore: true };\n",
        "            if (acceptedBefore?.[id]) candidateSyncObjects[id] = { ...acceptedBefore[id], before_restore: true };\n",
        ("tests/test_r13_restore_page.py::test_a_refused_copy_without_a_restore_excuses_no_equivocation",),
        "security: with no restore, a copy the log refuses lets the server serve any other content of the version held, unreported",
    ),
    # R13 int10-e2: an item under a key the restore took stops no re-key, and
    # what a phone's full resync kept gives way to the copies of the next key.
    Mutant(
        "NX1", "revert", "src/sezam/vault/crud.py",
        "        if self._waits_for_its_key(named, old_dek_id, team):\n",
        "        if False:\n",
        (f"{LOST_ITEM}::test_the_admins_desktops_sync_and_a_later_removal_completes[laptop-True-False]",),
        "lockout: a member's item under the key the server lost stops every sync of the admin's desktops",
    ),
    Mutant(
        "NX2", "open", "src/sezam/vault/crud.py",
        "        return (named in folders and folders[named][0] == folders.get(old_dek_id, (None,))[0]\n",
        "        return (named in folders\n",
        (f"{LOST_ITEM}::test_a_key_the_log_lists_for_another_folder_still_stops_the_re_key",),
        "an item that names another folder's key is left behind by the re-key without a word",
    ),
    Mutant(
        "NX3", "revert", "src/sezam/vault/crud.py",
        "                                                   or self._waits_for_its_key(sealed_with, old_dek_id, team))]\n",
        "                                                   )]\n",
        (f"{LOST_ITEM}::test_the_admins_desktops_sync_and_a_later_removal_completes[laptop-False-True]",),
        "lockout: a subfolder under the lost key stops the next removal for good ('missing 1 local object')",
    ),
    Mutant(
        "NX4", "branch", "src/sezam/vault/crud.py",
        "                and not self.opens_key(named))\n",
        "                )\n",
        (f"{LOST_ITEM}::test_an_item_that_does_not_open_stays_on_the_key_it_names",),
        "an item that does not open is not kept on the key it names",
    ),
    Mutant(
        "NX5", "revert", "mobile/lib/services/sync_service.dart",
        "        kept: heldBack,\n",
        "",
        (f"{NEXT_KEY}::test_the_phone_shows_the_folder_after_the_next_key[laptop-dave]",),
        "D4 (1): the phone's folder is empty after the next key and the honest server is called untrustworthy",
    ),
    Mutant(
        "NX6", "open", "mobile/lib/services/below_refused.dart",
        "        copy[1] == held['payload_hash'];\n",
        "        true;\n",
        (BELOW_RULES,),
        "security: a second content of the version held is taken unreported once a full resync kept the item",
    ),
    Mutant(
        "NX7", "open", "mobile/lib/services/below_refused.dart",
        "        copy[0] == held!['version'] &&\n        copy[1] == held['payload_hash'];\n",
        "        true;\n",
        (f"{NEXT_KEY}::test_a_server_that_equivocates_afterwards_is_still_reported",),
        "security: an item a full resync once kept takes any copy for good, an older one too",
    ),
    Mutant(
        "NX8", "open", "mobile/lib/services/below_refused.dart",
        "    if (row['queued'] != 1)\n",
        "    if (true)\n",
        (BELOW_RULES,),
        "security: a change kept unsent and sent later is no copy of the server's to hold it to",
    ),
    Mutant(
        "NX9", "open", "mobile/lib/services/below_refused.dart",
        "    final copy = held == null || held['queued'] == 1 ? null : kept[held['id']];\n",
        "    final copy = held == null ? null : kept[held['id']];\n",
        (BELOW_RULES,),
        "an unsent change of a kept copy counts as the copy",
    ),
    # R13 b3: what the phone's account sent before the folder's next key.
    Mutant(
        "PW1", "revert", "mobile/lib/services/vault_service.dart",
        "      await _resealOwnSent();\n",
        "",
        (f"{OWN_WRITES}::test_what_the_phone_sent_before_the_next_key_is_not_lost[laptop-sync-dave]",),
        "B3: what the phone sent before the folder's next key is gone from its list after the sync that brings the key",
    ),
    Mutant(
        "PW2", "revert", "mobile/lib/services/vault_service.dart",
        '    if (await _resealOwnSent()) await _loadDecryptedData();\n',
        '',
        (OWN_SEALS,),
        'an app killed after the pull that brought the next key does not seal its sent items before the next push',
    ),
    Mutant(
        "PW3", "open", "mobile/lib/services/vault_service.dart",
        "    return signer == null ? _mySeal(row) : signer == _userId;\n",
        "    return row['owner_id'] == _userId ||\n        (signer == null ? _mySeal(row) : signer == _userId);\n",
        (OWN_SEALS,),
        'INV-3: the unsigned owner_id makes the phone sign what another member wrote',
    ),
    Mutant(
        "PW4", "open", "mobile/lib/services/vault_service.dart",
        "    return signer == null ? _mySeal(row) : signer == _userId;\n",
        "    return signer == null ? row['owner_id'] == _userId : signer == _userId;\n",
        (OWN_SEALS,),
        'INV-3: the same for a row with no verified signer: its signature is not checked',
    ),
    Mutant(
        "PW5", "branch", "mobile/lib/services/vault_service.dart",
        "      if (row['is_deleted'] == 1) continue;\n      if (row['queued'] == 1) {\n",
        "      if (row['queued'] == 1) {\n",
        (OWN_SEALS,),
        "a deleted item of this account comes back to life with the folder's next key",
    ),
    Mutant(
        "PW6", "branch", "mobile/lib/services/vault_service.dart",
        '        if (!await isKeyOnly(db, row)) continue;\n',
        '',
        (OWN_SEALS,),
        'an unsent edit or delete is judged as a key-only seal and could be dropped',
    ),
    Mutant(
        "PW7", "open", "mobile/lib/services/vault_service.dart",
        '        if (serverHolds((await queuedBaseOf(db, id))!) &&\n',
        '        if (\n',
        (OWN_SEALS,),
        'a waiting seal of a copy the server replaced (and the pull refused) is refused on every push',
    ),
    Mutant(
        "PW8", "open", "mobile/lib/services/vault_service.dart",
        '            teamLogWriteRefusal(team, _userId!, row, rows) == null) {\n',
        '            true) {\n',
        (OWN_SEALS,),
        'a waiting seal of an account lowered to read is refused on every push',
    ),
    Mutant(
        "PW9", "open", "mobile/lib/services/vault_service.dart",
        '          conflicts.contains(id) ||\n          !serverHolds(row) ||\n',
        '          !serverHolds(row) ||\n',
        (OWN_SEALS,),
        "an item whose server copy waits for the user's choice is sealed over it",
    ),
    Mutant(
        "PW10", "open", "mobile/lib/services/vault_service.dart",
        '          !serverHolds(row) ||\n          !_accountSigned(row)) {\n',
        '          !_accountSigned(row)) {\n',
        (OWN_SEALS,),
        "an older copy than the server's is sent over it, one version up",
    ),
    Mutant(
        "PW11", "open", "mobile/lib/services/vault_service.dart",
        ').any((f) => !serverHolds(rows[f.id]!))) {\n',
        ').any((f) => false)) {\n',
        (OWN_SEALS,),
        'an item below a folder the pulls refused is sealed: refused on every push',
    ),
    Mutant(
        "PW12", "branch", "mobile/lib/services/vault_service.dart",
        '      if (version > maxObjectVersion) continue;\n',
        '',
        (OWN_SEALS,),
        'a seal past the last version the server takes blocks every push',
    ),
    Mutant(
        "PW13", "open", "mobile/lib/services/vault_service.dart",
        '      if (payload.length > maxObjectPayloadBytes ||\n          teamLogWriteRefusal(team, _userId!, {\n',
        '      if (teamLogWriteRefusal(team, _userId!, {\n',
        (OWN_SEALS,),
        'a seal over the size the server takes blocks every push',
    ),
    Mutant(
        "PW14", "open", "mobile/lib/services/vault_service.dart",
        "                'signer_id': _userId,\n              }, rows) !=\n              null) {\n",
        "                'signer_id': _userId,\n              }, rows) ==\n              '') {\n",
        (OWN_SEALS,),
        'an account that may only read queues a write the server refuses',
    ),
    Mutant(
        "PW15", "open", "mobile/lib/services/vault_service.dart",
        "          'author': record.author,\n          'may_use': true,\n        },\n        user: _userId!,\n",
        "          'author': _userId!,\n          'may_use': true,\n        },\n        user: _userId!,\n",
        (OWN_SEALS,),
        'a kept key opens the item though the log names another author for it',
    ),
    Mutant(
        "PW16", "branch", "mobile/lib/services/vault_service.dart",
        "          replaces: (\n            version: row['version'] as int,\n            hash: row['payload_hash'] as String?,\n          ),\n          keyOnly: true,\n",
        "          keyOnly: true,\n",
        (OWN_SEALS,),
        'data lost: the seal goes over a copy written while it was being made',
    ),
    Mutant(
        "PW17", "revert", "mobile/lib/services/vault_service.dart",
        "          replaces: (\n            version: row['version'] as int,\n            hash: row['payload_hash'] as String?,\n          ),\n          keyOnly: true,\n",
        "          replaces: (\n            version: row['version'] as int,\n            hash: row['payload_hash'] as String?,\n          ),\n",
        (OWN_SEALS,),
        'a seal asks the user to choose between two copies of the same words, and keep mine puts the older over a newer edit',
    ),
    Mutant(
        "PW19", "open", "mobile/lib/services/queued_base.dart",
        "  'value': '$version:$hash',\n",
        "  'value': '1:$hash',\n",
        (OWN_SEALS,),
        'the mark of a key-only seal does not match the seal it was made for',
    ),
    Mutant(
        "PW20", "open", "mobile/lib/services/queued_base.dart",
        "      where: 'key = ? AND value = ?',\n      whereArgs: [\n        '$keyOnlyPrefix${row['id']}',\n        '${row['version']}:${row['payload_hash']}',\n",
        "      where: 'key = ?',\n      whereArgs: [\n        '$keyOnlyPrefix${row['id']}',\n",
        (OWN_SEALS,),
        "data lost: the user's edit or delete after a seal gives way to another copy unasked",
    ),
    Mutant(
        "PW21", "revert", "mobile/lib/services/database_service.dart",
        "        if (decision == 'conflict' && !await isKeyOnly(txn, local)) {\n",
        "        if (decision == 'conflict') {\n",
        (OWN_SEALS,),
        'two devices of an account that seal the same item leave the user a conflict',
    ),
    Mutant(
        "PW22", "revert", "mobile/lib/services/sync_service.dart",
        "              await isKeyOnly(db, sent[c['id']]!)))\n",
        '              false))\n',
        (f"{OWN_WRITES}::test_the_page_of_the_account_was_faster[sync]",),
        'the phone reports a refused change where the user changed nothing',
    ),
    Mutant(
        "PW23", "open", "mobile/lib/services/below_refused.dart",
        "        copy[0] == row['version'] &&\n        copy[1] == row['payload_hash']) {\n",
        "        copy[0] == row['version']) {\n",
        (OWN_SEALS,),
        "another copy of the version held counts as the server's own: the seal goes over it",
    ),
    Mutant(
        "PW24", "revert", "mobile/lib/services/below_refused.dart",
        "        copy[1] == row['payload_hash']) {\n      return true;\n",
        "        copy[1] == row['payload_hash']) {\n      return !kept(row);\n",
        (OWN_SEALS,),
        'B3 after a full resync: the item it put back stays on the replaced key',
    ),
    Mutant(
        "PW25", "open", "mobile/lib/services/below_refused.dart",
        '    return !kept(row) &&\n        !(copy',
        '    return !(copy',
        (OWN_SEALS,),
        "an item the full resync kept over the server's copy is sent over it",
    ),
    Mutant(
        "PW26", "open", "mobile/lib/services/below_refused.dart",
        "        !(copy is List && (copy[0] as int) >= (row['version'] as int)) &&\n",
        '',
        (OWN_SEALS,),
        'a seal goes over a newer copy the pulls refused',
    ),
    Mutant(
        "PW27", "open", "mobile/lib/services/below_refused.dart",
        "        !waiting.containsKey(row['id']) &&\n",
        '',
        (OWN_SEALS,),
        'a seal goes over a newer copy that waits for its signer',
    ),
    Mutant(
        "PW28", "open", "mobile/lib/services/below_refused.dart",
        "        !waiting.containsKey(row['id']) &&\n        !notServed.contains(row['id']);\n",
        "        !waiting.containsKey(row['id']);\n",
        (OWN_SEALS,),
        "an item the server's full list left out is sent again unasked",
    ),
    Mutant(
        "RT80", "branch", "web/static/js/app.js",
        "            .findLast(key => live(key) && (state.deks[key] || state.supersededDeks?.[key]));\n",
        "            .find(key => live(key) && (state.deks[key] || state.supersededDeks?.[key]));\n",
        ("tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key",),
        "data lost: a folder re-keyed before the backup gets its next key from its first one; what the newest one seals stays behind",
    ),
    Mutant(
        "RT81", "open", "web/static/js/app.js",
        "            .findLast(key => live(key) && (state.deks[key] || state.supersededDeks?.[key]));\n",
        "            .findLast(key => state.deks[key] || state.supersededDeks?.[key]);\n",
        ("tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key",),
        "lockout: the next key is made from one the server lost too, which it never takes",
    ),
    Mutant(
        "RT12", "revert", "web/static/js/app.js",
        '    if (await rekeyWebOverLostKeys(_sodium)) {\n',
        '    if (false) {\n',
        ('tests/test_r13_restore_lost_key.py::test_an_admin_with_the_page_only',),
        'D4 (1): with the page only, the folder takes no write for good',
    ),
    Mutant(
        "RT13", "open", "web/static/js/app.js",
        '        return !live(key) && !state.keysMadeOverLost?.has(key);\n',
        '        return !live(key);\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'a server that hides the new key makes the page re-key the folder without end',
    ),
    Mutant(
        "RT14", "revert", "web/static/js/app.js",
        '        return !live(key) && !state.keysMadeOverLost?.has(key);\n',
        '        return !state.keysMadeOverLost?.has(key);\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'the page asks the server for every team key on every pull',
    ),
    Mutant(
        "RT15", "open", "web/static/js/app.js",
        '    for (const folder of named.filter(id => lost.has(TL.currentKey(team, id)))) {\n',
        '    for (const folder of named) {\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'a key the server holds is replaced as lost',
    ),
    Mutant(
        "RT16", "open", "web/static/js/app.js",
        '    if (!webIsAdmin() || !webTeamLogTrusted(_sodium)) return false;\n    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    const live',
        '    if (!webTeamLogTrusted(_sodium)) return false;\n    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    const live',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        "a member's page tries to re-key a folder on every pull",
    ),
    Mutant(
        "RT17", "open", "web/static/js/app.js",
        '    if (!webIsAdmin() || !webTeamLogTrusted(_sodium)) return false;\n    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    const live',
        '    if (!webIsAdmin()) return false;\n    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    const live',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'security: the page seals a folder key by a log it does not trust',
    ),
    Mutant(
        "RT18", "revert", "web/static/js/app.js",
        '            .findLast(key => live(key) && (state.deks[key] || state.supersededDeks?.[key]));\n',
        '            .findLast(key => live(key) && state.deks[key]);\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        "a page that opens the folder's key as an earlier one does not make the next",
    ),
    Mutant(
        "RT19", "revert", "web/static/js/app.js",
        '            .findLast(key => live(key) && (state.deks[key] || state.supersededDeks?.[key]));\n',
        '            .findLast(key => live(key));\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'the page builds a re-key from a key it does not open',
    ),
    Mutant(
        "RT20", "revert", "web/static/js/app.js",
        '            (state.keysMadeOverLost ||= new Set()).add(batch.objects[0].id);\n',
        '',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'the key just made is not noted: hidden by the server, it is made again without end',
    ),
    Mutant(
        "RT21", "open", "web/static/js/app.js",
        '        if (TL.currentKey(team, folder) === key && state.deks[key] &&\n',
        '        if (state.deks[key] &&\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'a folder is re-keyed again for a note that is settled',
    ),
    Mutant(
        "RT22", "revert", "web/static/js/app.js",
        '        if (TL.currentKey(team, folder) === key && state.deks[key] &&\n',
        '        if (TL.currentKey(team, folder) === key &&\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'the page tries a re-key from a key it does not open on every pull',
    ),
    Mutant(
        "RT23", "revert", "web/static/js/app.js",
        '    const waiting = (await pendingWebRevocations()).length ? [] : Object.keys(team.stale).sort();',
        '    const waiting = [];',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'with the page only, a folder waits for the re-key the restore took',
    ),
    Mutant(
        "RT24", "revert", "web/static/js/app.js",
        '!TL.isAdmin(team, id) && !team.access[folder]?.[id])) {\n',
        '!team.access[folder]?.[id])) {\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'a folder is re-keyed for an admin, who may hold its key',
    ),
    Mutant(
        "RT25", "open", "web/static/js/app.js",
        '!TL.isAdmin(team, id) && !team.access[folder]?.[id])) {\n',
        '!TL.isAdmin(team, id))) {\n',
        ('tests/test_r13_restore_page.py::test_when_the_page_makes_the_next_key',),
        'a folder is re-keyed for a member the log gives it to, on every pull',
    ),
    Mutant(
        "RT26", "open", "web/static/js/app.js",
        '        if (!byTeamLog || notThen.has(id) || encryptedPayloadDekId(copy) !== from ||\n',
        '        if (notThen.has(id) || encryptedPayloadDekId(copy) !== from ||\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_seals_over_a_lost_key',),
        'a copy refused for another reason than the log is sealed again',
    ),
    Mutant(
        "RT27", "open", "web/static/js/app.js",
        '        if (!byTeamLog || notThen.has(id) || encryptedPayloadDekId(copy) !== from ||\n',
        '        if (!byTeamLog || encryptedPayloadDekId(copy) !== from ||\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_seals_over_a_lost_key',),
        'security: a write the log never let in is signed again by the admin',
    ),
    Mutant(
        "RT28", "open", "web/static/js/app.js",
        '        if (!byTeamLog || notThen.has(id) || encryptedPayloadDekId(copy) !== from ||\n',
        '        if (!byTeamLog || notThen.has(id) ||\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_seals_over_a_lost_key',),
        'a copy under an earlier key replaces the one held',
    ),
    Mutant(
        "RT29", "open", "web/static/js/app.js",
        '                !TL.mayWrite(team, folder, copy.signer)) continue;\n',
        '                false) continue;\n',
        ('tests/test_r13_restore_lost_key.py::test_what_the_removed_member_wrote_after_the_restore_is_not_taken[page]',),
        "what the removed member wrote after the restore is taken as the folder's",
    ),
    Mutant(
        "RT30", "revert", "web/static/js/app.js",
        '                !TL.mayWrite(team, folder, copy.signer)) continue;\n',
        '                held[id]?.client_signature !== copy.client_signature) continue;\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[new page]',),
        "data lost: a member's item no admin device had seen stays on the replaced key",
    ),
    Mutant(
        "RT31", "revert", "web/static/js/app.js",
        '        if (TL.currentKey(next, folder) !== from || TL.isStale(next, folder)) break;\n',
        '        if (TL.currentKey(next, folder) !== from) break;\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_seals_over_a_lost_key',),
        "data lost: the removed member's items are judged by the log without them",
    ),
    Mutant(
        "RT32", "revert", "web/static/js/app.js",
        'notToSeal: writesNotToSeal(objects, state.userId, then, held),\n        view:',
        'notToSeal: writesNotToSeal(objects, state.userId),\n        view:',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[old page]',),
        "data lost: the removed member's items stay on the replaced key",
    ),
    Mutant(
        "RT33", "revert", "web/static/js/app.js",
        '        const newDekId = await rekeyOne(lost?.from || current, folder,',
        '        const newDekId = await rekeyOne(current, folder,',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[old page]',),
        'the next key is made from the lost one, which nobody opens',
    ),
    Mutant(
        "RT34", "revert", "web/static/js/app.js",
        '            const archiveId = revokedUserId ? removalArchiveId(newDekId, newDek, revokedUserId, _sodium) : generateULID();\n',
        '            const archiveId = removalArchiveId(newDekId, newDek, revokedUserId, _sodium);\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[old page]',),
        'a re-key that removes nobody is tagged as a removal, or fails',
    ),
    Mutant(
        "RT35", "revert", "web/static/js/app.js",
        '            const absent = webAccountsTheServerLacks(journal.objects, err);\n',
        '            const absent = new Set();\n',
        ('tests/test_r13_restore_page.py::test_a_removal_on_the_page_completes_while_a_member_has_not_rejoined',),
        'D5 principle 3: nobody can be removed on the page until every member is back after a reseed',
    ),
    Mutant(
        "RT36", "open", "web/static/js/app.js",
        "    return new Set(refused.every(({ id, error }) => error === 'unknown target user' && target.has(id))\n",
        '    return new Set(refused.every(({ id }) => target.has(id))\n',
        ('tests/test_r13_restore_page.py::test_whose_envelopes_leave_the_batch',),
        "lockout: a member's new key is dropped for a refusal another try settles",
    ),
    Mutant(
        "RT37", "revert", "web/static/js/app.js",
        "    return new Set(refused.every(({ id, error }) => error === 'unknown target user' && target.has(id))\n",
        "    return new Set(refused.every(({ error }) => error === 'unknown target user')\n",
        ('tests/test_r13_restore_page.py::test_whose_envelopes_leave_the_batch',),
        'a refusal of something else than an envelope drops envelopes',
    ),
    Mutant(
        "RT38", "revert", "web/static/js/app.js",
        '        await noteWebLostRekeys(lost, followed.team, _sodium);\n',
        '',
        ('tests/test_r13_restore_page.py::test_who_only_the_page_removed_does_not_keep_the_key',),
        'leak: a member only the page removed keeps the key new items are sealed with',
    ),
    Mutant(
        "RT39", "revert", "web/static/js/app.js",
        '        lost_rekeys: ledger.lostRekeys || [],\n',
        '',
        ('tests/test_r13_restore_page.py::test_who_only_the_page_removed_does_not_keep_the_key',),
        'leak: the note is gone with the next save of the ledger',
    ),
    Mutant(
        "RT40", "open", "web/static/js/app.js",
        '.filter(body => body.author === state.userId);\n    const back',
        '\n    const back',
        ('tests/test_r13_restore_page.py::test_whose_lost_re_keys_the_page_notes',),
        "a member's page notes a re-key it cannot make, and makes it once it is the admin's",
    ),
    Mutant(
        "RT41", "open", "web/static/js/app.js",
        "    const back = own.filter(({ type, data }) => type === 'folder.key' &&\n        TL.currentKey(team, data.folder) === data.prev_dek_id);\n",
        "    const back = own.filter(({ type }) => type === 'folder.key');\n",
        ('tests/test_r13_restore_page.py::test_whose_lost_re_keys_the_page_notes',),
        "a re-key the server's side has settled is noted for good",
    ),
    Mutant(
        "RT42", "open", "web/static/js/app.js",
        "        .filter(({ type, data }) => type === 'access.set' && data.folder === folder).map(",
        "        .filter(({ type }) => type === 'access.set').map(",
        ('tests/test_r13_restore_page.py::test_whose_lost_re_keys_the_page_notes',),
        'a member let into another folder has this one re-keyed',
    ),
    Mutant(
        "RT43", "open", "web/static/js/app.js",
        'over ? webLostKeyRekey(folder, from, _sodium) : { folder, from });\n',
        '{ folder, from });\n',
        ('tests/test_r13_restore_lost_key.py::test_one_admin_device_is_enough[old page]',),
        'data lost: what the page refuses only for the lost key is not sealed again',
    ),
    Mutant(
        "RT50", "open", "src/sezam/vault/resync_went_back.py",
        '    if team is None or not teamlog.is_admin(team, client._user_id):\n        return kept\n',
        '    if team is None:\n        return kept\n',
        ('tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy',),
        "a member's device sends a removed member's item under a key it may not make",
    ),
    Mutant(
        "RT51", "revert", "src/sezam/vault/sync_resync.py",
        '                waits_for_its_folder -= set(kept)  # no pull will take the server\'s copy\n',
        '\n',
        ('tests/test_r13_restore_lost_key.py::test_what_the_removed_member_wrote_after_the_restore_is_not_taken[new laptop,laptop]',),
        "data lost: the admin's item in the removed member's subfolder, which she changed after the restore, is never sent again",
    ),
    Mutant(
        "RT52", "open", "src/sezam/vault/resync_went_back.py",
        ' WHERE is_deleted = 0 AND {outbox.not_queued(table)}")}\n',
        ' WHERE is_deleted = 0")}\n',
        ('tests/test_r13_restore_lost_key.py::test_an_unsent_change_of_a_removed_members_item',),
        "rule (b): a full resync sends an unsent change of the removed member's item",
    ),
    Mutant(
        "RT53", "open", "src/sezam/vault/resync_went_back.py",
        ' WHERE is_deleted = 0 AND {outbox.not_queued(table)}")}\n',
        ' WHERE {outbox.not_queued(table)}")}\n',
        ('tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy',),
        'a delete the server took and lost goes out again under the replaced key',
    ),
    Mutant(
        "RT54", "revert", "web/static/js/app.js",
        'sendItemsAfterTheirKeys(_sodium, webHeldOfWritersOut(_sodium))',
        'sendItemsAfterTheirKeys(_sodium)',
        ('tests/test_r13_restore_lost_key.py::test_what_an_admin_device_held_of_the_removed_member_comes_back[new page,old page]',),
        "data lost: with pages only, the removed member's items stay on the replaced key when a new browser came first",
    ),
    Mutant(
        "RT55", "open", "web/static/js/app.js",
        ' && !TL.mayWrite(team, folder, copy.signer) &&\n            state.syncObjects',
        ' &&\n            state.syncObjects',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        "a member's newer change is replaced by the copy the page holds",
    ),
    Mutant(
        "RT56", "open", "web/static/js/app.js",
        '        return folder && TL.currentKey(team, folder) !== key && ',
        '        return folder && ',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        'data lost: a write the log read before it does not name is replaced by an older copy',
    ),
    Mutant(
        "RT57", "open", "web/static/js/app.js",
        '    if (!webIsAdmin()) return [];\n    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    return Object',
        '    const TL = globalThis.SezamTeamLog;\n    const { team } = state.teamLog;\n    return Object',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        "a member's page sends a removed member's item",
    ),
    Mutant(
        "RT58", "open", "web/static/js/app.js",
        '            state.syncObjects[id] && !state.syncObjects[id].is_deleted && !state.outbox[id] &&\n',
        '            state.syncObjects[id] && !state.outbox[id] &&\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        'an item deleted before comes back',
    ),
    Mutant(
        "RT59", "open", "web/static/js/app.js",
        '            state.syncObjects[id] && !state.syncObjects[id].is_deleted && !state.outbox[id] &&\n',
        '            state.syncObjects[id] && !state.syncObjects[id].is_deleted &&\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        'the copy held goes out beside the change queued on it',
    ),
    Mutant(
        "RT60", "open", "web/static/js/app.js",
        '    items.push(...kept.filter(({ id }) => !items.some(item => item.id === id)));\n',
        '    items.push(...kept);\n',
        ('tests/test_r13_restore_page.py::test_a_copy_that_waits_in_the_queue_too_goes_once',),
        'an item is sent twice in one request, and one of them is a conflict',
    ),
    Mutant(
        "RT61", "revert", "web/static/js/app.js",
        '        if (TL.currentKey(next, folder) !== from || TL.isStale(next, folder)) break;\n',
        '        if (TL.isStale(next, folder)) break;\n',
        ('tests/test_r13_restore_page.py::test_what_the_page_seals_over_a_lost_key',),
        'a folder re-keyed without a removal is judged by a later log, or not at all',
    ),
    Mutant(
        "RT62", "revert", "web/static/js/app.js",
        'state.syncCheckpoint?.team_log || state.pinBeforeTakeover\n            : ',
        'state.syncCheckpoint?.team_log || null\n            : ',
        ('tests/test_r13_restore_page.py::test_a_lost_request_undoes_no_removal',),
        "security: after one lost request the page follows the restored log as new, and a removed member is back with the folder's key",
    ),
    Mutant(
        "RT63", "open", "web/static/js/app.js",
        '    state.serverTakeover = null;\n    state.pinBeforeTakeover = null;\n',
        '    state.serverTakeover = null;\n',
        ('tests/test_r13_restore_page.py::test_the_pin_kept_from_before_a_takeover_ends_with_the_session_or_the_pin',),
        "lockout: the next account in the tab is held to this one's log",
    ),
    Mutant(
        "RT64", "open", "web/static/js/app.js",
        '    state.confirmedTeamGenesis = null;\n    state.pinBeforeTakeover = null;\n',
        '    state.confirmedTeamGenesis = null;\n',
        ('tests/test_r13_restore_page.py::test_the_pin_kept_from_before_a_takeover_ends_with_the_session_or_the_pin',),
        'lockout: a pin the user forgot comes back',
    ),
    Mutant(
        "RT65", "revert", "web/static/js/app.js",
        '    state.pinBeforeTakeover = state.syncCheckpoint?.team_log || state.pinBeforeTakeover;\n',
        '    state.pinBeforeTakeover = state.syncCheckpoint?.team_log;\n',
        ('tests/test_r13_restore_page.py::test_the_pin_kept_from_before_a_takeover_ends_with_the_session_or_the_pin',),
        'a second takeover before a pull that lands loses the pin',
    ),
    Mutant(
        "RT66", "open", "src/sezam/vault/revocation.py",
        '"user_id")) or not client.team_log_trusted(team):\n        return done\n    lost = ',
        '"user_id")):\n        return done\n    lost = ',
        ('tests/test_r13_restore_lost_key.py::test_no_key_is_made_by_a_log_not_trusted',),
        'security: a key is made by a log this device does not trust',
    ),
    Mutant(
        "RT67", "revert", "src/sezam/vault/second_pass.py",
        "        if _same(theirs, row, opened(dek_mgr, object_id, row)):\n",
        '        if theirs["key"] == header_key(row["meta"]) and _same(theirs, row, opened(dek_mgr, object_id, row)):\n',
        ("tests/test_a_needless_question_goes.py::test_the_same_text_under_another_key_has_arrived_too_and_is_the_only_one_of_its_number",),
        "a conflict to settle by hand per item of the removed member, the same content on both sides",
    ),
    Mutant(
        "RT68", "revert", "web/static/js/app.js",
        "            console.warn(`Not sent again: ${item.id}`, err);\n            continue;\n",
        "            throw err;\n",
        ('tests/test_r13_r2_launder_review1.py::test_what_an_admin_device_held_goes_back_as_far_as_it_opens',),
        "D5 principle 3: one item of the removed member's that does not open stops the removal on the page",
    ),
    Mutant(
        "RT69", "revert", "src/sezam/vault/resync_went_back.py",
        "        except RuntimeError as exc:  # its name does not open: it stays, and stops no full resync\n",
        "        except ZeroDivisionError as exc:\n",
        ('tests/test_r13_restore_lost_key.py::test_one_item_that_cannot_be_sealed_again_stops_nothing',),
        "D5 principle 3: a folder whose name does not open stops every full resync of the desktop",
    ),
    Mutant(
        "RT70", "revert", "web/static/js/app.js",
        "            assertSyncObjectFits({ ...item, ...sealed });\n",
        "",
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page',),
        "D5 principle 3: an item of the removed member's too large to be sealed again stops the removal on the page (422)",
    ),
    Mutant(
        "RT71", "revert", "src/sezam/vault/resync_went_back.py",
        '            if stands and all(k in server_copies for k in since):\n',
        '            if False:\n',
        ('tests/test_r13_restore_lost_key.py::test_what_a_member_deleted_before_the_removal_stays_deleted[removed-second]',),
        "a full resync brings back for everybody what a member deleted before the removal",
    ),
    Mutant(
        "RT72", "revert", "web/static/js/app.js",
        '&& !state.outbox[id] &&\n            !((copy.is_deleted || (webOpensWhole(copy, _sodium) &&\n                ![null, folder].includes(webTeamFolderAbove(state.syncObjects, team, copy.parent_ref)))) &&\n                team.folders[folder].slice(team.dekIndex[key][1]).every(([k]) => state.syncObjects[k]));\n',
        '&& !state.outbox[id];\n',
        ('tests/test_r13_restore_lost_key.py::test_what_a_member_deleted_before_the_removal_stays_deleted[removed-page]',),
        "an admin's browser that was closed brings back for everybody what a member deleted before the removal",
    ),
    Mutant(
        "RT73", "open", "src/sezam/vault/resync_went_back.py",
        '            if stands and all(k in server_copies for k in since):\n',
        '            if stands:\n',
        ('tests/test_r13_restore_lost_key.py::test_what_the_removed_member_deleted_after_the_restore_comes_back[second]',),
        "data lost: what the removed member deleted on the restored server stays deleted, though an admin's desktop holds it",
    ),
    Mutant(
        "RT74", "open", "web/static/js/app.js",
        '            !((copy.is_deleted || (webOpensWhole(copy, _sodium) &&\n                ![null, folder].includes(webTeamFolderAbove(state.syncObjects, team, copy.parent_ref)))) &&\n                team.folders[folder].slice(team.dekIndex[key][1]).every(([k]) => state.syncObjects[k]));\n',
        '            !(copy.is_deleted || (webOpensWhole(copy, _sodium) &&\n                ![null, folder].includes(webTeamFolderAbove(state.syncObjects, team, copy.parent_ref))));\n',
        ('tests/test_r13_restore_lost_key.py::test_what_the_removed_member_deleted_after_the_restore_comes_back[new laptop,old page]',),
        "data lost: what the removed member deleted on the restored server stays deleted, though the admin's page holds it",
    ),
    Mutant(
        "RT75", "open", "src/sezam/vault/resync_went_back.py",
        '            if stands and all(k in server_copies for k in since):\n',
        '            if all(k in server_copies for k in since):\n',
        ('tests/test_r13_restore_lost_key.py::test_an_item_comes_back_after_the_lost_key_did[second]',),
        "data lost: once the lost key is on the server again, a desktop drops the removed member's items it holds",
    ),
    Mutant(
        "RT76", "open", "web/static/js/app.js",
        '            !((copy.is_deleted || (webOpensWhole(copy, _sodium) &&\n                ![null, folder].includes(webTeamFolderAbove(state.syncObjects, team, copy.parent_ref)))) &&\n                team.folders[folder].slice(team.dekIndex[key][1]).every(([k]) => state.syncObjects[k]));\n',
        '            !(team.folders[folder].slice(team.dekIndex[key][1]).every(([k]) => state.syncObjects[k]));\n',
        ('tests/test_r13_restore_lost_key.py::test_an_item_comes_back_after_the_lost_key_did[old page]',),
        "data lost: once the lost key is on the server again, the page leaves the removed member's items on the replaced key",
    ),
    Mutant(
        "RT77", "open", "src/sezam/vault/resync_went_back.py",
        'team.folders[folder][team.dek_index[key][1]:]]\n',
        'team.folders[folder]]\n',
        ('tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy',),
        "a key lost long ago makes every later deletion of a member who is out come back",
    ),
    Mutant(
        "RT78", "open", "web/static/js/app.js",
        '.slice(team.dekIndex[key][1]).every(',
        '.every(',
        ('tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out',),
        "a key lost long ago makes every later deletion of a member who is out come back on the page",
    ),
    # R13 r2-launder: a copy is for the readers of its key, wherever a forged move put it.
    Mutant(
        "RL22", "open", "web/static/js/app.js",
        '    return payload.slice(7, 33).every((byte, i) => byte === payload[cut + 3 + i]);\n',
        '    return true;\n',
        ('tests/test_r13_r2_launder.py::test_a_name_put_before_foreign_fields_opens_nothing',),
        "leak: the page opens a secret put behind a name under Ops's key and seals it for Ops's readers",
    ),
    Mutant(
        "RL23", "open", "web/static/js/app.js",
        '                webKeyWidens(team, existing.dekId, teamFolder)) {\n',
        '                false) {\n',
        ('tests/test_r13_r2_launder.py::test_an_open_page_seals_its_item_for_other_readers_only_on_a_move',),
        "leak: an edit on the page seals an item of Fin for Ops's readers",
    ),
    Mutant(
        "RL26", "open", "src/sezam/vault/misplaced.py",
        '    return name is None or fields is None or name == fields\n',
        '    return True\n',
        ('tests/test_r13_r2_launder.py::test_a_name_put_before_foreign_fields_opens_nothing',),
        'an item sealed with two keys replaces the one held: the admin edits it, and the edit is a conflict',
    ),
    Mutant(
        "RL27", "open", "src/sezam/vault/misplaced.py",
        '    return not readers <= teamlog.readers(team, found[0])\n',
        '    return False\n',
        ('tests/test_r13_r2_launder.py::test_the_laptop_does_not_seal_its_item_for_ops',),
        "leak: the laptop follows a forged move the new device signed and seals its item for Ops's readers",
    ),
    Mutant(
        "RL28", "open", "src/sezam/vault/misplaced.py",
        '        return True  # a key of this account alone\n',
        '        return False\n',
        ('tests/test_r13_r2_launder.py::test_the_admins_own_folder_moved_by_a_member_goes_back', 'tests/test_r13_r2_launder.py::test_the_admins_own_items_stay_his_after_his_new_device_signed_the_move',),
        "leak: what the account's own key seals follows a forged move into a team folder",
    ),
    Mutant(
        "RL29", "revert", "src/sezam/vault/personal_root.py",
        '    if target is not None and undo_foreign_move(db, dek_mgr, team, node_id, target, held_in, signer):\n'
        '        return [node_id]\n',
        '',
        ('tests/test_r13_r2_launder.py::test_the_admins_own_folder_moved_by_a_member_goes_back',),
        "the admin's own folder a member moved stays in Ops, emptied into the root",
    ),
    Mutant(
        "RL30", "revert", "src/sezam/vault/team_log_local.py",
        '        self._follow_pulled_moves()\n'
        '        projected',
        '        projected',
        ('tests/test_r13_r2_launder.py::test_the_admins_own_items_stay_his_after_his_new_device_signed_the_move',),
        "leak: a pulled folder below a team folder is folded, all it holds sealed for that folder's readers",
    ),
    Mutant(
        "RL31", "branch", "src/sezam/vault/personal_root.py",
        '        own = "" if alone else "AND " + _OWN_WRITE\n',
        '        own = "AND " + _OWN_WRITE\n',
        ('tests/test_r13_r2_launder.py::test_the_admins_own_items_stay_his_after_his_new_device_signed_the_move',),
        'an item another device of the admin wrote stays below the forged folder, no new device reads it',
    ),
    Mutant(
        "RL33", "revert", "src/sezam/vault/sync_writers.py",
        '                 **(self._db.get_meta_json(OTHER_KEY_WRITES_META) or {})}\n',
        '                 }\n',
        ('tests/test_r13_r2_launder.py::test_an_item_the_new_device_never_saw_is_judged_again_after_the_move_back',),
        'an item refused inside Ops is never judged again once the admin moved its folder back',
    ),
    Mutant(
        "RL34", "revert", "src/sezam/vault/sync_apply.py",
        '            self._keep_replaced_fields(obj_id, existing)\n',
        '            pass\n',
        ('tests/test_r13_r2_launder.py::test_what_a_new_device_cannot_tell_has_a_way_back',),
        'data loss: the last honest copy of an item is replaced by the one a member sealed for another folder',
    ),
    Mutant(
        "RL36", "open", "mobile/lib/services/vault_service.dart",
        '        keyWidens(team!, existingDekId, teamFolder)) {\n',
        '        false) {\n',
        ('tests/test_r13_r2_launder_phone.py::test_the_phones_rules',),
        'leak: an edit on the phone seals an item for readers its key has not',
    ),
    Mutant(
        "RL37", "open", "mobile/lib/services/write_authority.dart",
        "  if (!oneKeyPayload(row['object_type'] as String, payload)) return null;\n",
        '',
        ('tests/test_r13_r2_launder_phone.py::test_a_new_phone_opens_no_item_sealed_with_two_keys', 'tests/test_r13_r2_launder_phone.py::test_the_phones_rules',),
        "leak: the phone opens a secret put behind a name under Ops's key and seals it for Ops's readers",
    ),
    Mutant(
        "RL48", "open", "web/static/js/app.js",
        '    if (!webOneKeyPayload(syncObj.object_type, payload)) return null;\n',
        '',
        (f'{RL_R1}::test_a_name_under_fins_key_before_foreign_fields_opens_nothing', f'{RL_R1}::test_an_item_sealed_with_two_keys_names_none',),
        "leak: a name under Fin's key opens the admin's own fields behind it for Fin's readers",
    ),
    Mutant(
        "RL49", "open", "web/static/js/app.js",
        '    if (!webOneKeyPayload(vaultObj.object_type, bytes)) return null;\n',
        '',
        (f'{RL_R1}::test_an_item_sealed_with_two_keys_names_none',),
        "leak: the page's re-seal under a folder's next key opens fields behind a name under the old one",
    ),
    Mutant(
        "RL64", "revert", "src/sezam/vault/crud.py",
        '            take_strays_along(self._db, self.dek_mgr, log, node_id, to_others)\n',
        '',
        (f'{RL_R1}::test_what_the_admin_moved_on_and_edited_stays_out_of_fin',),
        'what the admin moves on stays sealed for the readers of the folder it was in',
    ),
    Mutant(
        "RL65", "open", "src/sezam/vault/misplaced.py",
        ' if was_in != {target} and target not in folders}',
        ' if target not in folders}',
        (f'{RL_R1}::test_a_change_in_place_gives_no_new_readers_and_a_move_does',),
        "leak: a move inside Ops seals an item of Fin for Ops's readers",
    ),
    Mutant(
        "RL66", "open", "src/sezam/vault/misplaced.py",
        '                if not opens_whole(dek_mgr, row, key):\n                    logger.warning("%s, moved',
        '                if False:\n                    logger.warning("%s, moved',
        (f'{RL_R1}::test_a_change_in_place_gives_no_new_readers_and_a_move_does',),
        "a damaged item stops the user's move of its folder",
    ),
    Mutant(
        "RL67", "open", "src/sezam/vault/misplaced.py",
        '    if widens(team, key, target):\n        raise OtherReaders(',
        '    if False:\n        raise OtherReaders(',
        (f'{RL_R1}::test_what_an_admin_device_held_goes_back_as_far_as_it_opens[laptop-carol]',),
        "leak: the re-seal under the next key seals an item of Fin for Ops's readers",
    ),
    Mutant(
        "RL68", "revert", "src/sezam/vault/misplaced.py",
        '        raise OtherReaders(SEALED_FOR_OTHERS)\n    return True\n',
        '        raise OtherReaders(SEALED_FOR_OTHERS)\n    return False\n',
        (f'{RL_R1}::test_a_vault_of_an_older_version_keeps_the_private_folder_private',),
        "an edit in the account's own folder stays sealed for Fin's readers and never goes out",
    ),
    Mutant(
        "RL69", "revert", "src/sezam/vault/crud.py",
        '        if old_node_id == new_node_id and not self._sealed_elsewhere(header_key(row["encrypted_meta"]), new_node_id):\n',
        "        if old_node_id == new_node_id:\n",
        ("tests/test_r13_r2_launder_review1.py::test_a_change_in_place_gives_no_new_readers_and_a_move_does",),
        "no way out: the admin cannot give an item to the folder it is in",
    ),
    Mutant(
        "RL70", "revert", "src/sezam/vault/crud.py",
        '        if meta_dek_id != old_parent_dek_id and not self._sealed_elsewhere(meta_dek_id, old_parent_id):\n',
        '        if meta_dek_id != old_parent_dek_id:\n',
        (f'{RL_R1}::test_a_change_in_place_gives_no_new_readers_and_a_move_does',),
        "a subfolder moved on keeps its name under the old folder's key; the server refuses it",
    ),
    Mutant(
        "RL71", "revert", "src/sezam/vault/crud.py",
        '            if self._sealed_elsewhere(header_dek_id, row["parent_id"]):  # another',
        '            if False:  # another',
        (f'{RL_R1}::test_what_an_admin_device_held_goes_back_as_far_as_it_opens',),
        'a subfolder left on its old key has no name here',
    ),
    Mutant(
        "RL74", "open", "src/sezam/vault/reseal_plan.py",
        '    return sealed_for_readers_here(db, team, dek_id, folder_id) and ',
        '    return False and ',
        (f'{RL_R1}::test_what_an_admin_device_held_goes_back_as_far_as_it_opens[laptop-carol]',),
        "leak: the own batch's key takes an item only Fin's readers may read",
    ),
    Mutant(
        "RL77", "revert", "src/sezam/vault/personal_root.py",
        '            f"UPDATE entries SET dek_id = {named} WHERE node_id = ?',
        '            f"UPDATE entries SET dek_id = dek_id WHERE node_id = ?',
        (f'{RL_R1}::test_what_an_admin_device_held_goes_back_as_far_as_it_opens',),
        'an item left on its key is unreadable here until the next pull',
    ),
    Mutant(
        "RL81", "revert", "src/sezam/vault/sync_rekey.py",
        '                take_newer_contents(self, confirmed_team(self._db))\n',
        '',
        (f'{RL_R1}::test_the_last_edit_of_a_member_comes_along',),
        "loss: a re-key, a move and the re-seal under the next key go over the member's last edit",
    ),
    Mutant(
        "RL82", "revert", "src/sezam/vault/misplaced.py",
        'signer is None or signer == db.get_meta("user_id") or ',
        'signer is None or ',
        (f'{RL_R1}::test_whose_move_is_undone_and_where_home_is',),
        "a member's own move of a folder of theirs is undone",
    ),
    Mutant(
        "RL83", "revert", "src/sezam/vault/misplaced.py",
        '[noted[node_id][0] if node_id in noted else held_in, signer]',
        '[held_in, signer]',
        (f'{RL_R1}::test_whose_move_is_undone_and_where_home_is',),
        'a folder moved twice in one pull goes back to the wrong place',
    ),
    Mutant(
        "RL84", "open", "src/sezam/vault/misplaced.py",
        '    if found and (key_id not in team.dek_index or team.dek_index[key_id][0] != folder):\n        return None\n',
        '',
        (f'{RL_R1}::test_whose_move_is_undone_and_where_home_is',),
        "an item goes home sealed with a key that is not the folder's",
    ),
    Mutant(
        "RL87", "open", "src/sezam/vault/misplaced.py",
        '        if over is None and team_folder_at_or_above(db, team, obj.get("parent_ref")) == team.dek_index.get(key, (None,))[0]:\n            continue  # there it waits for the folder above it, or is a named conflict\n',
        '',
        ('tests/test_r13_d14_sa_r2_waits_end_synced.py::test_an_edit_while_the_kept_copy_waits_is_a_named_conflict',),
        "loss without a word: an own copy that waits below a refused folder takes the other device's edit",
    ),
    Mutant(
        "RL88", "open", "src/sezam/vault/misplaced.py",
        '        if not (same or held["queued"] and object_id not in named) or not opens',
        '        if not opens',
        (f'{RL_R1}::test_carols_copy_under_opss_key_does_not_replace_the_one_held',),
        "loss: Carol's copy of x, under Ops's key, replaces the one the laptop holds of Fin",
    ),
    Mutant(
        "RL89", "open", "src/sezam/vault/reseal_plan.py",
        '    if folder_id == db.get_meta("root_node_id") or team is None',
        '    if team is None',
        ("tests/test_r13_d14_sa_r3_log_withheld.py::test_an_item_a_re_key_missed_is_not_sealed_for_the_root_it_hung_in",),
        "loss: an item a full resync hung in the root while the log was withheld is sealed for the root: the team loses it",
    ),
    Mutant(
        "RL35", "open", "src/sezam/vault/crud.py",
        '        if folder_id == self._db.get_meta("root_node_id"):\n            return dek_id\n        try:\n',
        '        try:\n',
        (f'{RL_R1}::test_an_edit_of_what_hangs_in_the_root_while_the_log_is_withheld_takes_it_from_nobody',),
        "lockout: an edit of what a full resync hung in the root while the log was withheld takes it from the members",
    ),
    Mutant(
        "RL90", "open", "src/sezam/vault/crud.py",
        '        except OtherReaders:\n            return held\n',
        '        except OtherReaders:\n            return dek_id\n',
        (f'{RL_R2}::test_an_item_that_leaves_tier_2_goes_to_no_new_reader',),
        "leak: a change in place seals an item of this account's for Ops's readers",
    ),
    Mutant(
        "RL91", "open", "src/sezam/vault/trash.py",
        '    noted = vault._key_in_place(row["encrypted_meta"], row["dek_id"], row["node_id"])\n',
        '    noted = row["dek_id"]\n',
        (f'{RL_R2}::test_an_item_restored_from_the_trash_goes_to_no_new_reader',),
        'leak: an item out of the trash is sealed for the folder it is in, whoever reads it',
    ),
    Mutant(
        "RL92", "open", "src/sezam/vault/trash.py",
        '    dek_id = vault._key_in_place(row["encrypted_meta"], own, row["parent_id"])\n',
        '    dek_id = own\n',
        (f'{RL_R2}::test_a_folder_restored_from_the_trash_goes_to_no_new_reader',),
        'leak: the name of a folder out of the trash is sealed for the folder above it, whoever reads it',
    ),
    Mutant(
        "RL93", "open", "src/sezam/vault/crud.py",
        'entry_dek_id or self._key_in_place(\n            row["encrypted_meta"], None if own else row["dek_id"], node_id)\n',
        'entry_dek_id or (None if own else row["dek_id"])\n',
        (f'{RL_R2}::test_an_item_that_leaves_tier_2_goes_to_no_new_reader',),
        'leak: an item that leaves tier 2 is sealed for the folder it is in, whoever reads it',
    ),
    Mutant(
        "RL94", "open", "src/sezam/vault/misplaced.py",
        '    if target is None and found is None or found is not None and found[0] == target:\n',
        '    if found is None or found[0] == target:\n',
        (f'{RL_R2}::test_an_item_restored_from_the_trash_goes_to_no_new_reader',),
        "leak: what a key of this account alone seals counts as nobody's, and goes under Ops's key",
    ),
    Mutant(
        "RL95", "revert", "src/sezam/vault/trash.py",
        '        noted,\n        version,\n',
        '        row["dek_id"],\n        version,\n',
        (f'{RL_R2}::test_an_item_restored_from_the_trash_goes_to_no_new_reader',),
        'loss: an item restored on its own key is not noted with it, and does not open here',
    ),
    Mutant(
        "RL97", "revert", "src/sezam/vault/team_log_local.py",
        "self._dek_mgr, folder, changes, trash=False)\n",
        "self._dek_mgr, folder, changes)\n",
        ("tests/test_r13_r2_launder_review2.py::test_a_new_desktop_seals_no_trash_of_the_admins_own_folder_for_ops",),
        "leak: a new desktop's pull seals the trash of the admin's own folder for Ops's readers",
    ),
    Mutant(
        "RL108", "branch", "src/sezam/vault/personal_root.py",
        '"WHERE parent_id = ? AND substr(encrypted_meta, 4, 26) = ?" + live,\n',
        '"WHERE parent_id = ? AND substr(encrypted_meta, 4, 26) = ?",\n',
        ("tests/test_r13_r2_launder_review2.py::test_a_new_desktop_seals_no_trash_of_the_admins_own_folder_for_ops",),
        "leak: a new desktop's pull seals the names of the admin's deleted folders for Ops's readers",
    ),
    Mutant(
        "RL109", "open", "src/sezam/vault/misplaced.py",
        ' and target not in folders}',
        ' and target != node_id}',
        (f'{RL_R3}::test_a_moved_team_folder_gives_its_readers_nothing_that_waits_in_it',),
        "leak: a folder of the admin's own moved with Ops in it seals what waits in Ops for its readers",
    ),
    Mutant(
        "RL110", "open", "src/sezam/vault/misplaced.py",
        ' and target not in folders}',
        ' and target not in folders[1:]}',
        (f'{RL_R3}::test_a_moved_team_folder_gives_its_readers_nothing_that_waits_in_it',),
        'leak: moving Ops itself seals what waits in it for its readers',
    ),
    Mutant(
        "RL111", "open", "src/sezam/vault/misplaced.py",
        'team_folder_at_or_above(db, team, folder) for folder in folders}',
        'team_folder_at_or_above(db, team, node_id) for folder in folders}',
        (f'{RL_R3}::test_a_moved_team_folder_gives_its_readers_nothing_that_waits_in_it',),
        'leak: the team folder is asked for the moved folder only, not for each folder in it',
    ),
    Mutant(
        "RL112", "open", "src/sezam/vault/personal_root.py",
        'apart = widens(team, old_id, within)',
        'apart = widens(team, old_id, target)',
        (f'{RL_R3}::test_a_pull_of_both_moves_gives_the_readers_of_ops_nothing',),
        "leak: a pull that moves Ops into the admin's own folder seals x in it for Ops's readers",
    ),
    Mutant(
        "RL140", "open", "src/sezam/vault/revocation.py",
        '    if waits - set(move):\n',
        '    if waits:\n',
        (f'{RL_R3}::test_a_change_that_waits_for_a_move_is_told_once',),
        "the push tells of '0 change(s)' that wait for a new key",
    ),
    # R13 r2-home: what a re-key left elsewhere under the replaced key comes home after it.
    Mutant(
        "RH1", "revert", "src/sezam/vault/sync_send.py",
        "        bring_home(self)\n",
        "",
        ("tests/test_r13_r2_launder.py::test_the_removal_by_a_new_device_keeps_the_items_of_fin",),
        "lockout: after the desktop's re-key nothing comes home",
    ),
    Mutant(
        "RH2", "revert", "src/sezam/vault/sync_send.py",
        'if i in unsent and not unsent[i]["asked"]}',
        'if i not in unsent or not unsent[i]["asked"]}',
        ("tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later",),
        "a push says an item waits that just came home",
    ),
    Mutant(
        "RH3", "revert", "src/sezam/vault/bring_home.py",
        'for gen in gens[:-1]}',
        'for gen in gens}',
        ('tests/test_r13_r2_home.py::test_the_re_key_of_another_folder_brings_nothing_home',),
        "an item under a folder's current key is moved by a sync",
    ),
    Mutant(
        "RH4", "revert", "src/sezam/vault/bring_home.py",
        'WHERE is_deleted = 0 AND NOT {outbox.queued(\'t\')}"',
        'WHERE is_deleted = 0"',
        ('tests/test_r13_r2_home.py::test_what_the_desktop_takes_for_a_copy_elsewhere',),
        "leak: Fin's readers get an unsent edit the admin made in Ops",
    ),
    Mutant(
        "RH5", "revert", "src/sezam/vault/bring_home.py",
        '            if above is not None and above != ',
        '            if above != ',
        ('tests/test_r13_r2_home.py::test_what_the_desktop_takes_for_a_copy_elsewhere',),
        'leak: what the admin put into his own folder goes into Fin',
    ),
    Mutant(
        "RH6", "revert", "src/sezam/vault/bring_home.py",
        'above is not None and above != team.dek_index[key][0]',
        'above is not None',
        ('tests/test_r13_r2_launder_review1.py::test_an_item_of_the_folder_itself_at_the_last_version_stops_no_removal',),
        'an item in its own folder is sealed again by bring_home',
    ),
    Mutant(
        "RH7", "revert", "src/sezam/vault/bring_home.py",
        '                and team_folder_at_or_above(db, team, place) is not None\n',
        '',
        ('tests/test_r13_r2_launder_review1.py::test_a_vault_of_an_older_version_keeps_the_private_folder_private', 'tests/test_r13_r2_launder_review1.py::test_a_new_device_takes_nothing_out_of_the_admins_own_folder',),
        "what a new desktop refused in the admin's own folder goes into Fin",
    ),
    Mutant(
        "RH8", "revert", "src/sezam/vault/bring_home.py",
        '        while place in kept and place not in walked:',
        '        while False:',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'lockout: what is in a refused folder that a new desktop kept never comes home',
    ),
    Mutant(
        "RH9", "revert", "src/sezam/vault/bring_home.py",
        '"SELECT 1 FROM nodes WHERE id = ? UNION ALL SELECT 1 FROM entries WHERE id = ?",\n                                    (object_id, object_id)',
        '"SELECT 1 FROM nodes WHERE id = ? AND 0", (object_id,)',
        ('tests/test_r13_r2_home.py::test_what_the_desktop_takes_for_a_copy_elsewhere',),
        'what is held here is sent again from a refused copy',
    ),
    Mutant(
        "RH10", "revert", "src/sezam/vault/bring_home.py",
        '    if not opens_whole(dek_mgr, row, key):\n        return None\n',
        '',
        ('tests/test_r13_r2_launder_review1.py::test_a_copy_no_device_shows_stops_no_removal',),
        'a folder or item no client reads is signed into Fin',
    ),
    Mutant(
        "RH11", "revert", "src/sezam/vault/bring_home.py",
        '    if refused and refused[0] > base[0]:',
        '    if False:',
        ('tests/test_r13_r2_launder_review1.py::test_the_last_edit_of_a_member_comes_along', 'tests/test_r13_r2_launder_review1.py::test_a_newer_copy_put_elsewhere_does_not_replace_what_fin_holds',),
        'lockout: the server holds a newer copy, refused here; what is sent below it conflicts for good',
    ),
    Mutant(
        "RH12", "revert", "src/sezam/vault/bring_home.py",
        '    if place not in came and ',
        '    if ',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'what is in a folder that came home loses its place',
    ),
    Mutant(
        "RH13", "revert", "src/sezam/vault/bring_home.py",
        '    if place not in came and team_folder_at_or_above(db, team, place) != folder:',
        '    if place not in came:',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'what is in its own folder already is moved out of its subfolder',
    ),
    Mutant(
        "RH14", "revert", "src/sezam/vault/bring_home.py",
        ' and stray["place"] not in tries}',
        '}',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'what is in a folder the server refuses waits for good',
    ),
    Mutant(
        "RH15", "revert", "src/sezam/vault/bring_home.py",
        'key=lambda i: (tries.get(i, 0), i)',
        'key=lambda i: i',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'copies refused before keep the others waiting',
    ),
    Mutant(
        "RH16", "revert", "src/sezam/vault/bring_home.py",
        '        if not (left[True] and left[False]):',
        '        if not left[True]:',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'every sync asks for all copies the server refuses',
    ),
    Mutant(
        "RH17", "revert", "src/sezam/vault/bring_home.py",
        '        if not (left[True] and left[False]):',
        '        if not left[False]:',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'one sync brings home without a bound',
    ),
    Mutant(
        "RH18", "revert", "src/sezam/vault/bring_home.py",
        '    except (RuntimeError, OSError) as exc:',
        '    except RuntimeError as exc:',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'a push without network on the way ends in an error',
    ),
    Mutant(
        "RH19", "revert", "src/sezam/vault/bring_home.py",
        '(exc.status >= 500 or exc.status in (401, 429))',
        'False',
        ('tests/test_r13_r2_home.py::test_refused_copies_keep_no_other_one_waiting',),
        'a server that is busy is asked for every copy',
    ),
    Mutant(
        "RH20", "revert", "src/sezam/vault/bring_home.py",
        '        todo += [i for i in order if waits.get(i) == object_id]\n',
        '',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'what is in a folder that came home waits',
    ),
    Mutant(
        "RH21", "revert", "src/sezam/vault/bring_home.py",
        'not client.team_log_trusted() or ',
        '',
        ('tests/test_r13_r2_home.py::test_only_an_admin_with_a_trusted_log_brings_home',),
        'security: objects are sealed by a log this device does not trust',
    ),
    Mutant(
        "RH22", "revert", "src/sezam/vault/bring_home.py",
        ' or not teamlog.is_admin(team, client._user_id)\n',
        '\n',
        ('tests/test_r13_r2_home.py::test_only_an_admin_with_a_trusted_log_brings_home',),
        "a member's device asks for what the admin's re-key left on every push",
    ),
    Mutant(
        "RH23", "revert", "src/sezam/vault/sync_writers.py",
        '                    obj_id in kept and kept[obj_id].get("client_signature") == obj.get("client_signature")\n                    or (',
        '                    (',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'lockout: judged again after the re-key, no copy comes home',
    ),
    Mutant(
        "RH24", "revert", "src/sezam/vault/sync_writers.py",
        'obj_id in kept and kept[obj_id].get("client_signature") == obj.get("client_signature")',
        'obj_id in kept',
        ('tests/test_r13_r2_home.py::test_another_old_copy_than_the_one_judged_comes_home_nowhere',),
        "leak: another copy under the replaced key, by who may not write in Fin, goes to Fin's new readers",
    ),
    Mutant(
        "RH25", "revert", "src/sezam/vault/sync_writers.py",
        '(obj_id in below or refusals.get(obj_id) == OTHER_FOLDERS_KEY)',
        '(refusals.get(obj_id) == OTHER_FOLDERS_KEY)',
        ('tests/test_r13_r2_home.py::test_a_desktop_that_stops_after_the_re_key_brings_them_home_later',),
        'what is in a refused folder is not kept',
    ),
    Mutant(
        "RH26", "revert", "src/sezam/vault/sync_writers.py",
        '\n                    and belongs_to_its_key(team, obj, self._signer_id(obj))\n',
        '\n',
        ('tests/test_r13_r2_launder.py::test_what_carol_alone_signed_never_goes_into_fin',),
        'security: what a reader of Fin wrote is signed into Fin',
    ),
    Mutant(
        "RH27", "revert", "src/sezam/vault/sync_resync.py",
        '                and folder_served_in(self._db, team, objects, obj) in (None, found[0])\n',
        '',
        ('tests/test_r13_r2_home.py::test_an_old_copy_shown_after_the_re_key_comes_home_nowhere',),
        'a copy sealed for another team folder is taken where the server has it, past the check that brings it home',
    ),
    Mutant(
        "RH28", "revert", "src/sezam/vault/misplaced.py",
        '    while place in above and place not in team.folders and place not in walked:',
        '    while False:',
        ('tests/test_r13_r2_home.py::test_an_old_copy_shown_after_the_re_key_comes_home_nowhere',),
        'what is in a folder of the same pull is taken as in no team folder',
    ),
    Mutant(
        "RH29", "revert", "src/sezam/vault/misplaced.py",
        'ValueError, TypeError, AttributeError, RecursionError):\n        return False',
        'ValueError, TypeError, AttributeError):\n        return False',
        ('tests/test_r13_r2_home.py::test_a_newer_copy_nested_too_deep_stops_no_removal',),
        'lockout: JSON nested too deep ends every push and with it the removal',
    ),
    Mutant(
        "RH30", "revert", "src/sezam/vault/misplaced.py",
        '        return row["version"] < MAX_OBJECT_VERSION and all(',
        '        return all(',
        ('tests/test_r13_r2_launder_review1.py::test_a_move_leaves_behind_what_has_no_version_left',),
        'an item at the last version is sealed again by a move of its folder: no server takes it, on every push',
    ),
    Mutant(
        "RH31", "revert", "src/sezam/vault/misplaced.py",
        '"name", ""), str)',
        '"name", ""), object)',
        ('tests/test_r13_r2_launder_review1.py::test_a_copy_no_device_shows_stops_no_removal',),
        'an item whose name is no text comes along',
    ),
    Mutant(
        "RH32", "revert", "src/sezam/vault/misplaced.py",
        ' or not opens_whole(dek_mgr, row_of(obj, key), key):',
        ':',
        ('tests/test_r13_r2_launder_review1.py::test_the_last_edit_of_a_member_comes_along',),
        'loss: a newer copy that is no item once opened replaces the readable one held',
    ),
    Mutant(
        "RH33", "revert", "src/sezam/vault/crud.py",
        ' or not (self._sealed_elsewhere(sealed_with, r["parent_id"])\n',
        ' or not (False\n',
        ('tests/test_r13_r2_launder_review2.py::test_a_folder_named_anew_in_place_stops_no_removal',),
        'lockout: a folder named anew where a forged move put it fails every push of the re-key',
    ),
    Mutant(
        "RH35", "revert", "web/static/js/app.js",
        '    if (await bringWebStraysHome(_sodium, left)) {',
        '    if (false) {',
        ('tests/test_r13_r2_launder.py::test_the_removal_by_a_new_device_keeps_the_items_of_fin',),
        "lockout: after the page's re-key nothing comes home",
    ),
    Mutant(
        "RH36", "revert", "web/static/js/app.js",
        '        await pullAndBuildTreeLocked(session, false, left);',
        '        await pullAndBuildTreeLocked(session);',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'one refresh brings home without a bound',
    ),
    Mutant(
        "RH37", "revert", "web/static/js/app.js",
        '    if (batch.objects.length) await noteWebStrays(_sodium);\n',
        '',
        ('tests/test_r13_r2_launder.py::test_the_removal_by_a_new_device_keeps_the_items_of_fin',),
        'lockout: the page forgets what it judged',
    ),
    Mutant(
        "RH38", "revert", "web/static/js/app.js",
        'copies.find(one => webMayComeHome(team, one) && webOpensWhole(one, _sodium))',
        'copies.find(one => webOpensWhole(one, _sodium))',
        ('tests/test_r13_r2_launder.py::test_what_carol_alone_signed_never_goes_into_fin',),
        'security: the page signs into Fin what a reader of Fin wrote',
    ),
    Mutant(
        "RH39", "revert", "web/static/js/app.js",
        'copies.find(one => webMayComeHome(team, one) && webOpensWhole(one, _sodium))',
        'copies.find(one => webMayComeHome(team, one))',
        ('tests/test_r13_r2_launder_review1.py::test_a_copy_no_device_shows_stops_no_removal',),
        'the page signs into Fin what no client reads',
    ),
    Mutant(
        "RH40", "revert", "web/static/js/app.js",
        '[newest, held].find(one => one?.client_signature === noted[id].signature)',
        'held || newest',
        ('tests/test_r13_r2_home.py::test_another_old_copy_than_the_one_judged_comes_home_nowhere',),
        "leak: another copy under the replaced key goes to Fin's new readers",
    ),
    Mutant(
        "RH41", "revert", "web/static/js/app.js",
        '        if (TL.currentKey(team, team.dekIndex[payloadDekId(copy)][0]) === payloadDekId(copy)) continue;  // not re-keyed (yet)\n',
        '',
        ('tests/test_r13_r2_home.py::test_the_re_key_of_another_folder_brings_nothing_home',),
        "the page moves an item under its folder's current key",
    ),
    Mutant(
        "RH42", "revert", "web/static/js/app.js",
        "if (copy.object_type === 'node') return typeof opened.name === 'string';",
        "if (copy.object_type === 'node') return true;",
        ('tests/test_r13_r2_launder_review2.py::test_what_no_client_writes_does_not_go_into_fin',),
        'the page signs a folder whose name is no text into Fin',
    ),
    Mutant(
        "RH43", "revert", "web/static/js/app.js",
        "typeof opened.meta?.name === 'string' && Array.isArray(opened",
        'Array.isArray(opened',
        ('tests/test_r13_r2_launder_review1.py::test_a_copy_no_device_shows_stops_no_removal',),
        'the page signs an item no client reads',
    ),
    Mutant(
        "RH44", "revert", "web/static/js/app.js",
        "        opened.data.fields.every(field => field && typeof field === 'object' && 'key' in field && 'value' in field);",
        '        true;',
        ('tests/test_r13_r2_launder_review2.py::test_what_no_client_writes_does_not_go_into_fin',),
        'the page signs an item no client writes into Fin',
    ),
    Mutant(
        "RH45", "revert", "web/static/js/app.js",
        '        if (!above || (held && !live(held))) continue;',
        '        if (held && !live(held)) continue;',
        ('tests/test_r13_r2_launder_review1.py::test_a_vault_of_an_older_version_keeps_the_private_folder_private', 'tests/test_r13_r2_launder_review1.py::test_a_new_device_takes_nothing_out_of_the_admins_own_folder', 'tests/test_r13_r2_launder_review1.py::test_what_the_admin_moved_on_and_edited_stays_out_of_fin',),
        'leak: the page takes what the admin put into his own folder into Fin',
    ),
    Mutant(
        "RH46", "revert", "web/static/js/app.js",
        '        if (!above || (held && !live(held))) continue;',
        '        if (!above) continue;',
        ('tests/test_r13_r2_launder_review1.py::test_a_newer_copy_put_elsewhere_does_not_replace_what_fin_holds',),
        "a deleted item comes back; a folder under an item's id is sent as one",
    ),
    Mutant(
        "RH47", "revert", "web/static/js/app.js",
        '        if (state.outbox?.[id] || state.syncConflicts?.[id]) continue;\n        const held',
        '        const held',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        "loss: the page's unsent change is overtaken by the copy it was made on",
    ),
    Mutant(
        "RH48", "revert", "web/static/js/app.js",
        ' && Number(apart.version) > Number(held.version)));',
        '));',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        'the page takes an older copy than the one it holds',
    ),
    Mutant(
        "RH49", "revert", "web/static/js/app.js",
        '(folderOf(apart) === folderOf(held) && Number',
        '(Number',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        "the page takes a copy under another folder's key in place of the one held in Fin",
    ),
    Mutant(
        "RH50", "revert", "web/static/js/app.js",
        '        if (held && above === folderOf(held) && !(newer &&',
        '        if (held && above === folderOf(held) || false && !(newer &&',
        ('tests/test_r13_r2_launder_review1.py::test_the_last_edit_of_a_member_comes_along', 'tests/test_r13_r2_launder_review1.py::test_a_newer_copy_put_elsewhere_does_not_replace_what_fin_holds',),
        'lockout: what the page holds in Fin stays on the replaced key when the server has it elsewhere',
    ),
    Mutant(
        "RH51", "revert", "web/static/js/app.js",
        '(noted[id] || webMayComeHome(team, apart))',
        'webMayComeHome(team, apart)',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        'what the page judged before the re-key is judged again after it',
    ),
    Mutant(
        "RH52", "revert", "web/static/js/app.js",
        '(noted[id] || webMayComeHome(team, apart))',
        'true',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        'the page writes back what an account without write access moved',
    ),
    Mutant(
        "RH53", "revert", "web/static/js/app.js",
        '![null, above].includes(teamFolderOf(apart.parent_ref))',
        'true',
        ('tests/test_r13_r2_home.py::test_what_the_page_takes_for_a_copy_elsewhere',),
        'the page writes back what the server has in Fin',
    ),
    Mutant(
        "RH54", "revert", "web/static/js/app.js",
        '.sort((a, b) => noted[a].tries - noted[b].tries)',
        '',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'copies refused before keep the others waiting',
    ),
    Mutant(
        "RH55", "revert", "web/static/js/app.js",
        '    const waits = id => due.has(due.get(id).parent_ref) && !noted[due.get(id).parent_ref].tries;',
        '    const waits = id => due.has(due.get(id).parent_ref);',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'what is in a folder the server refuses waits for good',
    ),
    Mutant(
        "RH56", "revert", "web/static/js/app.js",
        '        todo.push(...waiting.filter(one => due.get(one).parent_ref === id));\n',
        '',
        ('tests/test_r13_r2_launder_review3.py::test_what_is_held_here_and_the_server_would_refuse_stops_no_removal',),
        'what is in a folder that came home waits',
    ),
    Mutant(
        "RH57", "revert", "web/static/js/app.js",
        '        if (left.home <= 0 || left.refused <= 0) break;',
        '        if (left.refused <= 0) break;',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'one refresh brings home without a bound',
    ),
    Mutant(
        "RH58", "revert", "web/static/js/app.js",
        '        if (left.home <= 0 || left.refused <= 0) break;',
        '        if (left.home <= 0) break;',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'every refresh asks for all copies the server refuses',
    ),
    Mutant(
        "RH59", "revert", "web/static/js/app.js",
        'came.has(at) || webTeamFolderAbove(state.syncObjects, team, at) === folder ? at : folder',
        'came.has(at) ? at : folder',
        ('tests/test_r13_r2_home.py::test_a_page_closed_after_the_re_key_brings_them_home_later',),
        'what is in its own folder already loses its place',
    ),
    Mutant(
        "RH60", "revert", "web/static/js/app.js",
        'came.has(at) || webTeamFolderAbove(state.syncObjects, team, at) === folder ? at : folder',
        'webTeamFolderAbove(state.syncObjects, team, at) === folder ? at : folder',
        ('tests/test_r13_r2_home.py::test_a_page_closed_after_the_re_key_brings_them_home_later',),
        'what is in a folder that came home loses its place',
    ),
    Mutant(
        "RH61", "revert", "web/static/js/app.js",
        'refusedCopy && Number(refusedCopy.version) > Number(copy.version) ? refusedCopy : copy',
        'copy',
        ('tests/test_r13_r2_launder_review1.py::test_the_last_edit_of_a_member_comes_along', 'tests/test_r13_r2_launder_review1.py::test_a_newer_copy_put_elsewhere_does_not_replace_what_fin_holds',),
        'lockout: the server holds a newer copy, refused here; what is sent below it conflicts for good',
    ),
    Mutant(
        "RH62", "revert", "web/static/js/app.js",
        '            if (sealed && !err.status) break;  // no answer: nothing about this copy\n',
        '',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'a refresh without network counts against the copy',
    ),
    Mutant(
        "RH63", "revert", "web/static/js/app.js",
        '            if (err.status >= 500 || [401, 429].includes(err.status)) break;\n',
        '',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'a server that is busy is asked for every copy',
    ),
    Mutant(
        "RH64", "revert", "web/static/js/app.js",
        "['owner_only', 'shared'].includes(obj.write_policy) ? obj.write_policy : null",
        'obj.write_policy || null',
        ('tests/test_r13_r2_launder_review3.py::test_a_write_policy_the_server_made_up_stops_no_removal_on_the_page',),
        'lockout: the page sends back a write policy the server made up: 422 for the whole re-key',
    ),
    Mutant(
        "RH66", "revert", "src/sezam/vault/sync_writers.py",
        '\n                    or edits_what_is_held(self._db, team, obj, self._signer_id(obj))):',
        '):',
        ('tests/test_r13_r2_home.py::test_no_older_copy_goes_above_an_edit_after_a_crash', 'tests/test_r13_r2_home.py::test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit',),
        "loss: a device away since the edit seals its older copy above a member's sent edit",
    ),
    Mutant(
        "RH67", "revert", "src/sezam/vault/misplaced.py",
        'found is not None and teamlog.may_write(team, found[0], signer) and db.fetchone(',
        'found is not None and db.fetchone(',
        ('tests/test_r13_r2_home.py::test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit',),
        'security: what a reader of Fin wrote replaces what the desktop holds',
    ),
    Mutant(
        "RH68", "revert", "src/sezam/vault/misplaced.py",
        '(obj["id"], obj["id"])) is not None\n\n\ndef folder_served_in',
        '(obj["id"], obj["id"])) is not False\n\n\ndef folder_served_in',
        ('tests/test_r13_r2_home.py::test_another_old_copy_than_the_one_judged_comes_home_nowhere', 'tests/test_r13_r2_home.py::test_an_old_copy_shown_after_the_re_key_comes_home_nowhere',),
        "leak: an old copy of what is not held here goes to Fin's new readers",
    ),
    Mutant(
        "RH69", "revert", "src/sezam/vault/misplaced.py",
        '"SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (obj["id"], obj["id"])) is not None',
        '"SELECT 1 FROM entries WHERE id = ?", (obj["id"], obj["id"])) is not None',
        ('tests/test_r13_r2_home.py::test_an_old_copy_shown_after_the_re_key_comes_home_nowhere',),
        'an old copy of a deleted item is kept to come home',
    ),
    Mutant(
        "RH70", "revert", "web/static/js/app.js",
        'const edited = held && TL.mayWrite(',
        'const edited = newest && TL.mayWrite(',
        ('tests/test_r13_r2_home.py::test_another_old_copy_than_the_one_judged_comes_home_nowhere',),
        "leak: another old copy of what the page does not hold goes to Fin's new readers",
    ),
    Mutant(
        "RH71", "revert", "web/static/js/app.js",
        'const edited = held && TL.mayWrite(team, team.dekIndex[payloadDekId(newest)][0], newest.signer || newest.owner_id) &&',
        'const edited = held &&',
        ('tests/test_r13_r2_home.py::test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit',),
        'security: the page signs into Fin what a reader of Fin wrote after the re-key',
    ),
    Mutant(
        "RH72", "revert", "web/static/js/app.js",
        ' &&\n            webOpensWhole(newest, _sodium);',
        ';',
        ('tests/test_r13_r2_home.py::test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit',),
        'the page signs into Fin a later copy nobody reads',
    ),
    Mutant(
        "RH73", "revert", "web/static/js/app.js",
        'const copy = edited ? newest : ',
        'const copy = ',
        ('tests/test_r13_r2_home.py::test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit',),
        "loss: the page seals the copy it noted above a member's later edit",
    ),
    Mutant(
        "RH74", "revert", "web/static/js/app.js",
        'out.set(id, [...(newer ? [apart] : []), ...(held ? [held] : [])]);',
        'out.set(id, [...(newer && !(held && above === folderOf(held)) ? [apart] : []), ...(held ? [held] : [])]);',
        ('tests/test_r13_r2_home.py::test_no_older_copy_goes_above_an_edit_moved_on',),
        "loss: the page seals the copy it holds in Fin above a member's edit in another folder",
    ),
    Mutant(
        "RH75", "revert", "web/static/js/app.js",
        '            delete noted[id];\n            console',
        '            console',
        ('tests/test_r13_r2_home.py::test_a_page_brings_home_no_more_than_it_may',),
        'the page keeps the notes of what came home for good',
    ),
    Mutant(
        "RH76", "revert", "web/static/js/app.js",
        'parent_ref: (held || copy).parent_ref',
        'parent_ref: copy.parent_ref',
        ('tests/test_r13_r2_home.py::test_no_older_copy_goes_above_an_edit_moved_on',),
        'what the page holds in a folder of Fin comes home beside it',
    ),
    Mutant(
        "RH77", "revert", "src/sezam/vault/misplaced.py",
        'obj.get("parent_ref")) == team.dek_index.get(key, (None,))[0]:',
        'obj.get("parent_ref")) in (None, team.dek_index.get(key, (None,))[0]):',
        (f'{EV}::test_an_edit_moved_into_a_folder_not_known_here_is_read_at_once',),
        "a member's edit in a folder not known here is taken for one that waits: the older one is read",
    ),
    Mutant(
        "RH78", "revert", "src/sezam/vault/misplaced.py",
        "        if stays_because([(row[column], kind) for column, kind in parts], object_id, row[\"version\"],\n",
        "        if False and stays_because([(row[column], kind) for column, kind in parts], object_id, row[\"version\"],\n",
        ('tests/test_r13_r2_home.py::test_a_copy_too_big_for_the_server_planted_elsewhere_stops_no_removal',),
        'lockout: contents over 1 MiB planted in Ops go into Fin; its re-key can never be sent',
    ),
    Mutant(
        "RH79", "revert", "src/sezam/vault/rekey_net.py",
        'padded_size(2 + len(plain))',
        '(2 + len(plain))',
        ('tests/test_r13_r2_home.py::test_a_copy_too_big_for_the_server_planted_elsewhere_stops_no_removal',),
        'lockout: contents sealed without padding go over 1 MiB when Fin is re-keyed',
    ),
    Mutant(
        "RH80", "revert", "src/sezam/vault/misplaced.py",
        '            db.execute("UPDATE entries SET dek_id = (SELECT id FROM deks WHERE id = ?) WHERE id = ?", (key, object_id))\n',
        '            pass\n',
        ('tests/test_r13_r2_home.py::test_an_edit_under_fins_next_key_is_read_at_once',),
        "an item with contents under Fin's next key is opened with the key before",
    ),
    Mutant(
        "RH81", "open", "src/sezam/vault/misplaced.py",
        '        if held["queued"]:\n            _under',
        '        if False:\n            _under',
        (f'{RL_R2}::test_an_unsent_edit_is_not_replaced_by_the_copy_a_pull_refused',),
        "loss: a member's newer edit replaces this device's unsent one",
    ),
    Mutant(
        "RH82", "revert", "src/sezam/vault/sync_writers.py",
        '            if not obj.get("is_deleted") and (\n                    obj_id in kept',
        '            if (\n                    obj_id in kept',
        ('tests/test_r13_r2_home.py::test_a_deleted_copy_comes_home_nowhere',),
        'what a member deleted comes back into Fin with the way home',
    ),
    Mutant(
        "EM1", "revert", "src/sezam/vault/misplaced.py",
        '((held["base_version"] or 0) if held["queued"] else held["version"])',
        'held["version"]',
        (f'{EV}::test_the_device_that_moves_the_folder_sends_the_edit_along',),
        "loss: the seal of a move counts as newer than the member's edit it goes over",
    ),
    Mutant(
        "EM2", "revert", "src/sezam/vault/misplaced.py",
        '(held["base_version"] or 0)',
        'held["base_version"]',
        (f'{EV}::test_an_item_whose_first_answer_was_lost',),
        'no sync ends: a queued item with no known server copy is compared with one',
    ),
    Mutant(
        "EM3", "revert", "src/sezam/vault/misplaced.py",
        'header_key((made_on or held)["encrypted_meta"])',
        'header_key(held["encrypted_meta"])',
        (f'{EV}::test_the_device_that_moves_the_folder_sends_the_edit_along',),
        "loss: the device that moved the folder holds y under Ops's key and sends its older contents",
    ),
    Mutant(
        "EM4", "open", "src/sezam/vault/misplaced.py",
        'made_on is None or plain(made_on) != contents)',
        'made_on is not None and plain(made_on) != contents)',
        (f'{EV}::test_an_item_whose_first_answer_was_lost',),
        "loss: the user's own unsent item is replaced when no copy it builds on is known",
    ),
    Mutant(
        "EM5", "revert", "src/sezam/vault/misplaced.py",
        'if copy is None or "server" in copy:',
        'if copy is None:',
        (f'{EV}::test_a_conflict_kept_before_is_no_licence_for_the_next_edit',),
        "no sync ends: a change kept over a named conflict has a copy of another form below it",
    ),
    Mutant(
        "EM6", "revert", "src/sezam/vault/misplaced.py",
        '    own = contents is not None and (',
        '    own = (',
        (f'{EV}::test_what_does_not_open_here_stops_no_removal',),
        'lockout: a queued copy that does not open here ends every sync',
    ),
    Mutant(
        "EM7", "revert", "src/sezam/vault/misplaced.py",
        'header_key((newer if contents is None else held)[column])',
        'header_key(held[column])',
        (f'{EV}::test_what_does_not_open_here_stops_no_removal',),
        'lockout: a queued copy with no readable header ends every sync',
    ),
    Mutant(
        "EM8", "revert", "src/sezam/vault/misplaced.py",
        '    if not own:\n        contents = plain(newer)\n    else:',
        '    if own:',
        (f'{EV}::test_the_device_that_moves_the_folder_sends_the_edit_along',),
        "loss: the older contents go above the member's edit",
    ),
    Mutant(
        "EM9", "revert", "src/sezam/vault/misplaced.py",
        '        client._keep_replaced_fields(object_id, newer)\n',
        '        pass\n',
        (f'{EV}::test_the_users_own_unsent_edit_goes_and_hers_is_in_the_history',),
        "loss: the member's edit is in no history",
    ),
    Mutant(
        "EM10", "revert", "src/sezam/vault/misplaced.py",
        'max(held["version"], obj["version"]) + 1',
        'held["version"] + 1',
        (f'{EV}::test_the_device_that_moves_the_folder_sends_the_edit_along',),
        'the server refuses what is sealed at the version it holds',
    ),
    Mutant(
        "EM11", "revert", "src/sezam/vault/misplaced.py",
        'max(held["version"], obj["version"]) + 1',
        'obj["version"] + 1',
        (f'{EV}::test_a_conflict_kept_before_is_no_licence_for_the_next_edit',),
        "two contents of this device's under one version",
    ),
    Mutant(
        "EM12", "revert", "src/sezam/vault/misplaced.py",
        'version=version - held["is_deleted"]',
        'version=version',
        (f'{EV}::test_an_unsent_delete_takes_her_edit_into_the_trash',),
        "a delete's contents are sealed at another version than any client's",
    ),
    Mutant(
        "EM13", "revert", "src/sezam/vault/misplaced.py",
        '    client._set_base(object_id, obj["version"], obj["payload_hash"], parent=obj.get("parent_ref"))\n',
        '',
        (f'{EV}::test_the_users_own_unsent_edit_goes_and_hers_is_in_the_history',),
        'the edit is taken again at every sync, into the history each time',
    ),
    Mutant(
        "EM14", "revert", "web/static/js/app.js",
        'sealsAgain(edit, Number(edit.version) + 1)) from = edit;',
        'sealsAgain(edit, Number(edit.version) + 1)) from = syncObj;',
        (f'{EV}::test_the_removal_of_the_writer_sends_her_last_edit_home',),
        'loss: the page seals the older copy above the last edit of the member it removes',
    ),
    Mutant(
        "EM15", "revert", "web/static/js/app.js",
        'webOpensWhole(edit, _sodium) && sealsAgain(edit, Number(edit.version) + 1)) from',
        'webOpensWhole(edit, _sodium)) from',
        (f'{EV}::test_a_last_edit_no_client_seals_again_stops_no_removal_on_the_page',),
        'lockout: the copy held whole stays on the key the removed member holds',
    ),
    Mutant(
        "EM16", "revert", "web/static/js/app.js",
        '                    leftOut.delete(syncObj.id);  // it, or the copy taken, goes below\n',
        '',
        (f'{EV}::test_a_last_edit_no_client_seals_again_stops_no_removal_on_the_page',),
        'the page tells the admin that an item stays on its old key, which it does not',
    ),
    Mutant(
        "EM17", "revert", "src/sezam/vault/misplaced.py",
        '        if not (same or held["queued"] and object_id not in named) or not opens',
        '        if not same or not opens',
        (f'{EV}::test_an_item_taken_into_hers_whose_answer_was_lost',),
        "loss: a change made on another folder's copy goes above the member's edit, which is nowhere",
    ),
    Mutant(
        "EM18", "open", "src/sezam/vault/misplaced.py",
        '(not same or made_on is None or',
        '(made_on is None or',
        (f'{EV}::test_a_copy_under_another_folders_key_replaces_nothing',),
        "a copy under another folder's key replaces what the user holds, with no history",
    ),
    Mutant(
        "EM19", "open", "src/sezam/vault/misplaced.py",
        '    if contents is None and not same:\n',
        '    if False:\n',
        (f'{EV}::test_a_copy_under_another_folders_key_replaces_nothing',),
        "Carol's copy under Ops's key takes the place of a damaged item of Fin",
    ),
    Mutant(
        "EM20", "revert", "src/sezam/vault/misplaced.py",
        'plain(made_on) != contents)',
        'plain(made_on)[-1:] != contents[-1:])',
        (f'{EV}::test_what_else_is_a_change_of_the_users_own',),
        "loss: the user's unsent new name of an item is replaced",
    ),
    Mutant(
        "EM21", "revert", "src/sezam/vault/misplaced.py",
        'deleted=True)[0] for column, kind in parts]',
        'deleted=False)[0] for column, kind in parts]',
        (f'{EV}::test_what_else_is_a_change_of_the_users_own',),
        "loss: an edit the user made before an unsent delete is in no trash",
    ),
    Mutant(
        "EM22", "revert", "src/sezam/vault/misplaced.py",
        'obj["payload_hash"], parent=obj.get("parent_ref"))',
        'obj["payload_hash"])',
        (f'{EV}::test_the_device_that_moves_the_folder_sends_the_edit_along',),
        'the change does not know where the server has the copy it is built on',
    ),
    Mutant(
        "EM23", "revert", "web/static/js/app.js",
        'if (edit && webOpensWhole(edit, _sodium) && sealsAgain',
        'if (edit && sealsAgain',
        (f'{EV}::test_a_last_edit_no_client_seals_again_stops_no_removal_on_the_page',),
        "loss: an item without fields, by the removed member, goes over the copy held whole",
    ),
    Mutant(
        "EM24", "revert", "web/static/js/app.js",
        'const unnamed = !sealsAgain(from, version);',
        'const unnamed = !sealsAgain(syncObj, version);',
        (f'{EV}::test_a_page_whose_own_copy_does_not_open_takes_her_edit',),
        "loss: her whole edit stays out of the re-key when the copy held is damaged",
    ),
    Mutant(
        "EM25", "revert", "web/static/js/app.js",
        'oldPayload, syncObj.id, from.version, view.deks',
        'oldPayload, syncObj.id, syncObj.version, view.deks',
        (f'{EV}::test_the_removal_of_the_writer_sends_her_last_edit_home',),
        'lockout: the removal stops at a folder the removed member renamed',
    ),
    Mutant(
        "EM26", "open", "src/sezam/vault/misplaced.py",
        'held["queued"] and object_id not in named)',
        'held["queued"])',
        ('tests/test_r13_desktop_conflict_below_refused_folder.py::test_keep_server_without_the_copy_held',),
        "security: a change named as a conflict builds on Carol's forged copy, and '--keep server' takes it",
    ),
    Mutant(
        "EM27", "revert", "src/sezam/vault/sync_rekey.py",
        '                    return newest_held(self._db, self._dek_mgr, cand.team, old_id, folder_id)',
        '                    return None',
        (f'{EV}::test_a_delete_a_waiting_rekey_names_goes_under_the_newest_key_held',),
        "security: an unsent delete takes the member's new edit along under the key a removed member holds",
    ),
    Mutant(
        "EM28", "revert", "src/sezam/vault/sync_rekey.py",
        'if tomb:  # nothing waits for it (R18-H3)',
        'if tomb and isinstance(to, FolderKeyNotHeld):',
        (f'{EV}::test_a_delete_a_waiting_rekey_names_goes_under_the_newest_key_held',),
        "security: the same on a member's device, whose log gives it no key of the new place",
    ),
    Mutant(
        "EM32", "open", "src/sezam/vault/misplaced.py",
        'if team_folder_at_or_above(db, team, folder) == team.dek_index[key][0]:',
        'if False:',
        ('tests/test_reseal_ownership_rules.py::test_a_tombstone_waits_for_nothing_when_the_current_key_is_not_held',),
        "a delete in its own folder, whose current key is not held here, leaves its key (R18-H3)",
    ),
    Mutant(
        "EM29", "revert", "src/sezam/vault/misplaced.py",
        'reversed(line[line.index(key) + 1:])',
        'line[line.index(key) + 1:]',
        (f'{EV}::test_a_delete_a_waiting_rekey_names_goes_under_the_newest_key_held',),
        "security: after two removals the delete goes under a key the second one replaced",
    ),
    Mutant(
        "EM30", "revert", "src/sezam/vault/misplaced.py",
        '            continue\n    return None\n',
        '            break\n    return None\n',
        (f'{EV}::test_a_delete_a_waiting_rekey_names_goes_under_the_newest_key_held',),
        "security: the newest key withheld, the delete stays on the oldest one",
    ),
    Mutant(
        "EM31", "open", "web/static/js/app.js",
        'const [edit] = strays.get(syncObj.id) || [];',
        'const edit = apart.copy;',
        (f'{EV}::test_her_edit_for_another_folder_stays_out_of_the_batch',),
        "security: what the removed member wrote for another folder is sealed for this one",
    ),
    Mutant(
        "EM33", "revert", "src/sezam/vault/sync_rekey.py",
        '            take_newer_contents(self, confirmed_team(self._db), object_ids)\n',
        '',
        (f'{EV}::test_the_rebase_of_a_re_key_takes_her_edit_along',),
        "loss: a refused re-key, rebased, seals the older contents above the member's edit",
    ),
    Mutant(
        "EM34", "revert", "src/sezam/vault/misplaced.py",
        'if over is None and team_folder_at_or_above(',
        'if team_folder_at_or_above(',
        (f'{EV}::test_an_edit_and_a_move_that_land_while_the_removal_starts',),
        "loss: the same where this device still has the folder in its old place",
    ),
    Mutant(
        "EM35", "revert", "src/sezam/vault/sync_push.py",
        '                    take_newer_contents(self, confirmed_team(self._db), {obj["id"]})\n',
        '',
        (f'{EV}::test_a_folder_moved_elsewhere_that_is_a_conflict_here',),
        "loss: a push sends this device's change above the member's edit, which is in no history",
    ),
    Mutant(
        "EM36", "revert", "src/sezam/vault/rekey_trash.py",
        '    take_newer_contents(client, confirmed_team(db), {folder})\n',
        '',
        (f'{EV}::test_a_folder_sent_again_for_what_is_in_it_keeps_her_name',),
        "loss: a folder sent again for an item in it loses the member's new name",
    ),
    Mutant(
        "EM37", "open", "src/sezam/vault/misplaced.py",
        '        if over is not None and object_id not in over:\n            continue\n',
        '',
        (f'{EV}::test_a_folder_sent_again_for_what_is_in_it_keeps_her_name',),
        "a change of an item below that folder is no named conflict any more",
    ),
    Mutant(
        "RL98", "revert", "src/sezam/vault/personal_root.py",
        "(is_deleted = 0 OR id IN (SELECT object_id FROM outbox WHERE kind = 'write'))",
        'is_deleted = 0',
        (f'{RL_R2}::test_a_delete_a_waiting_rekey_names_goes_under_the_key_its_folder_folds_into',),
        'a delete a waiting re-key names stays on the key its folder folded away',
    ),
    Mutant(
        "RL99", "revert", "src/sezam/vault/crud.py",
        '            if self._key_in_place(row["encrypted_meta"], held[0], row["parent_id"]) is None:\n',
        '            if False:\n',
        (f'{RL_R2}::test_a_folder_of_a_member_in_the_admins_own_tree_can_be_named_anew',),
        "a member's folder in the admin's own tree keeps Fin's key with a new name; the server refuses it on every push",
    ),
    Mutant(
        "RL100", "revert", "src/sezam/vault/misplaced.py",
        '                if key == new_key or target is None and key not in team.dek_index:\n',
        '                if key == new_key or key not in team.dek_index:\n',
        (f'{RL_R2}::test_the_admin_can_still_give_his_restored_item_away',),
        'an item on a key of this account alone stays behind when the admin moves its folder on to HR',
    ),
    Mutant(
        "RL101", "revert", "src/sezam/vault/revocation.py",
        '    if move:\n',
        '    if False:\n',
        (f'{RL_R2}::test_an_item_restored_from_the_trash_goes_to_no_new_reader',),
        'no way out named: the push only says that something waits',
    ),
    Mutant(
        "RL104", "revert", "src/sezam/vault/misplaced.py",
        '        held_in = db.get_meta("root_node_id")\n    try:\n',
        '        pass\n    try:\n',
        (f'{RL_R2}::test_a_folder_whose_place_is_gone_goes_back_to_the_root',),
        "lockout: the admin's own folder goes back below a deleted one",
    ),
    Mutant(
        "RL105", "open", "src/sezam/vault/reseal_plan.py",
        ' and current_id is not None and not retired_pair(\n        db, team, batch_old, current_id)',
        '',
        (f'{RL_R2}::test_nothing_goes_under_a_key_that_is_itself_replaced',),
        'leak: an item goes under a replaced key a removed member holds',
    ),
    Mutant(
        "RL106", "open", "src/sezam/vault/misplaced.py",
        '    own = contents is not None and (not same or made_on is None or plain(made_on) != contents)\n',
        '    own = False\n',
        (f'{RL_R2}::test_an_unsent_edit_is_not_replaced_by_the_copy_a_pull_refused',),
        "loss: a copy the pull refused replaces this device's unsent edit",
    ),
    Mutant(
        "RL107", "revert", "src/sezam/vault/reseal_plan.py",
        ' or team is None or dek_id not in team.dek_index:\n        return False\n',
        ':\n        return False\n',
        (f'{RL_R2}::test_nothing_goes_under_a_key_that_is_itself_replaced',),
        "an item on a replaced key from before the log waits for the user instead of going under the folder's key",
    ),
)

# R13 rekey-net (D5 item 3, rules M and P of D4 (2)).
MUTANTS += (
    Mutant(
        "RN1", "open", "src/sezam/vault/rekey_net.py",
        '    if new_version > MAX_OBJECT_VERSION:\n',
        '    if False:\n',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[at the last version]',),
        'an item at the last version makes every push of the re-key a 422',
    ),
    Mutant(
        "RN2", "open", "src/sezam/vault/rekey_net.py",
        '        except (CryptoError, ValueError):\n            return "it does not open',
        '        except ():\n            return "it does not open',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[does not open]',),
        'one item that does not open stops the removal',
    ),
    Mutant(
        "RN3", "open", "src/sezam/vault/rekey_net.py",
        '    if payload_too_large(size):\n',
        '    if False:\n',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[too large sealed again]',),
        'an item over its size once sealed again rides in the batch',
    ),
    Mutant(
        "RN4", "open", "src/sezam/vault/rekey_net.py",
        ' or obj["version"] > MAX_OBJECT_VERSION\n',
        '\n',
        ('tests/test_r13_rekey_net.py::test_an_edit_at_the_last_version_holds_back_no_other_change',),
        'one edit at the last version holds back every other change (422)',
    ),
    Mutant(
        "RN5", "open", "src/sezam/vault/rekey_net.py",
        '    return payload_too_large(_payload_len(obj)) or',
        '    return',
        ('tests/test_rekey_too_large_r5s1.py::test_an_old_too_large_rekey_batch_goes_out_without_its_items',),
        'a batch with an item over 1 MiB, made earlier, waits for an abandon',
    ),
    Mutant(
        "RN6", "open", "src/sezam/vault/rekey_net.py",
        '    return bool(refused) and refused <= _items(db, batch) and',
        '    return bool(refused) and',
        ('tests/test_r13_rekey_net.py::test_a_refused_key_or_envelope_still_stops_the_re_key',),
        'a refused key or envelope counts as a refused item',
    ),
    Mutant(
        "RN7", "revert", "src/sezam/vault/rekey_net.py",
        '    return ids - _items(db, batch) if batch.get(ITEMS_ALONE) else ids\n',
        '    return ids\n',
        ('tests/test_r13_rekey_net.py::test_an_item_the_server_refuses_follows_once_it_can',),
        'the items never leave the unit, the server refuses it on every push',
    ),
    Mutant(
        "RN8", "revert", "src/sezam/vault/rekey_net.py",
        '    if edit.get("server") and batch and object_id not in unit_ids(db, batch):\n',
        '    if False:\n',
        ('tests/test_r13_rekey_net.py::test_an_unsent_edit_meets_the_lost_race_as_a_conflict[2]',),
        'an unsent edit of an item that went alone comes back over a copy the server never had',
    ),
    Mutant(
        "RN9", "revert", "src/sezam/vault/sync_rekey.py",
        '        if waits is None and only_items(self._db, {c.get("id") for c in getattr(exc, "refused", [])}):\n',
        '        if False:\n',
        ('tests/test_r13_rekey_net.py::test_an_item_its_writer_took_home_stops_no_removal',),
        'case (a): an item its writer took home stops the re-key for good (Atomic re-key batch conflict)',
    ),
    Mutant(
        "RN10", "open", "src/sezam/vault/crud.py",
        '        if named is not None and not self.opens_key(named):\n',
        '        if False:\n',
        ('tests/test_vault.py::TestRekeyRevocation::test_decrypt_failure_rolls_back_entire_rekey',),
        'an item whose key this device does not hold is left behind instead of stopping the re-key',
    ),
    Mutant(
        "RN11", "revert", "src/sezam/vault/crud.py",
        '        if named == old_dek_id:\n            self._db.execute("UPDATE entries SET dek_id = ? WHERE id = ?", (old_dek_id, entry["id"]))\n',
        '',
        ('tests/test_vault.py::TestRekeyRevocation::test_an_entry_that_does_not_open_stays_on_its_key',),
        'an item left behind is said to be on the new key',
    ),
    Mutant(
        "RN12", "open", "src/sezam/vault/sync_rekey.py",
        '                    if stays_because(parts, object_id, version, version + 1, old_dek) is None:\n',
        '                    if True:\n',
        ('tests/test_r13_rekey_net.py::test_an_item_that_goes_bad_while_the_re_key_waits_stops_nothing',),
        'an item that goes bad while the re-key waits stops its rebase',
    ),
    Mutant(
        "RN13", "revert", "src/sezam/vault/sync_rekey.py",
        '                            if not bad and not shadow["server_is_deleted"] and node_id in folder_ids:\n',
        '                            if not shadow["server_is_deleted"] and node_id in folder_ids:\n',
        ('tests/test_r13_rekey_net.py::test_an_item_that_goes_bad_while_the_re_key_waits_stops_nothing',),
        'the copy that went bad raises instead of being taken as the server has it',
    ),
    Mutant(
        "RN14", "open", "src/sezam/vault/sync_rekey.py",
        '            if why is not None:\n                stay[row["id"]] = why\n            return why is not None\n',
        '            return False\n',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[does not open]',),
        'the reseal of every push raises on an item that cannot be sealed again',
    ),
    Mutant(
        "RN15", "revert", "src/sezam/vault/sync_rekey.py",
        '                held_newer[obj_id] = max(held_newer.get(obj_id, 0), copy[0])\n',
        '                pass\n',
        ('tests/test_r13_rekey_net.py::test_an_item_its_writer_took_home_stops_no_removal',),
        'the way out of case (a) fails: the reseal queues the item again before every full resync',
    ),
    Mutant(
        "RN16", "revert", "src/sezam/vault/sync_rekey.py",
        '                note_stay(self._db, stay)\n',
        '',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[does not open]',),
        'nobody is told which item stays on the old key',
    ),
    Mutant(
        "RN17", "open", "web/static/js/app.js",
        '                decryptEnvelope(sealed, syncObj.id, syncObj.version, view.deks, _sodium, kind),\n                kind, syncObj.id, syncObj.id, version',
        '                {},\n                kind, syncObj.id, syncObj.id, version',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-does not open]',),
        'the page: one item that does not open stops the removal',
    ),
    Mutant(
        "RN18", "open", "web/static/js/app.js",
        "            if (size > MAX_OBJECT_PAYLOAD_BYTES) throw new Error('over the size limit');\n",
        '',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-too large sealed again]',),
        'the page: an item over its size once sealed again stops the removal',
    ),
    Mutant(
        "RN19", "revert", "web/static/js/app.js",
        '            leftOut.add(syncObj.id);\n            return false;\n',
        '            return false;\n',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-does not open]',),
        'the page names no item it left on the old key',
    ),
    Mutant(
        "RN20", "open", "web/static/js/app.js",
        '                    if (!refused.length || !refused.every(({ id }) =>\n                        isItem(journal.objects.find(obj => obj.id === id)))) throw again;\n',
        '',
        ('tests/test_r13_rekey_net.py::test_the_page_sends_the_keys_without_the_items_only_when_an_item_is_refused',),
        'the page: a refused key counts as a refused item',
    ),
    Mutant(
        "RN21", "open", "web/static/js/app.js",
        '                    if (!refused.length || !refused.every',
        '                    if (!refused.every',
        ('tests/test_r13_rekey_net.py::test_the_page_sends_the_keys_without_the_items_only_when_an_item_is_refused',),
        'the page: a refusal that names nothing counts as a refused item',
    ),
    Mutant(
        "RN22", "revert", "web/static/js/app.js",
        '                    journal.objects = journal.objects.filter(obj => !isItem(obj));\n',
        '',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-the server refuses it]',),
        'the page: an item the server refuses stops the removal',
    ),
    Mutant(
        "RN23", "revert", "web/static/js/app.js",
        '        (reply?.accepted || []).forEach(({ id }) => gone.add(id));\n',
        '',
        ('tests/test_r13_rekey_net.py::test_the_page_sends_the_keys_without_the_items_only_when_an_item_is_refused',),
        'the page names items that did follow, and sends them again with every pull',
    ),
    Mutant(
        "RN24", "open", "web/static/js/app.js",
        '    return payload.slice(7, 33).every((byte, i) => byte === payload[cut + 3 + i]);\n',
        '    return true;\n',
        ('tests/test_r13_rekey_net.py::test_the_page_neither_shows_nor_seals_an_item_sealed_with_two_keys[new tab]',),
        'L3: the page opens and seals again an item sealed with two keys',
    ),
    Mutant(
        "RN25", "open", "web/static/js/app.js",
        '    if (!webOneKeyPayload(vaultObj.object_type, bytes)) return null;\n',
        '',
        ('tests/test_r13_rekey_net.py::test_an_item_sealed_with_two_keys_names_none',),
        'L3: payloadDekId names the key of the name only',
    ),
    Mutant(
        "RN26", "open", "web/static/js/app.js",
        '        if (!webOneKeyPayload(record.object_type, head)) return null;\n',
        '',
        ('tests/test_r13_rekey_net.py::test_an_item_sealed_with_two_keys_names_none',),
        'L3: the authority check judges a two-key item by its name alone',
    ),
    Mutant(
        "RN27", "open", "mobile/lib/services/write_authority.dart",
        "  if (!oneKeyPayload(row['object_type'] as String, payload)) return null;\n",
        '',
        ('tests/test_r13_rekey_net_phone.py',),
        'L3: the phone judges a two-key item by its name alone',
    ),
    Mutant(
        "RN28", "open", "web/static/js/app.js",
        "        if (back) throw new Error(t('admin.rekey_removed_is_back', { user: back }));\n",
        '',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[as lost-True]',),
        'L2: the page seals the new key to a member its own lost re-key removed',
    ),
    Mutant(
        "RN29", "open", "web/static/js/app.js",
        '            .find(userId => userId !== revokedUserId);\n',
        '            [0];\n',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[being removed-False]',),
        'lockout: the member cannot be removed again, the way out the refusal names',
    ),
    Mutant(
        "RN30", "open", "web/static/js/app.js",
        'removalArchiveId(archive.parent_ref, view.deks[archive.parent_ref], userId, _sodium).slice(10) === archive.id.slice(10) &&',
        'true &&',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[nobody-False]',),
        'lockout: a lost re-key that removed nobody stops every removal',
    ),
    Mutant(
        "RN31", "open", "web/static/js/app.js",
        '            obj.target_user_id === userId && obj.signer',
        '            obj.signer',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[another let in-True]',),
        'L2: a grant to anybody lets the removed member back in',
    ),
    Mutant(
        "RN32", "open", "web/static/js/app.js",
        '            obj.target_user_id === userId && obj.signer === state.userId &&\n',
        '            obj.target_user_id === userId &&\n',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[let in by bob-True]',),
        "L2: another account's grant counts as this admin's",
    ),
    Mutant(
        "RN33", "open", "web/static/js/app.js",
        '            obj.id.slice(0, 10) > archive.id.slice(0, 10))));\n',
        '            true)));\n',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[as lost-True]',),
        'L2: the grant from before the removal counts as a new one',
    ),
    Mutant(
        "RN34", "open", "web/static/js/app.js",
        "obj.object_type === 'envelope' && keyIds.includes(obj.parent_ref) &&\n            obj.target",
        "obj.object_type === 'envelope' &&\n            obj.target",
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[under another key-True]',),
        'L2: a grant of another folder lets the removed member back in',
    ),
    Mutant(
        "RN35", "revert", "web/static/js/app.js",
        '    const keyIds = [dekId, ...lostSuccessors.keys()];',
        '    const keyIds = [dekId];',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[let in again under the lost key-False]',),
        'lockout: a member let in again under the lost key counts as removed',
    ),
    Mutant(
        "RN36", "open", "src/sezam/vault/crud.py",
        '            refuse_if_removed_is_back(self, team, [r["dek_id"] for r in rows], withheld)\n',
        '            pass\n',
        ('tests/test_r13_rekey_net.py::test_the_desktop_seals_nothing_to_a_member_its_lost_removal_named',),
        'L2: the desktop seals the new key to a member its own lost re-key removed',
    ),
    Mutant(
        "RN37", "open", "src/sezam/vault/lost_rekey_record.py",
        '                    if member.active and user_id not in withheld and archive_removed(',
        '                    if member.active and archive_removed(',
        ('tests/test_r13_rekey_net.py::test_the_desktop_minds_no_member_the_log_has_out',),
        'lockout: the desktop cannot remove the member again, the way out the refusal names',
    ),
    Mutant(
        "RN38", "open", "src/sezam/vault/lost_rekey_record.py",
        '                            row["id"][:10] > archive["id"][:10] for row',
        '                            True for row',
        ('tests/test_r13_rekey_net.py::test_the_desktop_minds_no_member_the_log_has_out',),
        'L2: the grant from before the removal counts as a new one',
    ),
    Mutant(
        "RN39", "revert", "src/sezam/vault/lost_rekey_record.py",
        '                            row["id"][:10] > archive["id"][:10] for row',
        '                            False for row',
        ('tests/test_r13_rekey_net.py::test_the_desktop_goes_on_past_a_member_let_in_again_by_this_admin[this admin]',),
        'lockout: a member this admin let in again counts as removed',
    ),
    Mutant(
        "RN40", "open", "src/sezam/vault/lost_rekey_record.py",
        'WHERE user_id = ? AND created_by = ? AND dek_id IN',
        "WHERE user_id = ? AND ? != '' AND dek_id IN",
        ('tests/test_r13_rekey_net.py::test_the_desktop_goes_on_past_a_member_let_in_again_by_this_admin[another account]',),
        "L2: another account's grant counts as this admin's",
    ),
    Mutant(
        "RN41", "revert", "src/sezam/vault/revocation.py",
        '            except (RemovedMemberIsBack, SyncUnitTooLarge) as exc:\n',
        '            except SyncUnitTooLarge as exc:\n',
        ('tests/test_r13_rekey_net.py::test_the_desktop_seals_nothing_to_a_member_its_lost_removal_named',),
        'the refusal of one queued removal stops the whole queue',
    ),
    Mutant(
        "RN42", "open", "src/sezam/vault/lost_rekey_record.py",
        '                    if member.active and user_id',
        '                    if user_id',
        ('tests/test_r13_rekey_net.py::test_the_desktop_minds_no_member_the_log_has_out',),
        'a member the log has out counts as back in',
    ),
    Mutant(
        "RN43", "open", "web/static/js/app.js",
        '        team.members[userId].active &&\n        removalArchiveId',
        '        removalArchiveId',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[removed for good-False]',),
        'lockout: a member the log has out counts as back in',
    ),
    Mutant(
        "RN44", "open", "web/static/js/app.js",
        '        if (state.refusedCopies?.[held.parent_ref]) continue;\n',
        '',
        ('tests/test_r13_rekey_net.py::test_the_pages_sweep_leaves_what_lies_below_a_refused_folder', "tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-the shared folder's title does not open]", "tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[old tab-the shared folder's title does not open]"),
        "an item below a folder this page refuses is sealed again after every pull, without end",
    ),
    Mutant(
        "RN50", "branch", "web/static/js/app.js",
        '        if (state.refusedCopies?.[held.parent_ref]) continue;\n',
        '        if (state.refusedCopies?.[held.parent_ref] || state.refusedCopies?.[held.id]) continue;\n',
        ('tests/test_r13_rekey_net.py::test_the_pages_sweep_leaves_what_lies_below_a_refused_folder',),
        "the page's own item over a copy the log refused stays on the key a removed member holds",
    ),
    Mutant(
        "RN51", "branch", "src/sezam/vault/sync_rekey.py",
        '            if by_author.get(obj_id) != copy[1]:\n',
        '            if True:\n',
        ('tests/test_r16_sm_rekey_over_refused_copy.py::test_the_new_admins_rekey_builds_on_a_refused_server_copy',),
        "an item whose delete the log refused stays on the old key and deleted on the server",
    ),
    Mutant(
        "RN52", "open", "src/sezam/vault/sync_writers.py",
        '                if refusal == NO_WRITE_ACCESS:\n                    by_author[obj_id]',
        '                if True:\n                    by_author[obj_id]',
        ('tests/test_r13_rekey_net.py::test_a_lost_race_is_rebased_and_nothing_of_it_is_lost[3]',),
        "a valid writer's newer copy, sealed with the key just replaced, is overwritten with an older one",
    ),
    Mutant(
        "RN45", "open", "web/static/js/app.js",
        'stays on its old key`, err);  // the re-key left it; no pull fails for it\n            continue;\n',
        'stays on its old key`, err);\n            throw err;\n',
        ('tests/test_r13_rekey_net.py::test_an_own_item_the_re_key_left_fails_no_pull_of_the_page[at the last version]', 'tests/test_r13_rekey_net.py::test_an_own_item_the_re_key_left_fails_no_pull_of_the_page[too large sealed again]'),
        'an item the re-key left on its key fails every pull of the page',
    ),
    Mutant(
        "RN46", "open", "web/static/js/app.js",
        '            assertSyncObjectFits(resealed);\n            if (resealed.version',
        '            if (resealed.version',
        ('tests/test_r13_rekey_net.py::test_an_own_item_the_re_key_left_fails_no_pull_of_the_page[too large sealed again]',),
        'an item too large under the new key is queued and refused after every pull',
    ),
    Mutant(
        "RN47", "open", "web/static/js/app.js",
        "            if (resealed.version > WEB_MAX_OBJECT_VERSION) throw new Error('last version');\n",
        '',
        ('tests/test_r13_rekey_net.py::test_an_own_item_the_re_key_left_fails_no_pull_of_the_page[at the last version]',),
        'an item at the last version is sent one past it after every pull',
    ),
    Mutant(
        "RN48", "revert", "src/sezam/vault/reseal_plan.py",
        '        return node["id"] if named and named[0] == node["id"] else node["parent_id"] or node["id"]\n',
        '        return node["parent_id"] or node["id"]\n',
        ("tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[the shared folder's title does not open]",),
        "a shared folder's name on its own old key is taken for one under its parent's key: no longer named, never sealed again",
    ),
    Mutant(
        "RN49", "revert", "src/sezam/vault/crud.py",
        '        except (CryptoError, ValueError):\n            meta = NodeMeta(name=new_name)',
        '        except ZeroDivisionError:\n            meta = NodeMeta(name=new_name)',
        ('tests/test_r13_rekey_net.py::test_a_folder_whose_name_does_not_open_can_be_named_before_any_removal',),
        'a folder whose name does not open cannot be renamed, the way out the admin is told',
    ),
    Mutant(
        "RN53", "revert", "web/static/js/app.js",
        "                if (unnamed && (syncObj.object_type !== 'node' || version > WEB_MAX_OBJECT_VERSION)) continue;\n",
        '                if (unnamed) continue;\n',
        ("tests/test_r13_rekey_net_page.py::test_a_folder_whose_title_does_not_open_is_not_lost[the shared folder's title does not open]", 'tests/test_r13_rekey_net_page.py::test_a_folder_whose_title_does_not_open_is_not_lost[title does not open]',),
        'data lost: a folder whose title does not open stays on the old key, and new devices refuse it with all that is in it',
    ),
    Mutant(
        "RN54", "open", "web/static/js/app.js",
        ' || version > WEB_MAX_OBJECT_VERSION)) continue;\n',
        ')) continue;\n',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_page[new tab-title at the last version]',),
        "a folder at the last version stops the page's removal (422)",
    ),
    Mutant(
        "RN55", "revert", "web/static/js/app.js",
        '        alone: before?.alone || [],\n',
        '        alone: [],\n',
        ("tests/test_r13_rekey_net_page.py::test_items_that_go_after_their_keys_survive_a_lost_request[the keys' reply is lost]",),
        'data lost: a rebuilt journal forgets the items whose keys landed without them',
    ),
    Mutant(
        "RN56", "revert", "web/static/js/app.js",
        '    if (await sendItemsAfterTheirKeys(_sodium, webHeldOfWritersOut(_sodium))) {\n',
        '    if (false) {\n',
        ('tests/test_r13_rekey_net_page.py::test_a_server_that_lied_during_a_removal_took_nothing_for_good[the same tab]',),
        'data lost: the items whose keys went without them stay in the queue for good',
    ),
    Mutant(
        "RN57", "revert", "web/static/js/app.js",
        "    if (!journal || (journal.phase === 'prepared' && journal.alone?.length)) await rebuild();\n",
        '    if (!journal) await rebuild();\n',
        ('tests/test_r13_rekey_net_page.py::test_items_that_go_after_their_keys_survive_a_lost_request[the keys never arrive]',),
        "data lost: a Retry sends the items as they were before their writer's next edit; refused, they stay on the old key",
    ),
    Mutant(
        "RN58", "revert", "web/static/js/app.js",
        "        await changeWebOutboxOps(ops => ops.concat(alone.map(obj => ({ kind: 'item', objects: [obj] }))), _sodium);\n",
        '',
        ('tests/test_r13_rekey_net_page.py::test_whatever_the_server_answers_the_items_wait_until_they_are_taken[conflict]',),
        'data lost: the page forgets the items once their keys are there',
    ),
    Mutant(
        "RN59", "revert", "web/static/js/app.js",
        '        if (moved && !refused && (',
        '        if (moved && (',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'data lost: a copy of a removed member that names a key in use settles the item for good',
    ),
    Mutant(
        "RN60", "open", "web/static/js/app.js",
        '        if (moved && !out && (',
        '        if (moved && !team && (',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'the page seals its older copy over the edit of a member who stays',
    ),
    Mutant(
        "RN61", "revert", "web/static/js/app.js",
        "(item.object_type !== 'node' || !retired.has(key))) continue;\n",
        'true) continue;\n',
        ('tests/test_r13_rekey_net_page.py::test_a_folder_renamed_during_every_try_is_not_lost[carol]', 'tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'data lost: a folder renamed in the race stays on the old key with all that is in it',
    ),
    Mutant(
        "RN62", "revert", "web/static/js/app.js",
        '        left_out: (batch.objects.length ? batch : before || batch).left_out,\n',
        '        left_out: batch.left_out,\n',
        ('tests/test_r13_rekey_net_page.py::test_a_removal_whose_reply_was_lost_still_names_what_it_left',),
        'after a lost reply nobody is told what the re-key left',
    ),
    Mutant(
        "RN63", "revert", "web/static/js/app.js",
        '                    await rebuild();\n                    journal.alone.push(',
        '                    journal.alone.push(',
        ("tests/test_r13_rekey_net_page.py::test_items_that_go_after_their_keys_survive_a_lost_request[the items' reply is lost]",),
        'the item that met two edits of its writer goes out stale',
    ),
    Mutant(
        "RN64", "open", "src/sezam/vault/sync_apply.py",
        '        encrypted_meta, encrypted_data = payload[4:4 + meta_len], payload[4 + meta_len:]\n',
        "        if 4 + meta_len > len(payload):\n            raise ValueError('meta_len exceeds payload size')\n        encrypted_meta, encrypted_data = payload[4:4 + meta_len], payload[4 + meta_len:]\n",
        ('tests/test_r13_rekey_net_page.py::test_an_item_whose_frame_does_not_fit_stops_no_removal[1-True]',),
        'one item whose length does not fit stops every pull and every removal',
    ),
    Mutant(
        "RN65", "revert", "src/sezam/vault/sync_apply.py",
        '        if len(encrypted_data) <= 4:\n',
        '        if len(encrypted_data) == 0:\n',
        ('tests/test_r13_rekey_net_page.py::test_an_item_with_four_bytes_of_data_is_deleted_as_told',),
        'the delete of an item with four bytes of data, the way out, ends every later sync in an error',
    ),
    Mutant(
        "RN66", "revert", "src/sezam/vault/schema.py",
        '    if len(data) == 4:\n',
        '    if False:\n',
        ('tests/test_r13_rekey_net_page.py::test_an_item_whose_frame_does_not_fit_stops_no_removal[1-True]',),
        'the delete of such an item, the way out, is refused on every push',
    ),
    Mutant(
        "RN67", "revert", "src/sezam/vault/sync_rekey.py",
        '                            if not bad and not shadow["server_is_deleted"] and governed:\n',
        '                            if not shadow["server_is_deleted"] and governed:\n',
        ('tests/test_r13_rekey_net.py::test_a_title_that_goes_bad_while_the_re_key_waits_stops_nothing[subfolder]', 'tests/test_r13_rekey_net.py::test_a_title_that_goes_bad_while_the_re_key_waits_stops_nothing[shared folder]',),
        'a title that goes bad between the two tries stops the re-key for good',
    ),
    Mutant(
        "RN68", "open", "src/sezam/vault/lost_rekey_record.py",
        '            chain += [n for',
        '            chain += [] if key_id != dek_id else [n for',
        ('tests/test_r13_rekey_net.py::test_the_desktop_follows_two_lost_re_keys_in_a_row',),
        'L2: after two lost re-keys in a row the member the second one removed gets the next key',
    ),
    Mutant(
        "RN69", "open", "web/static/js/app.js",
        '    return [...lostSuccessors.values()].flatMap(',
        '    return [...lostSuccessors.values()].slice(0, 1).flatMap(',
        ('tests/test_r13_rekey_net.py::test_the_pages_rule_for_a_removed_member_who_is_back[two lost in a row-True]',),
        'L2: the page, after two lost re-keys in a row',
    ),
    Mutant(
        "RN70", "revert", "src/sezam/vault/revocation.py",
        '    except (RekeyBlockedByConflicts, RemovedMemberIsBack, SyncUnitTooLarge) as exc:\n',
        '    except (RekeyBlockedByConflicts, SyncUnitTooLarge) as exc:\n',
        ('tests/test_r13_rekey_net.py::test_a_re_key_nobody_was_removed_for_waits_too',),
        'rule P in the re-key after a handover ends every push in an error',
    ),
    Mutant(
        "RN71", "open", "web/static/js/app.js",
        '    if (!webOneKeyPayload(syncObj.object_type, payload)) return null;\n',
        '',
        ('tests/test_r13_rekey_net.py::test_an_item_sealed_with_two_keys_names_none',),
        "L3: the page's re-key reads the key of a two-key item from its name alone",
    ),
    Mutant(
        "RN72", "open", "src/sezam/vault/sync_rekey.py",
        '            pulled = self.pull()\n            if pulled.get("rollback_warning"):\n                return {"accepted": [], "conflicts": [], "rollback_warning": pulled["rollback_warning"]}\n            self._rebase_pending_rekey()\n            items_go',
        '            pulled = self.pull()\n            self._rebase_pending_rekey()\n            items_go',
        ('tests/test_r13_rekey_net.py::test_a_rolled_back_server_gets_no_keys_without_the_items',),
        'the keys go to a server the pull has just found rolled back',
    ),
    Mutant(
        "RN73", "revert", "src/sezam/vault/sync_held_edits.py",
        '        object_ids = unit_ids(self._db, pending)',
        "        object_ids = set(pending.get('object_ids') or [])",
        ('tests/test_r13_rekey_net.py::test_items_that_went_alone_still_go_when_the_reply_is_lost',),
        'data lost: after a lost reply the items that had yet to follow count as sent',
    ),
    Mutant(
        "RN74", "revert", "src/sezam/vault/sync_rekey.py",
        '                        if node_id in held:\n                            held[node_id] = {**held[node_id], "server": [version, blob.hex(), None]}\n',
        '',
        ('tests/test_r13_rekey_net.py::test_an_unsent_rename_meets_the_lost_race_as_a_conflict[2]',),
        'an unsent rename of a folder that went alone comes back over a copy the server never had',
    ),
    Mutant(
        "RN75", "open", "src/sezam/vault/rekey_net.py",
        ' <= _items(db, batch) and not batch.get(ITEMS_ALONE)\n',
        ' <= _items(db, batch)\n',
        ('tests/test_r13_rekey_net.py::test_a_server_that_goes_on_naming_items_is_not_asked_without_end',),
        'a server that goes on naming items is asked again without end: the sync never returns',
    ),
    Mutant(
        "RN76", "revert", "src/sezam/vault/sync_writers.py",
        '        UNKNOWN_KEY_WRITES_META, BELOW_REFUSED_WRITES_META, CYCLE_REFUSED_WRITES_META, AUTHOR_REFUSED_META,\n',
        '        UNKNOWN_KEY_WRITES_META, BELOW_REFUSED_WRITES_META, CYCLE_REFUSED_WRITES_META,\n',
        ('tests/test_r13_rekey_net.py::test_the_audit_keeps_whose_copy_was_refused',),
        'the audit forgets that a copy was refused for its author: the item stays on the old key',
    ),
    Mutant(
        "RN77", "revert", "src/sezam/vault/sync_rekey.py",
        '                    object_ids.discard(object_id)\n                    return True\n',
        '                    return True\n',
        ('tests/test_r13_rekey_net.py::test_a_title_that_goes_bad_while_the_re_key_waits_stops_nothing[shared folder]',),
        "a shared folder's title that went bad rides in the batch as the server has it",
    ),
    Mutant(
        "RN78", "revert", "src/sezam/vault/crud.py",
        '                    ), entry_id, version, new_version, old_dek, deleted=deleted)\n',
        '                    ), entry_id, version, new_version, old_dek)\n',
        ('tests/test_r13_rekey_net.py::test_the_trash_of_a_folder_held_by_an_envelope_goes_along',),
        'a deleted item is taken for one that does not open and stays on the old key',
    ),
    Mutant(
        "RN79", "revert", "src/sezam/vault/sync_rekey.py",
        'stays_because(parts, object_id, version, version + 1, old_dek)',
        'stays_because(parts, object_id, version, version, old_dek)',
        ('tests/test_r13_rekey_net.py::test_an_item_that_reaches_the_last_version_while_the_re_key_waits_stays',),
        'an item at the last version is queued one past it, a conflict on every push',
    ),
    Mutant(
        "RN80", "revert", "src/sezam/vault/sync_rekey.py",
        '            pulled = self.pull()\n            if pulled.get("rollback_warning"):\n                return {"accepted": [], "conflicts": [], "rollback_warning": pulled["rollback_warning"]}\n            self._rebase_pending_rekey()\n            items_go',
        '            items_go_alone(self._db)\n            pulled = self.pull()\n            if pulled.get("rollback_warning"):\n                return {"accepted": [], "conflicts": [], "rollback_warning": pulled["rollback_warning"]}\n            self._rebase_pending_rekey()\n            items_go',
        ('tests/test_r13_rekey_net.py::test_a_rolled_back_server_gets_no_keys_without_the_items',),
        'a pull that fails leaves the keys to go without items nobody rebased: a conflict nobody made',
    ),
    Mutant(
        "RN81", "open", "src/sezam/vault/rekey_net.py",
        '    return bool(refused) and refused <=',
        '    return refused <=',
        ('tests/test_r13_rekey_net.py::test_a_refused_key_or_envelope_still_stops_the_re_key[nothing]',),
        'a refusal that names nothing counts as a refused item',
    ),
    Mutant(
        "RN82", "open", "web/static/js/app.js",
        '    if (!items.length || state.teamLogRefusal) return 0;\n',
        '    if (!items.length) return 0;\n',
        ('tests/test_r13_rekey_net_page.py::test_no_item_goes_by_a_log_the_page_refused',),
        "the page seals over a member's edit by a log it refused",
    ),
    Mutant(
        "RN83", "revert", "web/static/js/app.js",
        '(now.is_deleted || (key && !retired.has(key)))',
        '((key && !retired.has(key)))',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'an item deleted meanwhile comes back',
    ),
    Mutant(
        "RN84", "revert", "web/static/js/app.js",
        '(now.is_deleted || (key && !retired.has(key)))',
        '(now.is_deleted || !retired.has(key))',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'data lost: a copy that names no key settles the item for good',
    ),
    Mutant(
        "RN85", "revert", "web/static/js/app.js",
        '(now.is_deleted || (key && !retired.has(key)))',
        '(now.is_deleted || key)',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'data lost: a copy on the replaced key settles the item for good',
    ),
    Mutant(
        "RN86", "open", "web/static/js/app.js",
        "(item.object_type !== 'node' || !retired.has(key))) continue;\n",
        '(!retired.has(key))) continue;\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'the page seals its older copy over the edit of a member who stays',
    ),
    Mutant(
        "RN87", "open", "web/static/js/app.js",
        "(item.object_type !== 'node' || !retired.has(key))) continue;\n",
        "item.object_type !== 'node') continue;\n",
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'a folder a member moved into another tree is put back',
    ),
    Mutant(
        "RN88", "revert", "web/static/js/app.js",
        '            (Number(now.version) !== Number(item.base_version) || now.payload_hash !== item.base_payload_hash);\n',
        '            now.payload_hash !== item.base_payload_hash;\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'an item over a delete the log refused is built on a version the server no longer holds',
    ),
    Mutant(
        "RN89", "revert", "web/static/js/app.js",
        '            (Number(now.version) !== Number(item.base_version) || now.payload_hash !== item.base_payload_hash);\n',
        '            Number(now.version) !== Number(item.base_version);\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'an item is built on another copy of the same version than the server holds',
    ),
    Mutant(
        "RN90", "open", "web/static/js/app.js",
        '        if (version > WEB_MAX_OBJECT_VERSION) continue;\n        let sealed;\n',
        '        let sealed;\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'one item at the last version stops all that wait with it (422), and every pull',
    ),
    Mutant(
        "RN91", "revert", "web/static/js/app.js",
        '        if (!sealed || (moved && sealed === item)) continue;',
        '        if (moved && sealed === item) continue;',
        ('tests/test_r13_rekey_net_page.py::test_an_item_whose_key_is_not_here_yet_waits[null]',),
        'an item whose folder waits for its next key goes out under the replaced one',
    ),
    Mutant(
        "RN92", "revert", "web/static/js/app.js",
        '        if (!sealed || (moved && sealed === item)) continue;',
        '        if (!sealed) continue;',
        ('tests/test_r13_rekey_net_page.py::test_an_item_whose_key_is_not_here_yet_waits[item]',),
        'an item that could not be sealed again goes out at a version already taken',
    ),
    Mutant(
        "RN93", "revert", "web/static/js/app.js",
        "    if (to.send === 'as_is' && !context.over) {\n",
        "    if (to.send === 'as_is') {\n",
        ('tests/test_r13_rekey_net_page.py::test_a_folder_renamed_during_every_try_is_not_lost[alice]',),
        'data lost: an item whose server copy moved is never sent over it',
    ),
    Mutant(
        "RN94", "revert", "web/static/js/app.js",
        '    const opKey = op => `${op.kind}:${op.revoked_user_id ?? op.objects[0].id}`;\n',
        '    const opKey = op => `${op.kind}:${op.revoked_user_id}`;\n',
        ('tests/test_r13_rekey_net_page.py::test_waiting_items_of_two_tabs_and_of_an_old_password_stay',),
        'data lost: of the items that wait the queue keeps one',
    ),
    Mutant(
        "RN95", "revert", "web/static/js/app.js",
        "ops.some(op => op.kind === 'item' || op.alone?.length),\n",
        'ops.some(op => op.alone?.length),\n',
        ('tests/test_r13_rekey_net_page.py::test_waiting_items_of_two_tabs_and_of_an_old_password_stay',),
        'data lost: a password change elsewhere hides the items that wait',
    ),
    Mutant(
        "RN96", "revert", "web/static/js/app.js",
        "{ ...Object.fromEntries(items), ...objects }",
        "objects",
        ('tests/test_r13_rekey_net_page.py::test_waiting_items_of_two_tabs_and_of_an_old_password_stay',),
        'data lost: the old password does not bring back the items that wait',
    ),
    Mutant(
        "RN97", "revert", "web/static/js/app.js",
        ' || op.alone?.length),\n',
        '),\n',
        ('tests/test_r13_rekey_net_page.py::test_a_journal_with_only_waiting_items_still_asks_for_the_old_password', "tests/test_r13_rekey_net_page.py::test_items_in_a_journal_survive_a_password_changed_elsewhere[the removal's request-another device is new]",),
        "data lost: a password changed elsewhere drops the items that wait in a removal's journal",
    ),
    Mutant(
        "RN98", "revert", "web/static/js/app.js",
        '                : (op.alone || []).filter(',
        '                : [].filter(',
        ('tests/test_r13_rekey_net_page.py::test_what_the_old_password_brings_back_of_a_removal', "tests/test_r13_rekey_net_page.py::test_items_in_a_journal_survive_a_password_changed_elsewhere[the removal's request-another device is new]",),
        "data lost: the old password does not bring back the items of a removal's journal",
    ),
    Mutant(
        "RN99", "revert", "web/static/js/app.js",
        '.filter(obj => landed?.[encryptedPayloadDekId(obj)])',
        '',
        ('tests/test_r13_rekey_net_page.py::test_what_the_old_password_brings_back_of_a_removal',),
        'an item whose key never landed waits in the queue, where nothing opens it',
    ),
    Mutant(
        "RN100", "revert", "web/static/js/app.js",
        '            const landed = state.syncObjects || state.fullPullHeld;\n',
        '            const landed = state.syncObjects;\n',
        ('tests/test_r13_rekey_net_page.py::test_what_the_old_password_brings_back_of_a_removal',),
        "data lost: while a full pull is due the old password drops the items of a removal's journal",
    ),
    Mutant(
        "RN101", "revert", "web/static/js/app.js",
        "{ ...Object.fromEntries(items), ...objects }",
        "{ ...objects, ...Object.fromEntries(items) }",
        ('tests/test_r13_rekey_net_page.py::test_what_the_old_password_brings_back_of_a_removal',),
        'an edit queued over an item that waits is lost when the old password brings both back',
    ),
    Mutant(
        "RN102", "revert", "web/static/js/app.js",
        "            if (items.some(([, item]) => item === object)) {\n",
        "            if (false) {\n",
        ("tests/test_r13_rekey_net_page.py::test_items_in_a_journal_survive_a_password_changed_elsewhere[the removal's request-another device holds them]",),
        'what another device brought meanwhile comes back as a conflict on every item of the folder',
    ),
    Mutant(
        "RN103", "revert", "web/static/js/app.js",
        '        const ops = [...after, ...(state.outboxOps || [])];\n',
        '        const ops = [...(state.outboxOps || []), ...after];\n',
        ('tests/test_r13_rekey_net_page.py::test_what_the_old_password_brings_back_of_a_removal',),
        'an older copy set aside replaces what waits since',
    ),
    Mutant(
        "RN104", "revert", "web/static/js/app.js",
        "        state.syncConflicts = met.conflicts;\n"
        "        state.outboxOps = ops;\n",
        "        state.syncConflicts = met.conflicts;\n",
        ('tests/test_r13_rekey_net_page.py::test_waiting_items_of_two_tabs_and_of_an_old_password_stay',),
        'data lost: the next save of the queue drops the items just brought back',
    ),
    Mutant(
        "RN105", "revert", "web/static/js/app.js",
        '            (folder && !globalThis.SezamTeamLog.mayWrite(team, folder, now.signer)));\n',
        '            false);\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key', 'tests/test_r13_rekey_net_page.py::test_an_item_of_a_member_who_may_only_read_now_is_not_waited_for',),
        'an item of a member lowered to read stays on the replaced key for good',
    ),
    Mutant(
        "RN106", "revert", "web/static/js/app.js",
        'const out = writer && (!writer.active ||\n',
        'const out = writer && (false ||\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'a copy that names no key, by a member who is out, holds the item back for good',
    ),
    Mutant(
        "RN107", "revert", "web/static/js/app.js",
        '            (folder && !globalThis',
        '            (!globalThis',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'an item its writer moved into her own tree is asked of no folder',
    ),
    Mutant(
        "RN108", "open", "web/static/js/app.js",
        'const out = writer && (!writer.active ||\n',
        'const out = moved && (!writer?.active ||\n',
        ('tests/test_r13_rekey_net_page.py::test_over_which_copy_an_item_follows_its_key',),
        'the page seals over a copy whose writer its log does not know',
    ),
    Mutant(
        'SE1', 'branch', 'web/static/js/app.js',
        '    return shared ? globalThis.SezamTeamLog.mayWrite(team, shared, state.userId)\n',
        '    return shared ? true\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_reader_is_offered_no_folder_to_write_in',),
        'the window offers a reader a folder the log lets them write nothing in',
    ),
    Mutant(
        'SE2', 'revert', 'web/static/js/app.js',
        '    return shared ? globalThis.SezamTeamLog.mayWrite(team, shared, state.userId)\n',
        '    return false ? null\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_works_in_a_shared_folder_from_the_pages_screens',),
        'the window leaves out a folder shared with the member',
    ),
    Mutant(
        'SE3', 'revert', 'web/static/js/app.js',
        '        if (node._undecryptable && !webFolderTakesItems(node)) return;\n',
        '        if (node._undecryptable) return;\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_works_in_a_shared_folder_from_the_pages_screens',),
        'a click on a folder shared with the member selects nothing',
    ),
    Mutant(
        'SE4', 'open', 'web/static/js/app.js',
        '        if (node._undecryptable && !webFolderTakesItems(node)) return;\n',
        '',
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_works_in_a_shared_folder_from_the_pages_screens',),
        'a click selects a folder nobody shared with the account',
    ),
    Mutant(
        'SE5', 'branch', 'web/static/js/app.js',
        '            if (n.id === existing?.parent_ref || webFolderTakesItems(n)) {\n',
        '            if (webFolderTakesItems(n)) {\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_reader_is_offered_no_folder_to_write_in',),
        'the window opens an item without the folder it is in: a save moves it out',
    ),
    Mutant(
        'SE6', 'branch', 'web/static/js/app.js',
        "    if (shared) return t('tree.shared_folder', { id });\n",
        "",
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_works_in_a_shared_folder_from_the_pages_screens',),
        "a folder shared with the member is called another user's personal one",
    ),
    Mutant(
        'SE7', 'branch', 'web/static/js/app.js',
        "    if (shared) return t('tree.shared_folder', { id });\n",
        "    return t('tree.shared_folder', { id });\n",
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_works_in_a_shared_folder_from_the_pages_screens',),
        'a folder nobody shared with the account is called shared',
    ),
    Mutant(
        'SE8', 'branch', 'web/static/js/app.js',
        '        : [state.selectedFolderId, state.rootNodeId].find(id => folders.some(f => f.id === id));\n',
        '        : [state.selectedFolderId].find(id => folders.some(f => f.id === id));\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_reader_is_offered_no_folder_to_write_in',),
        "with a selected folder the window does not offer, a new item does not go into the member's own root",
    ),
    Mutant(
        'SE9', 'revert', 'web/static/js/app.js',
        '        : [state.selectedFolderId, state.rootNodeId].find(id => folders.some(f => f.id === id));\n',
        '        : [state.selectedFolderId, state.rootNodeId].find(id => id);\n',
        ('tests/test_r13_page_window_shared_folder.py::test_a_reader_is_offered_no_folder_to_write_in',),
        'with a selected folder the window does not offer, a new item goes into no folder',
    ),
    Mutant(
        'SE41', 'revert', 'web/static/js/app.js',
        '    select.value = existing ? existing.parent_ref\n        : [state',
        '    select.value = [existing?.parent_ref, state',
        ('tests/test_r13_page_window_shared_folder.py::test_an_item_whose_folder_is_gone_moves_only_where_the_user_says',),
        "an edited item whose folder is gone goes to the members of the folder clicked last",
    ),
    Mutant(
        'SE42', 'branch', 'web/static/js/app.js',
        '    select.value = existing ? existing.parent_ref\n',
        '    select.value = existing?.parent_ref ? existing.parent_ref\n',
        ('tests/test_r13_page_window_shared_folder.py::test_an_item_whose_folder_is_gone_moves_only_where_the_user_says',),
        'an edited item that is in no folder goes to the members of the folder clicked last',
    ),
    Mutant(
        'SE43', 'branch', 'web/static/js/app.js',
        "    if (!parentRef && (mode === 'entry' || (mode === 'folder' && !entryId))) {",
        "    if (!parentRef && (mode === 'folder' && !entryId)) {",
        ('tests/test_r13_page_window_shared_folder.py::test_an_item_whose_folder_is_gone_moves_only_where_the_user_says',),
        'an item saved with no folder chosen goes into no folder',
    ),
    Mutant(
        'SE47', 'branch', 'web/static/js/app.js',
        "    if (!parentRef && (mode === 'entry' || (mode === 'folder' && !entryId))) {",
        "    if (!parentRef && mode === 'entry') {",
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_without_a_root_names_the_folder',),
        'a new folder saved with no folder chosen becomes a second root',
    ),
    Mutant(
        'SE44', 'branch', 'web/static/js/app.js',
        '        : [state.selectedFolderId, state.rootNodeId].find(',
        '        : [state.selectedFolderId, state.rootNodeId, folders[0].id].find(',
        ('tests/test_r13_page_window_shared_folder.py::test_a_member_without_a_root_names_the_folder',),
        'a new item goes into a shared folder nobody named',
    ),
    Mutant(
        'SE20', 'revert', 'src/sezam/vault/sync_push.py',
        '            resp = outbox.audit_for_an_admin(self._db, self._user_id, sent, resp)\n',
        '',
        ('tests/test_r13_member_push_reports_no_audit.py::test_a_laptop_filled_before_it_joins_and_a_member_at_work_report_no_conflict',),
        "every push of a member's desktop reports its audit records as conflicts",
    ),
    Mutant(
        'SE21', 'branch', 'src/sezam/vault/outbox.py',
        '        c for c in resp.get("conflicts", []) if c.get("id") not in refused or c.get("code")\n',
        '        c for c in resp.get("conflicts", []) if c.get("id") not in refused\n',
        ('tests/test_r13_member_push_reports_no_audit.py::test_an_admin_that_waits_for_the_team_log_is_still_told',),
        'an admin whose record waits for the team log is not told',
    ),
    Mutant(
        'SE22', 'branch', 'src/sezam/vault/outbox.py',
        '            "(SELECT 1 FROM audit_log a WHERE a.id = ? AND a.actor_id <> ?)",\n',
        '            "(SELECT 1 FROM audit_log a WHERE a.id = ? AND a.actor_id <> ? || \'x\')",\n',
        ('tests/test_r13_member_push_reports_no_audit.py::test_what_a_member_wrote_goes_once_the_log_makes_it_an_admin', 'tests/test_r13_member_push_reports_no_audit.py::test_only_the_refusal_of_an_audit_record_is_left_out'),
        "a member's own records are dropped: its later ones as an admin name parents the server never had",
    ),
    Mutant(
        'SE23', 'branch', 'src/sezam/vault/outbox.py',
        '            "(SELECT 1 FROM audit_log a WHERE a.id = ? AND a.actor_id <> ?)",\n',
        '            "(SELECT 1 FROM audit_log a WHERE a.id = ? AND a.actor_id < ? AND 0)",\n',
        ('tests/test_r13_member_push_reports_no_audit.py::test_only_the_refusal_of_an_audit_record_is_left_out',),
        "another account's record is sent from here with every push",
    ),
    Mutant(
        'SE24', 'branch', 'src/sezam/vault/outbox.py',
        '        if c.get("error") == "admin only" and sent.get(c.get("id"), {}).get("object_type") == AUDIT\n',
        '        if c.get("error") == "admin only"\n',
        ('tests/test_r13_member_push_reports_no_audit.py::test_only_the_refusal_of_an_audit_record_is_left_out',),
        'a key object the server refused is not reported',
    ),
    Mutant(
        'SE25', 'branch', 'src/sezam/vault/outbox.py',
        '        if c.get("error") == "admin only" and sent.get(c.get("id"), {}).get("object_type") == AUDIT\n',
        '        if sent.get(c.get("id"), {}).get("object_type") == AUDIT\n',
        ('tests/test_r13_member_push_reports_no_audit.py::test_only_the_refusal_of_an_audit_record_is_left_out',),
        'an audit record refused for another reason is not reported',
    ),
    Mutant(
        'SE10', 'revert', 'src/sezam/vault/rekey_net.py',
        '    if MAX_OBJECT_VERSION < new_version:\n        return None\n',
        '    return None\n',
        ('tests/test_r13_desktop_folder_named_by_id.py::test_new_devices_have_a_folder_whose_title_does_not_open',),
        'a folder whose title does not open stays on the old key: new devices lose all that is in it',
    ),
    Mutant(
        'SE11', 'branch', 'src/sezam/vault/rekey_net.py',
        '    if MAX_OBJECT_VERSION < new_version:\n        return None\n',
        '',
        ('tests/test_r13_rekey_net.py::test_no_item_stops_a_removal_on_the_desktop[title at the last version]',),
        'a folder at the last version is sealed above it: the server refuses every push',
    ),
    Mutant(
        'SE12', 'branch', 'src/sezam/vault/rekey_net.py',
        '            stay.setdefault(folder, version)\n',
        '            pass\n',
        ('tests/test_r13_desktop_folder_named_by_id.py::test_new_devices_have_a_folder_whose_title_does_not_open',),
        'the folder is named by one push only',
    ),
    Mutant(
        'SE13', 'branch', 'src/sezam/vault/rekey_net.py',
        '"SELECT 1 FROM nodes WHERE id = ? AND version = ?", (folder, version)',
        '"SELECT 1 FROM nodes WHERE id = ? AND ? > 0", (folder, version)',
        ('tests/test_r13_desktop_folder_named_by_id.py::test_new_devices_have_a_folder_whose_title_does_not_open',),
        'a folder renamed since is still named',
    ),
    Mutant(
        'SE14', 'branch', 'src/sezam/vault/rekey_net.py',
        '    stay[row["id"]] = new_version\n',
        '    stay.pop(row["id"])\n',
        ('tests/test_r13_desktop_folder_named_by_id.py::test_new_devices_have_a_folder_whose_title_does_not_open',),
        'nobody is told of the folder that lost its name',
    ),
    Mutant(
        'SE40', 'revert', 'mobile/lib/services/auth_service.dart',
        "          _sync.clearToken();\n          throw const FormatException('Authentication identity mismatch');\n",
        "          throw const FormatException('Authentication identity mismatch');\n",
        ('tests/test_r13_phone_refused_identity_keeps_no_session.py',),
        'a sign-in the phone refused leaves it signed in: a sync without an account throws',
    ),
    Mutant(
        "SE32", 'branch', 'mobile/lib/services/sync_service.dart',
        "    for (var round = 1; round <= 3; round++) {\n",
        "    for (var round = 1; round <= 30; round++) {\n",
        (UE + "test_who_types_all_the_time_gets_three_rounds",),
        "a push goes on as long as something changes here, or as a server refuses every base: Sync never ends",
    ),
    Mutant(
        'SE37', 'branch', 'mobile/lib/services/vault_service.dart',
        '      await noteStateBeforeKeep(db, objectId, own, await _counted(row));\n',
        '',
        (PHONE_R3 + "::test_a_change_kept_on_a_refused_copy_that_does_not_go_out_stops_no_pull",),
        'a change kept on a copy the pulls refused, and not taken by the server, stops every pull (STATE MISMATCH)',
    ),
    Mutant(
        "SE45", 'revert', 'mobile/lib/services/vault_service.dart',
        "    final entryRows = await _db.getObjectsByType('entry');\n    for (final row in entryRows) {\n      if (unauthorized.contains(row['id']) && row['queued'] != 1) continue;\n",
        "    final entryRows = await _db.getObjectsByType('entry');\n    for (final row in entryRows) {\n      if (unauthorized.contains(row['id'])) continue;\n",
        ('tests/test_phone_edit_of_a_deleted_item.py::test_a_change_of_a_removed_members_item_goes_out_too',),
        "the phone hides its own unsent change of a removed member's item: it never goes out, nobody can drop it",
    ),
)

# R13 lost grant D: a grant made again brings its key; half a lost readmit.
GK = "tests/test_r13_grant_key.py::"
GKR = "tests/test_r13_grant_key_readmit.py::"
AR = "tests/test_r13_archives_sent_again.py::"
AR_PY = "src/sezam/vault/sync_resync.py"
FA = "tests/test_r13_archives_of_a_former_admin.py::"
GKU = "tests/test_r13_grant_key_rules.py::"
GK_PY = "src/sezam/vault/sync_own_keys.py"
MDG = ("tests/test_r13_restore_meets_grant_key.py::"
       "test_a_member_who_joined_after_the_backup_gets_the_key_made_over_the_lost_one")
MDE = ("tests/test_r13_restore_meets_edit_vs_move.py::"
       "test_an_older_copy_stays_below_an_edit_that_is_to_come_home")
GK_HAS = GKU + "test_a_member_with_no_key_at_the_logs_level_gets_one"
GK_NOT = GKU + "test_nobody_gets_one_where"
GK_CUT = GKU + "test_only_a_readmit_cut_at_the_fork_is_a_removal_made_there"
GK_HALF = GKU + "test_only_a_readmit_the_server_halves_is_left_behind"
MUTANTS += (
    Mutant(
        "GK1", "revert", GK_PY,
        "        lacking = sorted(\n",
        "        lacking = [] and sorted(\n",
        (GK + "test_a_grant_the_server_lost_whole_brings_its_key[log put back-new reader]",),
        "a member whose grant the server lost whole never gets the folder's key again",
    ),
    Mutant(
        "GK2", "revert", GK_PY,
        "(dek_id, user_id, level) not in held\n",
        "(dek_id, user_id) not in {row[:2] for row in held}\n",
        (GK + "test_the_key_a_removal_made_meanwhile_reaches_him[short desktop-raised]",),
        "a key held at 'read' counts where the log says 'write': his writes stay hidden",
    ),
    Mutant(
        "GK3", "revert", GK_PY,
        "                issued[pair] = []\n",
        "                issued.setdefault(pair, [])\n",
        (GK + "test_the_key_a_removal_made_meanwhile_reaches_him[short desktop-raised]",),
        "the envelope at the other level stands for the one that is missing",
    ),
    Mutant(
        "GK4", "revert", GK_PY,
        "[state.head_hash, own_pk, ids, lacking]",
        "[state.head_hash, own_pk, ids]",
        (GK + "test_a_key_another_admin_gave_him_comes_back_too[his]",),
        "a key lost without a change of the log is not looked for",
    ),
    Mutant(
        "GK5", "revert", GK_PY,
        "        if not ids and not lacking:\n",
        "        if not ids:\n",
        (GK + "test_a_key_another_admin_gave_him_comes_back_too[everyone's]",),
        "an account that issued no envelope yet brings no key",
    ),
    Mutant(
        "GK6", "revert", GK_PY,
        "            if folders[pair[0]] not in moves:\n",
        "            if True:\n",
        ("tests/test_r13_d15_sa_lost_rekey_record.py::"
         "test_the_key_that_re_key_replaced_is_sealed_to_nobody_again",),
        "the key a lost re-key replaced is sealed again just before that re-key is put back",
    ),
    Mutant(
        "GK7", "branch", GK_PY,
        "            if user_id != self._user_id and (dek_id",
        "            if (dek_id",
        (GK + "test_the_admin_seals_none_to_itself",),
        "the admin seals a key it holds to itself",
    ),
    Mutant(
        "GK8", "open", GK_PY,
        "        if body[\"type\"] == \"member.remove\" and body[\"data\"][\"user_id\"] == user_id:\n",
        "        if False:\n",
        (GK + "test_nor_does_one_whose_removal_re_keyed_nothing[laptop]",),
        "a readmission made again past a removal the log records brings the key by itself",
    ),
    Mutant(
        "GK9", "open", GK_PY,
        "any(vault._dek_mgr.removed_from(key, user_id) for key in chain)",
        "False",
        (GK + "test_a_removal_the_log_does_not_name_brings_no_key[laptop-served]",),
        "a removal only the re-key's tag shows does not hold the key back",
    ),
    Mutant(
        "GK28", "open", GK_PY,
        "        chain += [new for new, _archive in vault._dek_mgr._successor_links(key) if new not in chain]\n",
        "        pass\n",
        (GK + "test_a_removal_behind_lost_lowerings_brings_no_key_either[desktop]",),
        "leak (D4 (2)): a removal behind another lost re-key does not hold the key back, and the next re-key takes the "
        "envelope for the admin's word that the member is back",
    ),
    Mutant(
        "GK29", "open", GK_PY,
        "    for key in chain:\n",
        "    for key in list(chain):\n",
        (GK + "test_a_removal_behind_lost_lowerings_brings_no_key_either[desktop]",),
        "leak (D4 (2)): one lost re-key is looked past, not two",
    ),
    Mutant(
        "GK10", "open", GK_PY,
        "        return len(shown) < len(keys)\n",
        "        return False\n",
        (GK + "test_a_removal_the_log_does_not_name_brings_no_key[laptop-hidden]",),
        "a server that hides the archive with the tag gets the key sealed to the removed member",
    ),
    Mutant(
        "GK11", "revert", "src/sezam/vault/revocation.py",
        "    relevel = not level_change or access_level == \"write\"\n",
        "    relevel = not held or level_change and access_level == \"write\"\n",
        (GK + "test_the_command_the_resync_prints_succeeds[laptop-removed once]",),
        "'sezam grant-access ... --write', as the resync printed it, fails or gives nothing (H2)",
    ),
    Mutant(
        "GK12", "revert", "src/sezam/vault/crud.py",
        "        held.sort(key=lambda pair: (not pair[1], pair[0][\"access_level\"] != access_level))\n",
        "        held.sort(key=lambda pair: not pair[1])\n",
        (GK + "test_the_command_the_resync_prints_succeeds[laptop-never removed]",),
        "the command makes a new envelope each time next to one at the other level",
    ),
    Mutant(
        "GK13", "revert", "src/sezam/vault/team_log_fork.py",
        "        copy = unnamed_removal.without_half_readmits(copy, records)\n",
        "",
        (GKR + "test_a_removal_after_a_lost_readmit_is_followed[laptop-admin-named]",),
        "lockout (removal-unnamed review 3 N1): a removal after a lost readmit is refused for good",
    ),
    Mutant(
        "GK14", "open", "src/sezam/vault/team_log_fork.py",
        "lost=whole[fork:],",
        "lost=copy[fork:],",
        (GKR + "test_the_lost_readmit_served_again_lets_nobody_in[laptop]",),
        "the readmit left behind is not withdrawn: the server serves it again and lets him in",
    ),
    Mutant(
        "GK15", "branch", RU_PY,
        "for r, body in zip(lost[:at + 2], bodies)",
        "for r, body in zip(lost[at:at + 2], bodies[at:])",
        (GK_HALF + "[removed there-desktop]",),
        "what the lost readmit took from him is made again",
    ),
    Mutant(
        "GK16", "branch", RU_PY,
        "            return without_half_readmits([r for r in copy if r not in moot_too], served)\n",
        "            return [r for r in copy if r not in moot_too]\n",
        (GKR + "test_one_lost_readmit_inside_anothers[laptop]",),
        "one half of a second lost readmit still locks the device out",
    ),
    Mutant(
        "GK17", "branch", RU_PY,
        "(teamlog.change_key(first) in made) != (teamlog.change_key(second) in made)",
        "(teamlog.change_key(first) in made) | (teamlog.change_key(second) in made)",
        (GK_HALF + "[both halves-desktop]",),
        "a readmit the server holds whole is left out of the copy",
    ),
    Mutant(
        "GK26", "open", "src/sezam/vault/team_log_fork.py",
        "client._user_id, whole[fork:])\n",
        "client._user_id, copy[fork:])\n",
        ("tests/test_r13_restore_requeued_rekey.py::test_who_took_the_replaced_key_after_the_backup_does_not_keep_it"
         "[readmitted-removed-laptop]",),
        "leak (D4 (2)): the grant left out with a half readmit is forgotten: who took the folder's key keeps the current one",
    ),
    Mutant(
        "GK27", "revert", "src/sezam/vault/crud.py",
        'if not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)) or self._db.fetchone(\n',
        "if self._db.fetchone(\n",
        ("tests/test_r13_handover_after_a_lost_folder.py::test_the_role_goes_over_without_the_lost_folders_key",),
        "lockout (D4 (1)): an admin whose log names a folder gone with the server's database can never hand the role over",
    ),
    Mutant(
        "GKw1", "revert", RU_JS,
        "    if (!blocked) plan.seal.push(...lacking);\n",
        "",
        (GK + "test_whichever_device_makes_the_grant_again[page]",),
        "page: a grant it makes again brings no key",
    ),
    Mutant(
        "GKw2", "open", RU_JS,
        "    if (!blocked) plan.seal.push(...lacking);\n",
        "    plan.seal.push(...lacking);\n",
        (GK + "test_the_page_seals_nothing_while_a_removal_of_its_own_waits",),
        "page: the key goes to the member whose removal it is still sending",
    ),
    Mutant(
        "GKw3", "revert", RU_JS,
        "    if (done >= team.headSeq && !lacking.length) return false;\n",
        "    if (done >= team.headSeq) return false;\n",
        (GK + "test_whichever_device_makes_the_grant_again[page puts back]",),
        "page: a log it put back brings no key",
    ),
    Mutant(
        "GKw4", "revert", RU_JS,
        "        sent.forEach(([, sealKey]) => state.teamKeysSent.add(sealKey));\n",
        "",
        (GK + "test_the_page_seals_each_key_once",),
        "page: a server that hides the envelope gets a new one on every pull",
    ),
    Mutant(
        "GKw5", "revert", RU_JS,
        "body: { objects: chunk, atomic_batch: false, key_epoch: state.keyEpoch },\n"
        "                });\n                (response",
        "body: { objects: chunk, atomic_batch: true, key_epoch: state.keyEpoch },\n"
        "                });\n                (response",
        (GK + "test_an_account_the_restored_server_lacks_holds_nobodys_key_back[page]",
         GK + "test_nor_does_it_a_rotated_members"),
        "page: one batch for all: a member whose account the server lacks keeps everybody's key back",
    ),
    Mutant(
        "GKw6", "open", RU_JS,
        "!removed.has(userId) && !tagged",
        "!tagged",
        (GK + "test_nor_does_one_whose_removal_re_keyed_nothing[page]",),
        "page: a readmission made again past a removal the log records brings the key by itself",
    ),
    Mutant(
        "GKw7", "open", RU_JS,
        " && !tagged(folder, userId))\n",
        ")\n",
        (GK + "test_a_removal_the_log_does_not_name_brings_no_key[page-served]",),
        "page: a removal only the re-key's tag shows does not hold the key back",
    ),
    Mutant(
        "GKw8", "open", RU_JS,
        "        (!keyOf(key) || !archivesOf(key).some(obj => webArchiveOf(obj, author))) &&\n",
        "        false &&\n",
        (GK + "test_a_removal_the_log_does_not_name_brings_no_key[page-hidden]",),
        "page: a server that hides the archive with the tag gets the key sealed to the removed member",
    ),
    Mutant(
        "GKw9", "open", RU_JS,
        "[author, state.userId].includes(archive.signer || archive.owner_id)",
        "true",
        (GK_NOT + "[somebody else signed what stands for it]",),
        "page: an archive the removed member signed stands for the one with his tag",
    ),
    Mutant(
        "GKw10", "open", RU_JS,
        "        (!keyOf(key) || !archivesOf(key)",
        "        (!archivesOf(key)",
        (GK_NOT + "[its key is not here]",),
        "page: a tag it cannot read counts as none",
    ),
    Mutant(
        "GKw11", "branch", RU_JS,
        "obj.object_type === 'dek' && obj.parent_ref === folder)\n",
        "obj.object_type === 'dek')\n",
        (GK_HAS,),
        "page: another folder's re-key holds this folder's key back",
    ),
    # R13 I11: a key sent again after a restore brings its archive.
    Mutant(
        "AR1", "revert", AR_PY,
        "            set(ids_by_type[\"dek\"]) | set(log_named), set(ids_by_type[\"dek_archive\"]))\n",
        "            set(ids_by_type[\"dek\"]) | set(log_named), set(ids_by_type[\"dek_archive\"])) and ([], [])\n",
        (AR + "test_a_member_who_joined_after_the_backup_gets_the_next_key[laptop-page]",),
        "x1: a member who joined after the backup gets no key once somebody else is removed before she is back",
    ),
    Mutant(
        "AR2", "branch", "src/sezam/vault/key_resend.py",
        "        for key, _author in chain[:-1] if key in own_wraps and key not in keys_kept\n",
        "        for key, _author in chain[:0]\n",
        (AR + "test_a_member_who_joined_after_the_backup_gets_the_next_key[laptop-page]",),
        "x1: of two lost re-keys only the last goes again, and the first counts as a hidden removal",
    ),
    Mutant(
        "AR3", "branch", "src/sezam/vault/key_resend.py",
        "    left = keys_kept | set(keys)\n",
        "    left = keys_kept - {k for c in team.folders.values() for k, _a in c} | set(keys)\n",
        (AR + "test_what_a_cut_push_did_not_bring_goes_with_the_next_resync[second-the archives]",),
        "a push cut before the archives, and the same resync once more, lose them for good",
    ),
    Mutant(
        "AR4", "open", "src/sezam/vault/key_resend.py",
        "    if dek_mgr is None or team is None or not teamlog.is_admin(team, user_id):\n        return [], []\n",
        "    if dek_mgr is None or team is None:\n        return [], []\n",
        (AR + "test_an_interim_admins_resync_sends_no_archive",),
        "a former admin's every push is refused: the server takes archives from the admin only",
    ),
    Mutant(
        "AR5", "revert", AR_PY,
        "            self._db.set_meta_json(RESEED_ARCHIVES_META, lost_archives)\n",
        "            self._db.execute(\"DELETE FROM vault_meta WHERE key = ?\", (RESEED_ARCHIVES_META,))\n",
        (AR + "test_what_a_cut_push_did_not_bring_goes_with_the_next_resync[laptop-the archives]",),
        "x1: the archives stay on this device; the page and a new desktop never see them",
    ),
    Mutant(
        "AR6", "branch", "src/sezam/vault/sync_pull.py",
        "                    dek_id in self._new_unbound_dek_ids or named and dek_row[\"scope\"] == \"audit\"\n",
        "                    dek_id in self._new_unbound_dek_ids\n",
        (AR + "test_a_replaced_key_is_nobodys_audit_key",),
        "a folder key taken for an audit key before stays one",
    ),
    Mutant(
        "AR7", "revert", "src/sezam/vault/sync_pull.py",
        "            scope = \"folder\" if named else \"audit\"\n",
        "            scope = \"audit\"\n",
        (AR + "test_a_replaced_key_is_nobodys_audit_key",),
        "a new desktop may seal audit details with a key a removed member holds",
    ),
    Mutant(
        "AR8", "open", "src/sezam/vault/sync_pull.py",
        "            named = named or self._db.fetchone(\"SELECT 1 FROM dek_archive WHERE replaced_by = ?\", (dek_id,))\n",
        "",
        (AR + "test_the_archives_name_the_removed_after_the_log_is_lost_too[new laptop]",),
        "leak (D4 (2)): rule P does not see whom the re-key to a key sent again removed",
    ),
    Mutant(
        "AR9", "revert", GK_PY,
        "WAS_REMOVED if _removal_shown(self, state, folder, user_id) else MAY_BE_REMOVED",
        "WAS_REMOVED",
        (AR + "test_the_admin_is_told_why_no_key_went",),
        "the log says a member was removed who never was",
    ),
    Mutant(
        "AR10", "branch", GK_PY,
        "WAS_REMOVED if _removal_shown(self, state, folder, user_id) else MAY_BE_REMOVED",
        "MAY_BE_REMOVED",
        (AR + "test_the_admin_is_told_of_a_removal_that_is_known",),
        "the admin is not told that the member was removed before",
    ),
    Mutant(
        "ARw1", "open", RU_JS,
        "        return new Set([...logged, ...objects",
        "        return new Set([...objects",
        (AR + "test_the_page_reads_the_archive_of_a_key_that_names_no_folder",),
        "page, leak (D4 (2)): the tag under a key sent again without its folder is not read",
    ),
    Mutant(
        "ARw2", "open", RU_JS,
        "...logged.filter(keyOf).flatMap(key =>\n",
        "...[].flatMap(key =>\n",
        (AR + "test_the_page_reads_the_archive_of_a_key_that_names_no_folder",),
        "page, leak (D4 (2)): the same once the log lost that key, and rule P takes the envelope for the admin's word",
    ),
    Mutant(
        "ARw3", "revert", RU_JS,
        "![folder, null, undefined].includes(view.syncObjects[keyId]?.parent_ref)) continue;",
        "view.syncObjects[keyId]?.parent_ref !== folder) continue;",
        (AR + "test_the_archives_name_the_removed_after_the_log_is_lost_too[new page]",),
        "page, leak (D4 (2)): rule P does not see whom the re-key to a key sent again removed",
    ),
    # R13 I15: and those of the re-keys a former admin made.
    Mutant(
        "FA1", "revert", AR_PY,
        "        key_resend.take_over_archived_keys(\n"
        "            self._db, self._dek_mgr, set(ids_by_type[\"dek\"]) | set(ids_by_type[\"dek_archive\"]))\n",
        "",
        (FA + "test_a_member_who_is_back_after_a_restore_gets_the_next_key[laptop]",),
        "x1: a full resync drops the archive of a former admin's re-key, and a member never gets the folder's key",
    ),
    Mutant(
        "FA2", "revert", "src/sezam/vault/key_resend.py",
        "queued_named_keys(db) | _keys_with_archives(db)",
        "queued_named_keys(db)",
        (FA + "test_a_reseed_before_the_re_key_the_handover_owes", FA + "test_a_saved_copy_brings_them_too"),
        "x1: the same after a reseed, or from the copy a full resync saved",
    ),
    Mutant(
        "FA3", "open", "src/sezam/vault/key_resend.py",
        "    if not _admin(db, db.get_meta(\"user_id\") or \"\"):\n        return set()\n",
        "",
        (FA + "test_a_former_admins_resync_takes_no_key_over",),
        "a former admin makes the admin's keys their own",
    ),
    Mutant(
        "FA5", "revert", "src/sezam/vault/sync_common.py",
        "DEK_REFUSALS = (INVALID_PERSONAL_DEK, NOT_OWNER)",
        "DEK_REFUSALS = (INVALID_PERSONAL_DEK,)",
        (FA + "test_the_former_admin_goes_on_after_the_admin_sent_his_key",),
        "x1: the admin sent a former admin's key: his rejoin never ends, and every push of his has a conflict",
    ),
    Mutant(
        "FA6", "revert", "src/sezam/vault/sync_resync.py",
        '            if row is None or dek_id in taken_over:\n',
        '            if row is None:\n',
        ("tests/test_r13_archives_of_a_former_admin.py::"
         "test_a_former_admin_changes_the_password_after_the_admin_sent_his_key[full resync-False]",),
        "lockout: a former admin's password change never goes out after a restore, and nothing says why",
    ),
    Mutant(
        "FA7", "revert", "src/sezam/vault/sync_resync.py",
        '            and self._signer_id(obj) != self._user_id\n',
        '',
        ("tests/test_r13_archives_of_a_former_admin.py::"
         "test_which_copy_a_full_resync_leaves_to_the_other_account[own-replaced-True]",),
        "lockout: a wrap of this account's own replaced key gives way to a served one that does not open",
    ),
    Mutant(
        "FA8", "revert", "src/sezam/vault/sync_resync.py",
        '            and teamlog.key_generation(team, team.dek_index[obj["id"]][0], obj["id"])[0] == "old"\n',
        '',
        ("tests/test_r13_archives_of_a_former_admin.py::"
         "test_which_copy_a_full_resync_leaves_to_the_other_account[dave-current-True]",),
        "lockout: any member's copy of a folder's current key takes the place of this account's own",
    ),
    Mutant(
        "FA4", "revert", "src/sezam/vault/reseed.py",
        "            if sent:\n                client.push()\n",
        "",
        (FA + "test_a_reseed_before_the_re_key_the_handover_owes",),
        "the reseed ends, and a former admin's archive is only on the device that made it",
    ),
    Mutant(
        "FAw1", "revert", RU_JS,
        "[author, state.userId].includes(archive.signer || archive.owner_id)",
        "[author].includes(archive.signer || archive.owner_id)",
        (GKU + "test_a_former_admins_archive_counts_when_this_account_sent_it_again",),
        "page: an archive sent again counts as a hidden removal, and the member gets no key",
    ),
    # R13 int10-d: where restore-2 meets grant-key and edit-vs-move.
    Mutant(
        "MD1", "revert", GK_PY,
        "shown |= set(range(at + 1, keys.index(new) + 1))",
        "shown |= {keys.index(new)}",
        (GKU + "test_a_key_passed_over_counts_as_no_hidden_removal_on_the_desktop",),
        "a key the server lost holds the next one back from every member who has none, for good",
    ),
    Mutant(
        "MD2", "open", GK_PY,
        "range(at + 1, keys.index(new) + 1)",
        "range(keys.index(new) + 1)",
        (GKU + "test_a_key_passed_over_counts_as_no_hidden_removal_on_the_desktop",),
        "a server that hides one archive of a chain gets the key sealed to the member that re-key removed",
    ),
    Mutant(
        "MD3", "revert", RU_JS,
        "!webKeysPassedOver(team.folders[folder], archivesOf, keyOf, _sodium).has(key)",
        "true",
        (GKU + "test_a_key_the_server_lost_and_the_next_passed_over_holds_nobodys_key_back",),
        "page: a key the server lost holds the next one back from every member who has none, for good",
    ),
    Mutant(
        "MD4", "open", RU_JS,
        "keys.slice(from + 1, at).forEach",
        "keys.slice(0, at).forEach",
        (GKU + "test_a_key_the_server_lost_and_the_next_passed_over_holds_nobodys_key_back",),
        "page: a server that hides one archive of a chain gets the key sealed to the member that re-key removed",
    ),
    Mutant(
        "MD5", "open", RU_JS,
        "archivesOf(key).filter(one => webArchiveOf(one, author))",
        "archivesOf(key)",
        (GKU + "test_a_key_the_server_lost_and_the_next_passed_over_holds_nobodys_key_back",),
        "page: an archive somebody else signed says which keys were passed over",
    ),
    Mutant(
        "MD6", "revert", "src/sezam/vault/resync_went_back.py",
        "folder_served_in(client._db, team, list(server_copies.values()), served) not in (None, folder)",
        "False",
        (MDE + "[laptop]",),
        "loss: a full resync sends an older copy over the removed member's last edit before it comes home",
    ),
    Mutant(
        "MD7", "revert", RU_JS,
        "![null, folder].includes(webTeamFolderAbove(state.syncObjects, team, copy.parent_ref))",
        "false",
        (MDE + "[page]",),
        "loss: the page sends an older copy over the removed member's last edit before it comes home",
    ),
    Mutant(
        "MD8", "open", "src/sezam/vault/resync_went_back.py",
        "                and opens_whole(client._dek_mgr, row_of(served, key), key))\n",
        "                and True)\n",
        ("tests/test_r13_restore_lost_key.py::test_what_goes_back_over_a_refused_copy",),
        "a broken copy the removed member put elsewhere keeps the good one of a desktop off the server",
    ),
    Mutant(
        "MD9", "open", RU_JS,
        "(copy.is_deleted || (webOpensWhole(copy, _sodium) &&",
        "(copy.is_deleted || (true &&",
        ("tests/test_r13_restore_page.py::test_what_the_page_brings_back_of_writers_who_are_out",),
        "a broken copy the removed member put elsewhere keeps the page's good one off the server",
    ),
    Mutant(
        "GKw31", "open", RU_JS,
        "obj.object_type === 'dek' && obj.parent_ref === folder)\n",
        "obj.object_type === 'dek' && provenDekSuccessors()[TL.currentKey(team, folder)] === obj.id)\n",
        ("tests/test_r13_grant_key_rules.py::test_nobody_gets_one_where[so did one the log does not name]",),
        "page, leak (D4 (2)): a removal behind another lost re-key does not hold the key back",
    ),
    Mutant(
        "GKw12", "open", RU_JS,
        "    if (!TL.isAdmin(team, state.userId) || !webTeamLogTrusted(_sodium, teamLog)) return [];\n"
        "    const objects",
        "    if (!webTeamLogTrusted(_sodium, teamLog)) return [];\n"
        "    const objects",
        (GKU + "test_only_the_admin_seals_and_never_to_itself",),
        "page: a member seals the folder's key to others",
    ),
    Mutant(
        "GKw13", "open", RU_JS,
        "    if (!TL.isAdmin(team, state.userId) || !webTeamLogTrusted(_sodium, teamLog)) return [];\n"
        "    const objects",
        "    if (!TL.isAdmin(team, state.userId)) return [];\n"
        "    const objects",
        (GK_NOT + "[the log is not confirmed]",),
        "page: the key goes to the members of a log nobody confirmed",
    ),
    Mutant(
        "GKw14", "open", RU_JS,
        "Object.keys(team.folders).filter(folder => TL.maySeal(team, folder)).flatMap(",
        "Object.keys(team.folders).flatMap(",
        (GKU + "test_nothing_is_sealed_while_the_folder_waits_for_a_re_key_or_to_one_the_log_removed_once",),
        "page: a key a removal or a lowering retired is sealed again",
    ),
    Mutant(
        "GKw15", "branch", RU_JS,
        "userId !== state.userId && !held.has(",
        "!held.has(",
        (GKU + "test_only_the_admin_seals_and_never_to_itself",),
        "page: the admin seals a key it holds to itself",
    ),
    Mutant(
        "GKw16", "revert", RU_JS,
        "held.has(`${dekId} ${userId} ${level}`)",
        "['read', 'write'].some(any => held.has(`${dekId} ${userId} ${any}`))",
        (GK_HAS,),
        "page: a key held at 'read' counts where the log says 'write'",
    ),
    Mutant(
        "GKw17", "open", RU_JS,
        "    const objects = Object.values(state.syncObjects || {}).filter(obj => !obj.is_deleted);\n"
        "    const held = ",
        "    const objects = Object.values(state.syncObjects || {});\n"
        "    const held = ",
        (GK_HAS, GK_NOT + "[it is deleted]"),
        "page: a deleted envelope or archive counts",
    ),
    Mutant(
        "GKw18", "revert", RU_JS,
        "        [removals, split] = splitOf(left, []);\n",
        "",
        (GKR + "test_a_removal_after_a_lost_readmit_is_followed[page-admin-named]",),
        "lockout (removal-unnamed review 3 N1), page: a removal after a lost readmit is refused for good",
    ),
    Mutant(
        "GKw19", "revert", RU_JS,
        "splitOf(left, []);\n",
        "splitOf(left, pins);\n",
        (GKR + "test_let_in_there_as_well_he_keeps_what_the_readmit_left_him[page]",),
        "page: the shorter copy does not hold the pin of the whole one: what was lost after the readmit is not made again",
    ),
    Mutant(
        "GKw20", "branch", RU_TL,
        "lost.slice(0, at + 2).filter((r, i) => bodies[i].data.user_id === bodies[at].data.user_id)",
        "lost.slice(at, at + 2)",
        (GK_HALF + "[removed there-page]",),
        "page: what the lost readmit took from him is made again",
    ),
    Mutant(
        "GKw21", "branch", RU_TL,
        "    return withoutHalfReadmits(local.filter((r) => !out.has(r)), served, sodium);\n",
        "    return local.filter((r) => !out.has(r));\n",
        (GKR + "test_one_lost_readmit_inside_anothers[page]",),
        "page: one half of a second lost readmit still locks the tab out",
    ),
    Mutant(
        "GKw22", "branch", RU_TL,
        "made.has(changeKey(first)) !== made.has(changeKey(second));\n",
        "(made.has(changeKey(first)) || made.has(changeKey(second)));\n",
        (GK_HALF + "[both halves-page]",),
        "page: a readmit the server holds whole is left out of the copy",
    ),
    Mutant(
        "GKp1", "revert", RU_DART,
        "    (removals, split) = splitOf(left, []);\n",
        "",
        (GKR + "test_a_removal_after_a_lost_readmit_is_followed[phone-admin-named]",),
        "lockout (removal-unnamed review 3 N1), phone: a removal after a lost readmit is refused for good",
    ),
    Mutant(
        "GKp2", "revert", RU_DART,
        "splitOf(left, []);\n",
        "splitOf(left, pins);\n",
        (GKR + "test_let_in_there_as_well_he_keeps_what_the_readmit_left_him[phone]",),
        "phone: the shorter copy does not hold the pin of the whole one: what was lost after the readmit is not made again",
    ),
    Mutant(
        "GKp3", "branch", RU_DART,
        "        for (var j = 0; j < i + 2; j++)\n",
        "        for (var j = i; j < i + 2; j++)\n",
        (GKR + "test_let_in_there_as_well_he_keeps_what_the_readmit_left_him[phone]",),
        "phone: what the lost readmit took from him is made again",
    ),
    Mutant(
        "GKp4", "branch", RU_DART,
        "      return teamLogWithoutHalfReadmits([\n"
        "        for (final r in local)\n"
        "          if (!out.contains(TeamLog.recordHash(r))) r,\n"
        "      ], served);\n",
        "      return [\n"
        "        for (final r in local)\n"
        "          if (!out.contains(TeamLog.recordHash(r))) r,\n"
        "      ];\n",
        (GKR + "test_one_lost_readmit_inside_anothers[phone]",),
        "phone: one half of a second lost readmit still locks it out",
    ),
    # Revision 1 (review 1 of grant-key: B1, N1, N3).
    Mutant(
        "GK18", "open", RU_PY,
        "for r in first_half(copy, served) + theirs]",
        "for r in theirs]",
        (GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[laptop-bob]",),
        "lockout: another member's device waits for the half of the readmit nobody makes again",
    ),
    Mutant(
        "GK19", "open", "src/sezam/vault/team_log_fork.py",
        "client._drop_access_removed_since(unnamed_removal.first_half(whole, records) + [\n",
        "client._drop_access_removed_since([\n",
        (GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[laptop-admin]",),
        "leak: the second half of a cut readmit lets the removed member in again, and the next re-key gives him the key",
    ),
    Mutant(
        "GK20", "branch", RU_PY,
        "if halves and remove[\"data\"][\"user_id\"] == add[\"data\"][\"user_id\"] else",
        "if halves else",
        (GK_CUT + "[desktop]",),
        "a member who joined right after another's removal makes that one's later return moot",
    ),
    Mutant(
        "GK21", "branch", RU_PY,
        "    if not 0 < len(lost) < len(copy):\n",
        "    if not lost:\n",
        (GK_CUT + "[desktop]",),
        "a log of another genesis breaks the comparison",
    ),
    Mutant(
        "GK22", "revert", "src/sezam/vault/team_log_fork.py",
        "            split = {\"fork\": len(copy), \"missing\": [], \"relink\": False}\n",
        "            pass\n",
        (GKR + "test_a_lost_readmit_with_nothing_after_it[laptop-admin]",),
        "lockout: a lost readmit with nothing after it, and the device refuses the log for good",
    ),
    Mutant(
        "GK23", "branch", GK_PY,
        "self._removed_before(state, folder, user_id) if (dek_id, user_id) in lacking \\\n",
        "self._removed_before(state, folder, user_id) if True \\\n",
        (GK + "test_one_removed_before_whose_key_is_gone_or_does_not_open",),
        "a member properly let in again is left with an envelope that opens no more",
    ),
    Mutant(
        "GK24", "open", GK_PY,
        "\" --write\" if recipient[2] == \"write\" else \"\")\n",
        "\" --write\")\n",
        (GK + "test_one_removed_before_whose_key_is_gone_or_does_not_open",),
        "the command the log names raises a reader",
    ),
    # ── I7: a member only a log that lost their removal lets back in rotates ──
    Mutant(
        "I72", "branch", "src/sezam/vault/sync_own_keys.py",
        "                        else self._is_back_unasked(state, dek_id, user_id):",
        "                        else False:",
        ("tests/test_r13_rotated_and_back.py::test_nor_when_the_server_hides_that_her_envelope_was_withdrawn",),
        "L2: the same envelope from the check that seals again what no key of the log opens",
    ),
    Mutant(
        "I73", "branch", KC,
        "kept_out = {me, *withheld, *(uid for _key, uid in removed_and_back(client, team, [dek_id]))}",
        "kept_out = {me, *withheld}",
        ("tests/test_r13_rotated_and_back.py::test_nor_when_the_admin_rotates",),
        "L2: the same envelope from the admin's own rotation",
    ),
    Mutant(
        "I74", "branch", "web/static/js/app.js",
        "        if (webRemovedAndBack(dekId, lost, team, state, _sodium).includes(userId)) continue;\n",
        "",
        ("tests/test_r13_rotated_and_back.py::test_a_removed_member_gets_no_key_for_a_new_identity[page]",),
        "L2: the same envelope from the page",
    ),
    Mutant(
        "I75", "open", "src/sezam/vault/lost_rekey_record.py",
        "(user_id, vault._user_id, *chain))):",
        "(user_id, vault._user_id, *chain[:2], *[chain[0]] * (len(chain) - 2)))):",
        ("tests/test_r13_rotated_and_back.py::test_a_member_let_in_again_before_the_loss_gets_the_key[re-keyed twice since-desktop]",),
        "lockout: a member let in again whose envelope went to the key of a later re-key gets none",
    ),
    Mutant(
        "I76", "branch", "web/static/js/app.js",
        "    const keyIds = [dekId, ...lostSuccessors.keys()];",
        "    const keyIds = [dekId, ...[...lostSuccessors.keys()].slice(0, 2)];",
        ("tests/test_r13_rotated_and_back.py::test_a_member_let_in_again_before_the_loss_gets_the_key[re-keyed twice since-page]",),
        "lockout: the same on the page",
    ),
    Mutant(
        "GK25", "revert", GK_PY,
        "(key := teamlog.current_key(state, folder)) in here}\n",
        "(key := teamlog.current_key(state, folder))}\n",
        (GK + "test_a_folder_shared_first_after_the_backup[made again]",),
        "a folder gone with the server's database: the admin's desktop never syncs again",
    ),
    Mutant(
        "GKw23", "revert", RU_JS,
        "const sent = [...sealKeys].filter(([id]) => accepted.has(id));\n",
        "const sent = [...sealKeys];\n",
        (GK + "test_an_account_the_restored_server_lacks_holds_nobodys_key_back[page]",),
        "page: a refused envelope counts as sent: who rejoins gets no key",
    ),
    Mutant(
        "GKw24", "revert", RU_JS,
        "    if (plan.advance && taken === objects.length) {\n",
        "    if (plan.advance) {\n",
        ("tests/test_review9_member_rotation_envelope.py::test_a_browser_seal_whose_push_fails_is_sent_once[before]",),
        "page: the marker passes a rotated member whose envelope never arrived",
    ),
    Mutant(
        "GKw25", "branch", RU_JS,
        "    state.teamKeysSent = new Set();\n",
        "",
        (GK + "test_the_page_seals_each_key_once",),
        "page: a new sign-in does not try again either",
    ),
    Mutant(
        "GKw26", "revert", RU_JS,
        "const sealKey = `${dekId} ${pkHex} ${level}`;\n",
        "const sealKey = `${dekId} ${pkHex}`;\n",
        (GK + "test_the_page_seals_a_raise_made_again_in_the_same_session",),
        "page: a raise made again in the same session brings no key",
    ),
    Mutant(
        "GKw27", "open", RU_TL,
        "      const firstHalf = i === both.size - 1 &&",
        "      const firstHalf = false &&",
        (GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[page-admin]",
         GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[page-bob]"),
        "leak, page: the second half of a cut readmit lets the removed member in again",
    ),
    Mutant(
        "GKw28", "branch", RU_TL,
        "      const firstHalf = i === both.size - 1 &&",
        "      const firstHalf = i <= both.size - 1 &&",
        (GK_CUT + "[page]",),
        "page: a member's later return counts as the half of an old removal",
    ),
    Mutant(
        "GKw29", "branch", RU_TL,
        "add?.type === 'member.add' && add.data.user_id === body.data.user_id;\n",
        "add?.type === 'member.add';\n",
        (GK_CUT + "[page]",),
        "page: a member who joined right after another's removal makes that one's later return moot",
    ),
    Mutant(
        "GKw30", "revert", RU_JS,
        "        if (split.stand) split = { fork: left.length, missing: [] };\n",
        "",
        (GKR + "test_a_lost_readmit_with_nothing_after_it[page-admin]",),
        "lockout, page: a lost readmit with nothing after it, and the tab refuses the log for good",
    ),
    Mutant(
        "GKp5", "open", RU_DART,
        "        hash == both.lastOrNull &&\n",
        "        false &&\n",
        (GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[phone-admin]",
         GKR + "test_a_removal_that_is_the_lost_readmits_first_half_stands[phone-bob]"),
        "leak, phone: the second half of a cut readmit lets the removed member in again",
    ),
    Mutant(
        "GKp6", "revert", RU_DART,
        "    if (split['stand'] == true) split = {'fork': left.length, 'missing': []};\n",
        "",
        (GKR + "test_a_lost_readmit_with_nothing_after_it[phone-admin]",),
        "lockout, phone: a lost readmit with nothing after it, and the phone refuses the log for good",
    ),
    Mutant(
        "IN1", "revert", 'src/sezam/vault/sync_resync.py',
        'SELECT e.id, COALESCE(e.dek_id, n.dek_id) "',
        'SELECT e.id, e.dek_id "',
        (I9 + "test_the_desktops_resync_puts_back_the_folder_with_every_item[never]",),
        'loss: the resync keeps the lost folder and drops its items',
    ),
    Mutant(
        "IN2", "revert", 'src/sezam/vault/sync_resync.py',
        '{i: v for i, v in rows.items() if i not in served and held_on.get(i) in log_named})',
        '{})',
        (I9 + "test_the_desktops_resync_puts_back_the_folder_with_every_item[never]",),
        'loss: the resync drops what others wrote in the folder it keeps',
    ),
    Mutant(
        "IN3", "open", 'src/sezam/vault/sync_resync.py',
        'for table, rows in accepted.items() if server_lost_data\n',
        'for table, rows in accepted.items()\n',
        (I9 + "test_the_first_resync_after_a_rejoin_marks_the_saved_copy_and_no_later_one",),
        'a server that lost nothing is said to have lost what another device deleted',
    ),
    Mutant(
        "IN4", "revert", 'src/sezam/vault/sync_resync.py',
        '(SERVER_ROLLBACK_META, REJOINED_META))',
        '(SERVER_ROLLBACK_META, SERVER_ROLLBACK_META))',
        (I9 + "test_the_first_resync_after_a_rejoin_marks_the_saved_copy_and_no_later_one",),
        "every later resync marks its copy: a restore undoes other devices' deletions",
    ),
    Mutant(
        "IN5", "revert", 'src/sezam/vault/reseed.py',
        '            db.set_meta(REJOINED_META, "1")\n',
        '            pass\n',
        (I9 + "test_the_member_who_alone_still_holds_the_folder_brings_it_back_as_the_admin",),
        "loss: the member's saved copy is not marked and a restore sends nothing",
    ),
    Mutant(
        "IN6", "revert", 'src/sezam/vault/saved_copy.py',
        '    if client._db.get_meta(REJOINED_META):\n',
        '    if False:\n',
        (I9 + "test_the_member_who_alone_still_holds_the_folder_brings_it_back_as_the_admin",),
        "loss: the member's saved copy is not marked and a restore sends nothing",
    ),
    Mutant(
        "IN7", "revert", 'src/sezam/vault/snapshots.py',
        '_CHECKPOINT_META_KEY, REJOINED_META):',
        '_CHECKPOINT_META_KEY):',
        (I9 + "test_the_first_resync_after_a_rejoin_marks_the_saved_copy_and_no_later_one",),
        'a restored copy still counts as just rejoined',
    ),
    Mutant(
        "IN8", "revert", 'src/sezam/vault/reseed.py',
        '        fold_personal_tree_keys(db, vault.dek_mgr, team)\n',
        '        pass\n',
        (I9 + "test_a_folder_a_member_made_as_the_admin_comes_back_when_it_rejoins",),
        "loss: a member's folder from its time as the admin goes with every reseed",
    ),
    Mutant(
        "IN9", "open", 'src/sezam/vault/personal_root.py',
        '{*team.dek_index, *(db.get_meta_json("foreign_dek_ids") or [])} if',
        '{*team.dek_index} if',
        (I9 + "test_a_folder_a_member_made_as_the_admin_comes_back_when_it_rejoins",),
        "a rejoin seals another account's folder under a key of this one",
    ),
    Mutant(
        "IN10", "open", 'src/sezam/vault/personal_root.py',
        'or named is not None and row["id"] not in named)',
        'or named is None or row["id"] not in named)',
        (I9 + "test_a_folder_a_member_made_as_the_admin_comes_back_when_it_rejoins",),
        'a key the server holds is folded away outside a rejoin',
    ),
    Mutant(
        "IN11", "revert", 'src/sezam/vault/sync_push.py',
        "lost_by_server(counted(confirmed_copies(self, known, served)), served)",
        "lost_by_server([], served)",
        (I9 + "test_the_restore_sends_what_another_device_wrote_in_a_folder_not_shared",),
        "loss: a restore sends only what this device wrote; a colleague's item stays on it alone, unnamed",
    ),
    Mutant(
        "IN12", "open", 'src/sezam/vault/sync_push.py',
        ' if not copy["conflict"]\n',
        '\n',
        (I9 + "test_a_restore_leaves_an_item_changed_since_alone",),
        'a restore raises a conflict on every item another device changed since',
    ),
    Mutant(
        "IN13", "open", 'src/sezam/vault/sync_push.py',
        '        self._refresh_team_log()  # R13 i9: who writes where, as of now\n',
        '',
        (I9 + "test_a_member_lowered_since_sends_no_ones_copy_again",),
        "a lowered member's restored copy queues others' items by the log it held",
    ),
    Mutant(
        "IN14", "open", 'src/sezam/vault/resync_went_back.py',
        '(folder is None or row["key"] not in served_keys)',
        '(folder is None)',
        (I9 + "test_what_a_restored_copy_sends_of_what_others_wrote",),
        'a member queues what the server refuses on a key it lost',
    ),
    Mutant(
        "IN15", "open", 'src/sezam/vault/resync_went_back.py',
        '(folder is None or row["key"] not in served_keys)',
        '(row["key"] not in served_keys)',
        (I9 + "test_what_a_restored_copy_sends_of_what_others_wrote",),
        "what is on another account's key no log names is queued",
    ),
    Mutant(
        "IN16", "open", 'src/sezam/vault/resync_went_back.py',
        'teamlog.current_key(team, folder) != row["key"]\n',
        'False\n',
        (I9 + "test_what_a_restored_copy_sends_of_what_others_wrote",),
        'a restored copy sends items under a replaced key',
    ),
    Mutant(
        "IN17", "open", 'src/sezam/vault/resync_went_back.py',
        'or not teamlog.may_write(team, folder, me)):\n            continue\n        copies',
        'or False):\n            continue\n        copies',
        (I9 + "test_what_a_restored_copy_sends_of_what_others_wrote",),
        "a reader's restored copy queues others' items",
    ),
    Mutant(
        "IN18", "open", 'src/sezam/vault/resync_went_back.py',
        '"FROM entries e JOIN nodes n ON n.id = e.node_id WHERE NOT {outbox.queued(\'e\')}"',
        '"FROM entries e JOIN nodes n ON n.id = e.node_id"',
        (I9 + "test_what_a_restored_copy_sends_of_what_others_wrote",),
        'an unsent change is sent as if a server had confirmed it',
    ),
    Mutant(
        "IN19", "revert", 'src/sezam/cli.py',
        '_lost_by_server_lines(held, result) + ',
        '',
        (I9 + "test_the_command_names_what_the_server_never_had_and_the_way_back",),
        'the full resync drops what the new server never had and does not say so',
    ),
    Mutant(
        "IN20", "revert", 'web/static/js/app.js',
        'obj => own(obj) || sharedWithMe(obj))',
        'own)',
        (I9 + "test_the_admins_page_alone_brings_back_the_folder_with_every_item",),
        "loss, page: a colleague's item held here alone is not in the file",
    ),
    Mutant(
        "IN21", "open", 'web/static/js/app.js',
        'Boolean(folder) && globalThis.SezamTeamLog.mayWrite(team, folder, state.userId);',
        'Boolean(folder);',
        (I9 + "test_a_members_page_saves_a_colleagues_copy_only_where_it_writes[read]",),
        "page: a reader's file holds a colleague's item, signed as its own",
    ),
    Mutant(
        "IN22", "revert", 'mobile/lib/services/sync_service.dart',
        '                _vault.inTeamFolderIWrite(row)))\n',
        '                false))\n',
        (I9 + "test_the_admins_phone_alone_brings_back_the_folder_with_every_item",),
        "loss, phone: a colleague's item held here alone is not in the file",
    ),
    Mutant(
        "IN23", "revert", 'mobile/lib/services/sync_service.dart',
        "..._signedAgain(byId[item['id']]!, _vault.signingSecretKey!),",
        "...byId[item['id']]!,",
        (I9 + "test_the_admins_phone_alone_brings_back_the_folder_with_every_item",),
        "loss, phone: the import skips a colleague's item its own export holds",
    ),
    Mutant(
        "IN24", "revert", 'mobile/lib/services/vault_service.dart',
        '_deks.containsKey(named) ? named! : _generateId();',
        '_generateId();',
        (I9 + "test_the_admins_phone_alone_brings_back_the_folder_with_every_item",),
        'lockout, phone: a folder put back gets a key the log does not name; no other device opens it',
    ),
    Mutant(
        "IN25", "open", 'web/static/js/app.js',
        '!conflict || own(takeover.held[id])',
        'true',
        (I9 + "test_the_page_saves_no_colleagues_copy_the_server_holds_newer",),
        "page: the file brings an older copy of a colleague's item back as a conflict",
    ),
    Mutant(
        "IN26", "open", 'mobile/lib/services/sync_service.dart',
        "(item['conflict'] != true ||",
        '(true ||',
        (I9 + "test_the_admins_phone_alone_brings_back_the_folder_with_every_item",),
        "phone: the file brings an older copy of a colleague's item back as a conflict",
    ),
    Mutant(
        "IN27", "open", 'src/sezam/vault/personal_root.py',
        '        rows = [row for row in rows if team_folder_at_or_above(db, team, row["node_id"]) is None]\n',
        '',
        (I9 + "test_a_rejoin_shows_no_one_a_private_folder_and_does_not_fail_on_one",),
        "leak: a rejoin seals a member's private folder under the key of the shared one above it",
    ),
    Mutant(
        "IN28", "open", 'src/sezam/vault/personal_root.py',
        '                  if row["dek_id"] not in named}\n',
        '                  }\n',
        (I9 + "test_a_rejoin_shows_no_one_a_private_folder_and_does_not_fail_on_one",),
        "leak: a rejoin seals a member's private folder under another account's key",
    ),
    Mutant(
        "IN29", "revert", 'src/sezam/vault/personal_root.py',
        '            continue  # the folder waits for a key that opens; the others go on\n',
        '            raise\n',
        (I9 + "test_a_rejoin_shows_no_one_a_private_folder_and_does_not_fail_on_one",),
        "lockout: a member whose folder's key does not open can never rejoin",
    ),
)

# R13 i10: the founder handed the role over and is gone; the server lost its database.
I10 = "tests/test_r13_i10_reseed_without_the_founder.py::"
HOME = "src/sezam/vault/team_folders_home.py"
MUTANTS += (
    Mutant(
        "FO1", "revert", SERVER,
        '        if not history and (row is None or row[0]',
        '        if row is None or not history and (row[0]',
        (I10 + "test_the_only_admin_brings_the_whole_team_back[left]",),
        'lockout: the founder left for good, the server lost its database: nobody brings the team back',
    ),
    Mutant(
        "FO2", "open", SERVER,
        '    if uploader_admin and core.is_admin(current, user_id):\n',
        '    if uploader_admin:\n',
        (I10 + "test_nobody_else_and_nothing_else_does[not the last admin]",),
        'takeover: whoever is the admin here puts back a log that another admin leads',
    ),
    Mutant(
        "FO3", "open", SERVER,
        '    if uploader_admin and core.is_admin(current, user_id):\n',
        '    if core.is_admin(current, user_id):\n',
        (I10 + "test_nobody_else_and_nothing_else_does[not admin here]",),
        'takeover: an admin of the log only puts it back over the admin here',
    ),
    Mutant(
        "FO4", "revert", SERVER,
        '    whole = (restore and',
        '    whole = (False and restore and',
        (I10 + "test_how_long_an_upload_may_be",),
        'lockout: a log longer than one upload never comes back, its first part ends before the handover',
    ),
    Mutant(
        "FO5", "open", SERVER,
        '    whole = (restore and state.head_seq < 0 and',
        '    whole = (restore and',
        (I10 + "test_how_long_an_upload_may_be",),
        'an upload onto a stored log as long as a whole log',
    ),
    Mutant(
        "FO6", "open", SERVER,
        'len(records) > MAX_RECORDS_PER_APPEND\n             and await _is_admin_here(cur, state, user_id))',
        'len(records) > MAX_RECORDS_PER_APPEND)',
        (I10 + "test_how_long_an_upload_may_be",),
        "a member's upload of a whole log's length is replayed",
    ),
    Mutant(
        "FO11", "revert", "src/sezam/vault/team_log_local.py",
        '        whole = (server_head is None and',
        '        whole = (False and',
        (I10 + "test_the_log_goes_whole_when_it_is_longer_than_one_upload",),
        "lockout: the admin's desktop sends a part that ends before the handover, refused for good",
    ),
    Mutant(
        "FO12", "branch", "src/sezam/vault/team_log_local.py",
        '        whole = (server_head is None and bodies',
        '        whole = (bodies',
        (I10 + "test_the_log_goes_whole_when_it_is_longer_than_one_upload",),
        'lockout: more than an append takes goes onto a stored log, refused for good',
    ),
    Mutant(
        "FO13", "branch", "src/sezam/vault/team_log_local.py",
        '\n                 and teamlog.is_admin(local, self._user_id))',
        ')',
        (I10 + "test_the_log_goes_whole_when_it_is_longer_than_one_upload",),
        'lockout: a member sends a whole log, refused for its length',
    ),
    Mutant(
        "FO14", "open", HOME,
        '    if team is None or not teamlog.is_admin(team, db.get_meta("user_id")):\n',
        '    if team is None:\n',
        (I10 + "test_only_team_folders_the_admin_answers_for_move",),
        "a member's device moves the admin's shared folders",
    ),
    Mutant(
        "FO15", "open", HOME,
        'row["parent_key"] not in foreign or ',
        '',
        (I10 + "test_only_team_folders_the_admin_answers_for_move",),
        "every reseed moves the admin's own shared folders to the top",
    ),
    Mutant(
        "FO16", "open", HOME,
        ' or team_folder_at_or_above(db, team, row["parent"])',
        '',
        (I10 + "test_only_team_folders_the_admin_answers_for_move",),
        'a folder inside a shared one leaves it',
    ),
    Mutant(
        "FO17", "open", HOME,
        ' AND n.is_deleted = 0", (folder,))',
        '", (folder,))',
        (I10 + "test_only_team_folders_the_admin_answers_for_move",),
        'a folder in the trash moves',
    ),
    Mutant(
        "FO18", "branch", HOME,
        'max(row["version"], row["sent"] or 0) + 1',
        'row["version"] + 1',
        (I10 + "test_only_team_folders_the_admin_answers_for_move",),
        'a moved folder reuses a version this device signed before',
    ),
    Mutant(
        "FO19", "revert", HOME,
        '        return open_sealed(blob, key, folder',
        '        raise ValueError\n        return open_sealed(blob, key, folder',
        (I10 + "test_a_folder_whose_name_opens_keeps_it",),
        'a folder whose name opens loses it',
    ),
    Mutant(
        "FO20", "revert", HOME,
        '            rekey_net.note_stay(db, {**(db.get_meta_json(rekey_net.STAY_META) or {}), folder: version})\n',
        '            pass\n',
        (I10 + "test_the_only_admin_brings_the_whole_team_back[left]",),
        'nobody tells the admin which folder lost its name',
    ),
    Mutant(
        "FO21", "revert", "src/sezam/vault/reseed.py",
        '            bring_team_folders_home(db, vault.dek_mgr)\n',
        '            pass\n',
        (I10 + "test_the_only_admin_brings_the_whole_team_back[left]",),
        "loss: what the founder shared stays on the admin's desktop, and its full resync drops it",
    ),
    Mutant(
        "FO22", "open", "src/sezam/vault/reseed.py",
        '        if admin:  # R13 i10',
        '        if True:  # R13 i10',
        (I10 + "test_an_admin_who_only_rejoins_moves_nothing",),
        "an admin's rejoin moves folders the server still has",
    ),
    Mutant(
        "FO23", "revert", "src/sezam/vault/reseed.py",
        '{exc}{_way_out_of_an_older_log(db, exc)}',
        '{exc}',
        (I10 + "test_a_backup_older_than_daves_account_names_the_way_out",),
        "a backup older than the admin's account: the refusal names no way on",
    ),
    Mutant(
        "FO24", "branch", "src/sezam/vault/reseed.py",
        'exc.status != 401 or team is None or not teamlog.is_admin(team, db.get_meta("user_id"))',
        'exc.status != 401 or team is None',
        (I10 + "test_a_backup_older_than_daves_account_names_the_way_out",),
        "a member is sent to 'sezam server reseed'",
    ),
    Mutant(
        "FO25", "branch", "src/sezam/vault/reseed.py",
        '    if exc.status != 401 or team is None or',
        '    if team is None or',
        (I10 + "test_a_backup_older_than_daves_account_names_the_way_out",),
        'a server that is down reads as one to empty',
    ),
)

I12 = "tests/test_r13_i12_rekey_a_dead_desktop_left.py::"
MUTANTS += (
    Mutant(
        "TK1", "revert", 'web/static/js/app.js',
        "[] : Object.keys(team.stale).sort();\n",
        "[] : [];\n",
        (I12 + "test_the_page_alone_ends_the_wait_and_every_write_arrives",),
        "lockout: a desktop died before the re-key of a removal; with the page alone the folder takes no write",
    ),
    Mutant(
        "TK2", "open", 'web/static/js/app.js',
        "const waiting = (await pendingWebRevocations()).length ? [] : Object",
        "const waiting = Object",
        (I12 + "test_not_while_a_removal_waits_on_the_page",),
        "leak: the page seals the next key to a member whose removal waits in its own queue",
    ),
    Mutant(
        "TK3", "revert", 'web/static/js/app.js',
        "        due.push({ folder, from: TL.currentKey(team, folder), removed });\n",
        "        due.push({ folder, from: TL.currentKey(team, folder) });\n",
        (I12 + "test_the_page_alone_ends_the_wait_and_every_write_arrives[removed-the open one]",),
        "leak once the server loses its log: the page's re-key does not say whom it removed (rule P)",
    ),
    Mutant(
        "TK4", "branch", 'web/static/js/app.js',
        ".find(id => !team.members[id]?.active);\n        due.push(",
        "[0];\n        due.push(",
        (I12 + "test_the_page_alone_ends_the_wait_and_every_write_arrives[lowered-the open one]",),
        "lockout once the server loses its log: the page's re-key names a lowered member as removed (rule P)",
    ),
    Mutant(
        "TK5", "open", 'web/static/js/app.js',
        "    if (!lost && plan && !known?.active && !gone) {\n",
        "    if (plan && !known?.active && !gone) {\n",
        (I12 + "test_every_folder_of_the_removed_member_is_finished",),
        "on the server's word alone a sync signs the removed member into the log again",
    ),
    Mutant(
        "TK6", "branch", 'web/static/js/app.js',
        "    const revokedEnvelopes = lost ? [] : activeObjects",
        "    const revokedEnvelopes = activeObjects",
        (I12 + "test_every_folder_of_the_removed_member_is_finished",),
        "lockout: a removed member's second folder stops the re-key of the first",
    ),
    Mutant(
        "TK7", "branch", 'web/static/js/app.js',
        "        if (state.syncObjects[folder]?.is_deleted) continue;  // nobody writes there\n",
        "",
        (I12 + "test_a_deleted_folder_waits_for_nothing",),
        "a deleted folder's re-key goes out and is refused at every sync",
    ),
    Mutant(
        "TK8", "branch", 'web/static/js/app.js',
        "    const lost = trusted ? webLostKeysReplaced(_sodium) : {};\n",
        "    const lost = {};\n",
        (I12 + "test_what_was_typed_under_a_re_key_the_log_lost_arrives",),
        "lost work: what the page wrote under its re-key is refused for good once the log lost that and has another",
    ),
    Mutant(
        "TK9", "branch", 'web/static/js/app.js',
        "            if (key === current || !bytes) continue;\n",
        "            if (!bytes) continue;\n",
        (I12 + "test_which_lost_key_was_replaced",),
        "leak: a write goes back under the key a lost re-key replaced, which whom it removed holds",
    ),
    Mutant(
        "TK10", "branch", 'web/static/js/app.js',
        "            if (webRemovedAndBack(key, lost, team, state, _sodium).length) continue;\n",
        "",
        (I12 + "test_not_for_the_member_that_re_key_removed",),
        "leak: what was written without a removed member goes out under a key she holds again (rule P)",
    ),
    Mutant(
        "TK11", "branch", 'web/static/js/app.js',
        "            if (key === current || !bytes) continue;\n",
        "            if (key === current) continue;\n",
        (I12 + "test_which_lost_key_was_replaced",),
        "stuck: one earlier key this page does not open ends every sync",
    ),
    # R13 i16: a change the page imports as a conflict is queued as every
    # conflict is, over no copy of the server's; and the state machine follows
    # what the page put into the file when the user took a lying server's state.
    Mutant(
        "IQ1", "revert", "web/static/js/app.js",
        "            if (local !== object) outbox[object.id] = local;\n",
        "",
        (I16C + "::test_keep_my_changes_sends_what_was_imported",
         I16C + "::test_a_password_change_elsewhere_sets_it_aside_and_restores_it"),
        "R13 i16: an imported conflict is not queued: Keep my changes does nothing, and a password change "
        "elsewhere sets it aside in a record that counts as empty",
    ),
    Mutant(
        "IQ2", "open", "web/static/js/app.js",
        "base_version: Number(object.version) - 1, base_payload_hash: object.payload_hash };\n",
        "base_version: base.version, base_payload_hash: base.payload_hash };\n",
        (I16C + "::test_nothing_goes_out_before_the_user_chooses",
         "tests/test_r12_web_import_unsigned_base.py::test_a_forged_base_brings_no_older_content_back"),
        "R13 i16: the queued import names the server's copy as its base, so Retry puts it over that copy "
        "and nobody chose it",
    ),
    Mutant(
        "IQ3", "open", "web/static/js/app.js",
        "            const local = object.object_type === 'dek' ? object\n                : {",
        "            const local = false ? object\n                : {",
        (I16C + "::test_a_folder_key_the_server_holds_under_a_newer_password_is_never_queued",),
        "R13 i16: a folder key of the file that is a conflict is queued as well",
    ),
    Mutant(
        "IQ4", "open", "tests/test_sync_state_machine.py",
        "        assert asked or not result[\"downloads\"], (\n",
        "        assert True, (\n",
        (I16S + "::test_a_page_that_loses_the_change_still_fails",),
        "R13 i16: the oracle takes a queue dropped into a file with no question for the user's choice",
    ),
    Mutant(
        "IQ5", "open", "tests/test_sync_state_machine.py",
        "        missing = sorted({self.events[e].obj for e in lost} - set(listed))\n",
        "        missing = []\n",
        (I16S + "::test_a_page_that_loses_the_change_still_fails",),
        "R13 i16: the oracle does not ask whether the downloaded file holds the change",
    ),
    Mutant(
        "IQ6", "open", "tests/test_sync_state_machine.py",
        "        still = sorted(wanted - set(self.web_view[\"dirty\"]) - set(self.web_view[\"conflicts\"]))\n",
        "        still = []\n",
        (I16S + "::test_a_page_that_loses_the_change_still_fails",),
        "R13 i16: the oracle does not ask whether the import brought the change back",
    ),
    Mutant(
        "IQ7", "open", "tests/test_sync_state_machine.py",
        "if not listed[self.events[e].obj] and self._deleted_later(self.events[e])}\n",
        "if not listed[self.events[e].obj]}\n",
        (I16S + "::test_a_page_that_loses_the_change_still_fails",),
        "R13 i16: a change the file lists as a delete is excused though nobody deleted it",
    ),
    Mutant(
        "IQ8", "revert", "tests/test_sync_state_machine.py",
        "                self._note_web_took_the_lie(action, result, password)\n",
        "",
        (I16S + "::test_the_user_imports_the_file_and_the_change_is_a_conflict_again",),
        "R13 i16: the lie rule does not look at the page's question, and the change in the file counts as lost",
    ),
)

# R13 i13: a shared folder inside an unshared one of an account that was removed.
I13 = "tests/test_r13_i13_folder_in_a_removed_members_tree.py::"
WRITERS, APP = "src/sezam/vault/sync_writers.py", "web/static/js/app.js"
COUNTS, PAGE_COUNTS = I13 + "test_what_counts_as_left_with_its_owner", I13 + "test_what_the_page_counts_as_left_with_its_owner"
MUTANTS += (
    Mutant(
        "FH1", "revert", "src/sezam/vault/sync_send.py",
        "        bring_removed_members_folders_home(self)\n",
        "",
        ("tests/test_r13_i13_folder_in_a_removed_members_tree.py::test_the_removal_brings_the_folder_home",),
        "loss: no new device of the admin shows the folder, and with the old desktop gone none does",
    ),
    Mutant(
        "FH2", "revert", WRITERS,
        '                    or team is not None and obj_id in team.folders and _sealing_dek_id(obj) not in team.dek_index\n',
        '',
        (I13 + "test_a_new_device_does_it_when_the_old_desktop_is_lost[desktop]",),
        'loss: a new desktop forgets the folder it refused and brings nothing home',
    ),
    Mutant(
        "FH3", "open", WRITERS,
        ' and _sealing_dek_id(obj) not in team.dek_index\n',
        '\n',
        (I13 + "test_a_folder_named_by_who_may_not_is_kept_for_nobody",),
        "forgery: the admin's device signs a shared folder's name that a reader made up",
    ),
    Mutant(
        "FH4", "open", HOME,
        ' or team.members[owner].active):\n',
        '):\n',
        (I13 + "test_a_founder_who_stays_keeps_his_tree",),
        'the folder leaves the tree of a member who is still here',
    ),
    Mutant(
        "FH5", "open", HOME,
        'owner not in {maker for _, maker in team.folders[folder]} or team.members[owner].active',
        'owner in team.members and team.members[owner].active',
        (COUNTS,),
        'a folder moves though nobody knows whose tree it is in',
    ),
    Mutant(
        "FH6", "open", HOME,
        '        if (row["is_deleted"] or outbox',
        '        if (outbox',
        (COUNTS,),
        'a deleted shared folder comes back',
    ),
    Mutant(
        "FH7", "branch", HOME,
        'outbox.has_write(db, folder) or ',
        '',
        (COUNTS,),
        "the move goes over the user's own unsent change of the folder",
    ),
    Mutant(
        "FH8", "open", HOME,
        ' and folder not in seen and folder not in team.folders:\n',
        ' and folder not in seen:\n',
        (COUNTS,),
        'a folder inside a shared one leaves it',
    ),
    Mutant(
        "FH9", "branch", HOME,
        '        if there[0] < row["version"]:\n',
        '        if True:\n',
        (I13 + "test_a_name_that_opens_stays",),
        'the move never lands: the server holds a newer copy this device refused',
    ),
    Mutant(
        "FH10", "open", HOME,
        ' or not teamlog.is_admin(team, client._user_id)\n',
        '\n',
        (I13 + "test_only_a_confirmed_admin_asks_the_server",),
        "a member's device moves the admin's shared folders",
    ),
    Mutant(
        "FH11", "open", HOME,
        '\n                or not client.team_log_trusted()):\n',
        '):\n',
        (I13 + "test_only_a_confirmed_admin_asks_the_server",),
        'a log nobody confirmed says which folders move',
    ),
    Mutant(
        "FH12", "branch", HOME,
        '            if version >= MAX_OBJECT_VERSION:\n',
        '            if False:\n',
        (I13 + "test_one_at_the_last_version_stays_and_the_other_comes",),
        'one folder at the last version keeps the others away for good',
    ),
    Mutant(
        "FH13", "revert", HOME,
        '            if not opened:\n                unnamed[folder] = version + 1\n',
        '',
        (I13 + "test_the_removal_brings_the_folder_home",),
        'nobody tells the admin which folder lost its name',
    ),
    Mutant(
        "FH14", "branch", HOME,
        '        if came:\n            client.pull()\n',
        '        if came:\n',
        (I13 + "test_a_new_device_does_it_when_the_old_desktop_is_lost[desktop]",),
        'the folder shows only at the sync after the one that brought it home',
    ),
    Mutant(
        "FH15", "branch", HOME,
        '    except (CryptoError, KeyError, RuntimeError, OSError) as exc:\n',
        '    except (CryptoError, KeyError, OSError) as exc:\n',
        (I13 + "test_no_answer_from_the_server_costs_only_time",),
        'a push that landed is reported as failed',
    ),
    Mutant(
        "FH16", "revert", APP,
        '    const home = await bringWebFoldersOfRemovedHome(_sodium, left);\n',
        '    const home = 0;\n',
        (I13 + "test_a_new_device_does_it_when_the_old_desktop_is_lost[page]",),
        "loss: an admin with only the page never sees the folder again",
    ),
    Mutant(
        "FH17", "revert", APP,
        "(apart && !Object.hasOwn(team.dekIndex, payloadDekId(apart.copy)) ? apart.copy : null)",
        "null",
        (PAGE_COUNTS,),
        'loss: a new page forgets the folder it refused and brings nothing home',
    ),
    Mutant(
        "FH18", "open", APP,
        "(apart && !Object.hasOwn(team.dekIndex, payloadDekId(apart.copy)) ? apart.copy : null)",
        "(apart ? apart.copy : null)",
        (PAGE_COUNTS,),
        "forgery: the admin's page signs a shared folder's name that a reader made up",
    ),
    Mutant(
        "FH19", "open", APP,
        '        if (!copy || copy.is_deleted || state.outbox?.[folder] || state.syncConflicts?.[folder]) continue;\n        const at',
        '        if (!copy || state.outbox?.[folder] || state.syncConflicts?.[folder]) continue;\n        const at',
        (PAGE_COUNTS,),
        'the page brings a deleted shared folder back',
    ),
    Mutant(
        "FH20", "branch", APP,
        '        if (!copy || copy.is_deleted || state.outbox?.[folder] || state.syncConflicts?.[folder]) continue;\n        const at',
        '        if (!copy || copy.is_deleted) continue;\n        const at',
        (PAGE_COUNTS,),
        "the page's move goes over the user's own unsent change of the folder",
    ),
    Mutant(
        "FH21", "open", APP,
        ' || team.members[owner].active) continue;\n        if ((copy.signer',
        ') continue;\n        if ((copy.signer',
        (PAGE_COUNTS, I13 + "test_a_founder_who_stays_keeps_his_tree"),
        'the page takes the folder out of the tree of a member who is still here',
    ),
    Mutant(
        "FH22", "open", APP,
        '        const shared = node => Object.hasOwn(team.folders, node.id);\n',
        '        const shared = () => false;\n',
        (PAGE_COUNTS,),
        'the page takes a folder out of the shared one it is in',
    ),
    Mutant(
        "FH23", "branch", APP,
        'base: Number(apart?.copy.version) >= Number(copy.version) ? apart.copy : copy });\n    }\n    return out;',
        'base: copy });\n    }\n    return out;',
        (PAGE_COUNTS,),
        "the page's move never lands: the server holds a newer copy the page refused",
    ),
    Mutant(
        "FH24", "revert", APP,
        '        state.ownRootMade = true;\n        await createRootFolderLocked();\n        return null;\n',
        '        return 0;\n',
        (I13 + "test_an_admin_who_only_ever_had_a_page",),
        'loss: an admin whose account never had a root gets no folder back',
    ),
    Mutant(
        "FH25", "revert", APP,
        "    if (rename.length) alert(t('sync.removed_members_folders_home'",
        "    if (false) alert(t('sync.removed_members_folders_home'",
        (I13 + "test_removed_on_the_page",),
        'the page does not say which folder lost its name',
    ),
    Mutant(
        "FH28", "branch", APP,
        '.slice(0, Math.max(0, left.home));\n    if (!due.length) return 0;\n    const root',
        ';\n    if (!due.length) return 0;\n    const root',
        (I13 + "test_the_page_brings_no_more_than_one_refresh_may",),
        'a server that hides what it took keeps the page asking without end',
    ),
    Mutant(
        "FH29", "open", HOME,
        '            if folder == parent:\n                return None\n',
        '',
        (COUNTS,),
        'a shared folder that every device has loses its place and the name its owner gave it',
    ),
    Mutant(
        "FH30", "open", APP,
        ' && top.id !== copy.parent_ref && !shared(top)',
        ' && !shared(top)',
        (PAGE_COUNTS,),
        'the page takes the place and the name of a shared folder that every device has',
    ),
    Mutant(
        "FH26", "revert", APP,
        ' || unnamed.has(null))) {\n',
        ')) {\n',
        (I13 + "test_a_lost_key_that_names_no_folder_is_looked_for_in_every_folder",),
        'loss: what was typed under a lost key sent again without its folder is refused for good',
    ),
    Mutant(
        "FH27", "branch", APP,
        '(obj.parent_ref || archives.has(obj.id)))\n',
        'true)\n',
        (I13 + "test_a_lost_key_that_names_no_folder_is_looked_for_in_every_folder",),
        "every re-seal asks every folder's archives: a root key names no folder either",
    ),
    Mutant(
        "FH31", "revert", HOME,
        ' if row is not None else ignored.get(folder)\n',
        ' if row is not None else None\n',
        (I13 + "test_a_folder_deeper_in_the_tree_comes_too[desktop]",),
        'loss: a new desktop leaves the folder there when the one above it is refused too',
    ),
    Mutant(
        "FH32", "open", HOME,
        ' or author not in (None, owner)\n',
        '\n',
        (I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[desktop-a reader]",),
        "forgery: the admin's desktop signs the move of a folder that a reader made up",
    ),
    Mutant(
        "FH33", "revert", APP,
        ' || state.refusedCopies?.[id]?.copy;  // one between',
        ';  // one between',
        (PAGE_COUNTS, I13 + "test_a_folder_deeper_in_the_tree_comes_too[page]"),
        'loss: a new page leaves the folder there when the one above it is refused too',
    ),
    Mutant(
        "FH34", "open", APP,
        '        if ((copy.signer || copy.owner_id) !== owner) continue;\n',
        '',
        (PAGE_COUNTS, I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[page-a reader]"),
        "forgery: the admin's page signs the move of a folder that a reader made up",
    ),
    Mutant(
        "FH35", "open", HOME,
        'owner not in {maker for _, maker in team.folders[folder]}',
        'owner not in team.members',
        (COUNTS, I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[desktop-removed]"),
        "forgery: the admin's desktop signs the move of a folder into the tree of a removed reader",
    ),
    Mutant(
        "FH36", "open", APP,
        '!team.folders[folder].some(([, maker]) => maker === owner)',
        '!team.members[owner]',
        (PAGE_COUNTS, I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[page-removed]"),
        "forgery: the admin's page signs the move of a folder into the tree of a removed reader",
    ),
    Mutant(
        "FH37", "open", HOME,
        '(db.get_meta_json(PERSONAL_TREES_META) or {}).get(below)\n',
        'None\n',
        (I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[desktop-a reader below his root]",),
        "forgery: a reader's folder right below the removed founder's root counts as his tree",
    ),
    Mutant(
        "FH38", "open", APP,
        '        if ((copy.signer || copy.owner_id) !== owner) continue;\n',
        '        if (!objects[folder] && (copy.signer || copy.owner_id) !== owner) continue;\n',
        (I13 + "test_a_move_made_up_by_who_may_not_moves_nothing[page-a reader below his root]",),
        "forgery: the admin's page takes a reader's copy it applied for one the removed founder left",
    ),
    # I20: two ways of identity rotations to the same keys on the two sides of a fork.
    Mutant(
        "TW1", "revert", "src/sezam/vault/team_log_fork.py",
        'local=copy, served=passed["served"], user_id',
        'local=copy, served=records, user_id',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[the_way_the_other_desktop_took]",),
        'x1: a desktop refuses for good the log that names a rotation between its keys',
    ),
    Mutant(
        "TW2", "revert", "src/sezam/vault/team_log_fork.py",
        '    moot |= passed["moot"]\n',
        '',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[a_member_saw_the_step_in_between]",),
        'x1: a member waits for a rotation nobody makes again',
    ),
    Mutant(
        "TW3", "revert", "src/sezam/vault/team_log_fork.py",
        'held_keys=passed["held"], withdrawn',
        'held_keys=held, withdrawn',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[a_rotation_still_to_be_sent_after_the_other_way]",),
        'x1: a rotation not sent yet keeps the desktop from both logs',
    ),
    Mutant(
        "TW4", "revert", "src/sezam/vault/team_log_fork.py",
        'withdrawn=sorted(passed["withdrawn"])',
        'withdrawn=sorted(team_log_withdrawn.withdrawn(db))',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[withdrawn_when_it_followed_the_link]",),
        'x1: a desktop that followed the link refuses its own rotations when a backup brings them back',
    ),
    Mutant(
        "TW5", "open", "src/sezam/vault/team_log_fork.py",
        '        if keys(mine, uid) in (keys(there, uid), *way(made, uid).values()):\n',
        '        if True:\n',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[a_member_waits_for_the_keys_it_saw]",),
        'INV-2: an older log is followed that ends on keys the account left',
    ),
    Mutant(
        "TW6", "revert", "src/sezam/vault/team_log_fork.py",
        'if named or end == held or end in',
        'if named or end in',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[lost_changes_are_made_again]",),
        'x1: a desktop whose own log is not past the rotation refuses the one that is',
    ),
    Mutant(
        "TW7", "open", "src/sezam/vault/team_log_fork.py",
        '    if named or withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):\n',
        '    if True:\n',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[a_key_left_behind_signs_the_role]",),
        'forgery: a key the desktop left behind hands the role on',
    ),
    Mutant(
        "TW8", "revert", "src/sezam/vault/team_log_fork.py",
        '    if named or withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):\n',
        '    if named:\n',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[the_keys_of_the_backup_taken_over]",),
        'x1: the desktop refuses the rotation the backup is on, which it took over again',
    ),
    Mutant(
        "TW9", "revert", "src/sezam/vault/team_log_fork.py",
        '    if named or withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):\n',
        '    if withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):\n',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[withdrawn_and_more_made_there_since]",),
        'x1: one change made on the restored log, and the desktop refuses its own rotations again',
    ),
    Mutant(
        "TW10", "branch", "src/sezam/vault/team_log_fork.py",
        '    if named or withdrawn.issuperset(hash_ for hash_, body in made if body["author"] == user_id):\n',
        '    if named or withdrawn.issuperset(hash_ for hash_, body in made):\n',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[withdrawn_and_bob_rotated_there_since]",),
        "x1: another account's record there keeps this one's rotations withdrawn",
    ),
    Mutant(
        "TW11", "open", "src/sezam/vault/team_log_fork.py",
        '            moot.update(steps[:-1])\n',
        '            moot.update(steps)\n',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[back_on_the_keys_before_this_ones]",),
        'the rotation made since the backup is dropped, not linked again',
    ),
    Mutant(
        "TW12", "open", "src/sezam/vault/team_log_fork.py",
        '"held": end if named and own else held,',
        '"held": end,',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[only_the_step_in_between]",),
        'INV-2: an older log is followed that ends on a retired key',
    ),
    Mutant(
        "TW13", "revert", "src/sezam/vault/team_log_fork.py",
        'not in own[:-1]]',
        'not in own]',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[the_way_the_other_desktop_took]",),
        'the last rotation is not checked against the keys held',
    ),
    Mutant(
        "TW14", "branch", "src/sezam/vault/team_log_fork.py",
        '"member.keys" and body["author"] == uid}',
        '"member.keys"}',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[a_member_never_saw_the_step]",),
        "the admin's rotations count as the member's own",
    ),
    Mutant(
        "TW15", "open", "src/sezam/vault/team_log_fork.py",
        '"held": end if named and own else held,',
        '"held": end if own else held,',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[back_on_the_keys_before_this_ones]",),
        'the server back on K3 passes for the keys held: the rotation to K4 is dropped',
    ),
    Mutant(
        "TW16", "revert", "src/sezam/vault/team_log_fork.py",
        ' or end in way(lost, user_id).values() else []',
        ' else []',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[back_on_the_keys_before_this_ones]",),
        'x1: a server back on keys the desktop left since is refused for the step before them',
    ),
    Mutant(
        "TW17", "revert", "src/sezam/vault/team_log_fork.py",
        '(keys(there, uid), *way(made, uid).values()):',
        '(keys(there, uid),):',
        (TWR + "::test_what_the_desktop_asks_and_what_the_core_answers[a_member_meets_the_way_on_from_the_keys_it_saw]",),
        'x1: a member waits for a rotation nobody makes again once the account went on',
    ),
    Mutant(
        "TW18", "revert", "src/sezam/vault/team_log_fork.py",
        '[seq for seq in split["missing"] if teamlog.record_hash(whole[seq]) not in passed["moot"]]',
        'split["missing"]',
        (TWR + "::test_a_desktops_pull_follows_or_refuses[two_rotations_later]",),
        'x1: two rotations made since the backup lock the desktop out',
    ),
    Mutant(
        "TWw1", "revert", APP,
        'TL.forkSplit(copy, passed.served, pins',
        'TL.forkSplit(copy, served, pins',
        (TWR + "::test_the_pages_pull_follows_or_refuses",),
        'x1: the page refuses for good the log that names a rotation between its keys',
    ),
    Mutant(
        "TWw2", "revert", APP,
        '_sodium), ...passed.moot];',
        '_sodium)];',
        (TWR + "::test_the_pages_pull_follows_or_refuses",),
        "x1: a member's page waits for a rotation nobody makes again",
    ),
    Mutant(
        "TWw3", "revert", APP,
        'passed.held, passed.withdrawn,',
        'held, passed.withdrawn,',
        (TWR + "::test_the_pages_pull_follows_or_refuses",),
        'x1: a page that holds no keys or others refuses the log with the one link',
    ),
    Mutant(
        "TWw4", "revert", APP,
        'passed.held, passed.withdrawn,',
        'passed.held, ledger.withdrawn,',
        (TWR + "::test_the_pages_pull_follows_or_refuses",),
        "x1: the page refuses its own account's rotations when a backup brings them back",
    ),
    Mutant(
        "TWw5", "open", RU_TL,
        '[keys(there, id), ...way(made, id).values()].includes(keys(mine, id))',
        'true',
        (TWR + "::test_the_page_asks_the_same",),
        'INV-2: the page follows an older log that ends on keys the account left',
    ),
    Mutant(
        "TWw6", "revert", RU_TL,
        "held?.join(' '), ...way",
        '...way',
        (TWR + "::test_the_page_asks_the_same",),
        'x1: a page whose log is not past the rotation refuses the one that is',
    ),
    Mutant(
        "TWw7", "open", RU_TL,
        'const again = named || made.every(([hash, body]) => body.author !== userId || withdrawn.has(hash));',
        'const again = true;',
        (TWR + "::test_the_page_asks_the_same",),
        'forgery: a key the page left behind hands the role on',
    ),
    Mutant(
        "TWw8", "open", RU_TL,
        'id === userId ? -1 : 0',
        'id === userId ? undefined : 0',
        (TWR + "::test_the_page_asks_the_same",),
        'the page counts the last lost rotation as moot',
    ),
    Mutant(
        "TWw9", "open", RU_TL,
        "held: named && own.length ? end.split(' ') : held,",
        "held: end.split(' '),",
        (TWR + "::test_the_page_asks_the_same",),
        'INV-2: the page follows an older log that ends on a retired key',
    ),
    Mutant(
        "TWw10", "revert", RU_TL,
        'new Set(own.slice(0, -1))',
        'new Set(own)',
        (TWR + "::test_the_page_asks_the_same",),
        'the page does not check the last rotation against its keys',
    ),
    Mutant(
        "TWw11", "open", RU_TL,
        'held: named && own.length ?',
        'held: own.length ?',
        (TWR + "::test_the_page_asks_the_same",),
        'the server back on K3 passes for the keys the page holds',
    ),
    Mutant(
        "TWw12", "revert", RU_TL,
        ', ...way(lost, userId).values()].includes(end)',
        '].includes(end)',
        (TWR + "::test_the_page_asks_the_same",),
        'the page reads a server back on keys it left since as one with unknown keys',
    ),
    Mutant(
        "TWw13", "revert", RU_TL,
        '[keys(there, id), ...way(made, id).values()]',
        '[keys(there, id)]',
        (TWR + "::test_the_page_asks_the_same",),
        "x1: a member's page waits for a rotation nobody makes again once the account went on",
    ),
    Mutant(
        "TWw14", "branch", RU_TL,
        'body.author !== userId || withdrawn',
        'withdrawn',
        (TWR + "::test_the_page_asks_the_same",),
        "x1: another account's record there keeps the page's own rotations withdrawn",
    ),
    Mutant(
        "TWp1", "revert", RU_DART,
        '        copy,\n        passed.served,\n        pins,\n',
        '        copy,\n        served,\n        pins,\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'x1: the phone refuses for good the log that names a rotation between its keys',
    ),
    Mutant(
        "TWp2", "revert", RU_DART,
        '  final settled = {..._settledThere(local, served, team), ...passed.moot};\n',
        '  final settled = _settledThere(local, served, team);\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        "x1: a member's phone waits for a rotation nobody makes again",
    ),
    Mutant(
        "TWp3", "revert", RU_DART,
        '        passed.held,\n',
        '        ownKeys,\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'x1: a phone that holds no keys or others refuses the log with the one link',
    ),
    Mutant(
        "TWp4", "revert", RU_DART,
        '        passed.withdrawn,\n',
        '        withdrawn,\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        "x1: the phone refuses its own account's rotations when a backup brings them back",
    ),
    Mutant(
        "TWp5", "open", RU_DART,
        '    if (goneThrough) {\n',
        '    if (goneThrough || true) {\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'INV-2: the phone follows an older log that ends on keys the account left',
    ),
    Mutant(
        "TWp6", "revert", RU_DART,
        '      equal(end, held) ||\n',
        '',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'x1: a phone whose log is not past the rotation refuses the one that is',
    ),
    Mutant(
        "TWp7", "open", RU_DART,
        '  final again =\n      named ||\n',
        '  final again =\n      true ||\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'forgery: a key the phone left behind hands the role on',
    ),
    Mutant(
        "TWp8", "open", RU_DART,
        'moot.addAll(steps.reversed.skip(1));',
        'moot.addAll(steps);',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'the phone counts the last lost rotation as moot',
    ),
    Mutant(
        "TWp9", "open", RU_DART,
        '    held: named && own.isNotEmpty ? end : held,\n',
        '    held: end,\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'INV-2: the phone follows an older log that ends on a retired key',
    ),
    Mutant(
        "TWp10", "revert", RU_DART,
        'own.reversed.skip(1).toSet()',
        'own.toSet()',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'the phone does not check the last rotation against its keys',
    ),
    Mutant(
        "TWp11", "open", RU_DART,
        'held: named && own.isNotEmpty ?',
        'held: own.isNotEmpty ?',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'the server back on K3 passes for the keys the phone holds',
    ),
    Mutant(
        "TWp12", "revert", RU_DART,
        '      equal(end, held) ||\n      way(lost, ownUserId).values.any((step) => equal(step, end));',
        '      equal(end, held);',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        'the phone reads a server back on keys it left since as one with unknown keys',
    ),
    Mutant(
        "TWp13", "revert", RU_DART,
        '      keys(there, id),\n      ...way(made, id).values,\n',
        '      keys(there, id),\n',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        "x1: a member's phone waits for a rotation nobody makes again once the account went on",
    ),
    Mutant(
        "TWp14", "branch", RU_DART,
        "e.value['author'] != ownUserId || withdrawn",
        'withdrawn',
        (TWR + "::test_the_phone_asks_the_same_and_its_pull_goes_by_it",),
        "x1: another account's record there keeps the phone's own rotations withdrawn",
    ),
    # R13 i22: an envelope of a folder key that was lost and replaced since.
    Mutant(
        "EK1", "revert", "src/sezam/vault/sync_own_keys.py",
        'if found is not None or team is None or env["dek_id"] not in team.dek_index:',
        'if True:',
        (EK + "test_the_envelopes_of_the_lost_key_do_not_wait_for_ever[the second]", EK + "test_a_grant_that_waited_goes_onto_the_new_key",),
        "the envelope of a lost and replaced folder key waits for good, and with it a grant",
    ),
    Mutant(
        "EK3", "revert", "src/sezam/vault/sync_rekey.py",
        'f"AND (p.envelope_id IS NULL OR {outbox.pending(outbox.ENVELOPE, \'e.id\')})",',
        '"AND p.envelope_id IS NULL",',
        (EK + "test_the_envelopes_of_the_lost_key_do_not_wait_for_ever[a third one]",),
        "the same envelope waits when this device had pulled it",
    ),
    Mutant(
        "EK4", "open", "src/sezam/vault/sync_rekey.py",
        'if withdrawn or (env["pulled"] and not waits) or holds_current(env, current):',
        'if withdrawn or holds_current(env, current):',
        (EK + "test_a_pulled_envelope_is_sealed_again_only_for_a_grant_made_here[False]",),
        "H2: an envelope the server brought is sealed again as if made here",
    ),
    Mutant(
        "EK12", "branch", "src/sezam/vault/sync_rekey.py",
        '(env["pulled"] and not waits)',
        'env["pulled"]',
        (EK + "test_a_pulled_envelope_is_sealed_again_only_for_a_grant_made_here[True]",),
        "a grant made here that waits with a pulled envelope is dropped with it",
    ),
    Mutant(
        "EK13", "open", "src/sezam/vault/sync_rekey.py",
        'new_id, current, env["user_id"], self._user_id,\n'
        '                        vouched_access_level(self._db, env["id"], env["access_level"]),\n',
        'new_id, current, env["user_id"], self._user_id,\n                        env["access_level"],\n',
        (EK + "test_a_pulled_envelope_is_sealed_again_only_for_a_grant_made_here[True]",),
        "a159e97 H3: the unsigned level of a pulled envelope goes into the one sealed here",
    ),
    Mutant(
        "EK5", "branch", "src/sezam/vault/sync_own_keys.py",
        'if current == env["dek_id"] or not held_now',
        'if not held_now',
        (EK + "test_the_current_key_is_not_replaced",),
        "the folder's current key counts as replaced",
    ),
    Mutant(
        "EK6", "branch", "src/sezam/vault/sync_own_keys.py",
        'or not held_now(self._dek_mgr, [current]) or not self._db',
        'or not self._db',
        (EK + "test_a_new_key_that_does_not_open_decides_nothing",),
        "a grant goes onto a key this device does not open: every pull fails",
    ),
    Mutant(
        "EK7", "branch", "src/sezam/vault/sync_own_keys.py",
        'or not self._db.fetchone(\n                "SELECT 1 FROM deks WHERE id = ? AND node_id = ?", (current, folder)):',
        ':',
        (EK + "test_a_new_key_the_server_lost_again_decides_nothing",),
        "a grant goes onto a key that has no row here",
    ),
    Mutant(
        "EK8", "open", "src/sezam/vault/sync_own_keys.py",
        'return current, not grant_waits or any(',
        'return current, any(',
        (EK + "test_a_later_removal_withholds_a_waiting_grant",),
        "an envelope the log does not wait for is sealed again without the checks of its readers",
    ),
    Mutant(
        "EK9", "open", "src/sezam/vault/sync_own_keys.py",
        'if new in keys[gen + 1:])',
        'if False)',
        (EK + "test_a_later_removal_withholds_a_waiting_grant",),
        "leak: a grant made before a later removal brings the removed member the next key",
    ),
    Mutant(
        "EK10", "branch", "src/sezam/vault/sync_own_keys.py",
        'if new in keys[gen + 1:])',
        'if new in keys)',
        (EK + "test_a_later_removal_withholds_a_waiting_grant",),
        "a grant made after a removal is dropped for it",
    ),
    Mutant(
        "EK11", "revert", "src/sezam/vault/sync_rekey.py",
        'grant_waits=waits)',
        'grant_waits=False)',
        (EK + "test_a_grant_that_waited_goes_onto_the_new_key",),
        "a grant reported as going with the next push is dropped",
    ),
    # tests/model/README.md: a story of the model told to the real desktop and
    # server notices what a review of one module would not (package 5.1).
    Mutant(
        "MR1", "branch", "src/sezam/vault/sync_apply.py",
        '"own_earlier_push": sent_by_me}',
        '"own_earlier_push": False}',
        ("tests/model/replay.py::test_the_program_follows_the_rules[edit again before the answer to the first one is there]",),
        "an own earlier edit whose reply was lost becomes a conflict",
    ),
    Mutant(
        "MR2", "open", "src/sezam/vault/sync_apply.py",
        "                if not gives_way:\n"
        "                    return\n",
        '                if not gives_way and decision != "conflict":\n'
        "                    return\n"
        "                outbox.drop_write(self._db, obj_id)\n",
        ("tests/model/replay.py::test_the_program_follows_the_rules[edit at the same time, keep mine]",),
        "lost text: a pull puts a colleague's text over an unsent edit and asks nobody",
    ),
    Mutant(
        "MR3", "branch", "src/sezam/vault/sync_pull.py",
        '            (self._take_theirs if keep == "server" else self._keep_mine)(shadow)\n',
        "            self._take_theirs(shadow)\n",
        ("tests/model/replay.py::test_the_program_follows_the_rules[edit at the same time, keep mine]",),
        "lost text: 'keep mine' keeps theirs",
    ),
    Mutant(
        "MR4", "open", "src/sezam/vault/dek.py",
        "raw_dek = generate_dek()",
        '''held = self._db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node_id,))
        raw_dek = bytearray(self.unlock_dek(held["dek_id"])) if held else generate_dek()''',
        (STORY + "[remove somebody who has an unsent edit]",),
        "leak: the new folder key of a removal is the old one under a new name",
    ),
    Mutant(
        "MR5", "open", "src/sezam/vault/revocation.py",
        '''# stateful test SM46
    try:
        return vault.rekey_after_revocation(user_id)''',
        '''# stateful test SM46
    try:
        return 0''',
        (STORY + "[remove somebody who has an unsent edit]",),
        "leak: a removal makes no new folder key, the removed member opens what is there",
    ),
    Mutant(
        "MR6", "branch", "server/app/routers/sync.py",
        "cur, user_id, old_key_epoch, now_ms, new_keypair, bytes.fromhex(rotation.argon2_salt),",
        "cur, user_id, old_key_epoch, now_ms, bytes(row[0]), bytes.fromhex(rotation.argon2_salt),",
        (STORY + "[new password]",),
        "the server takes a new password and keeps the old login record: nobody signs in again",
    ),
    Mutant(
        "MR7", "branch", "server/app/routers/sync.py",
        "payload_bytes, obj.version, commit_seq, obj.is_deleted,",
        "payload_bytes, obj.version, commit_seq, 0,",
        (STORY + "[delete]",),
        "the server takes a deletion and goes on showing the item",
    ),
    # What the first review of the replay planted and it did not notice.
    Mutant(
        "MR8", "open", "src/sezam/vault/dek.py",
        """dek_to_wrap=old_raw_dek,
            wrapping_key=new_raw_dek,
            wrapping_key_id=ulid_to_bytes(new_dek_id),""",
        """dek_to_wrap=new_raw_dek,
            wrapping_key=old_raw_dek,
            wrapping_key_id=ulid_to_bytes(old_dek_id),""",
        (STORY + "[remove somebody who has an unsent edit]",),
        "leak: the archive holds the new folder key sealed under the old one, which the removed member has",
    ),
    Mutant(
        "MR9", "open", "src/sezam/vault/revocation.py",
        """        raise _rekey_not_sent(vault, user_id, exc) from exc
    return rekey_count""",
        """        if pending_states.rekey_batch(vault.db):
            pending_states.clear_rekey_batch(vault.db)
            pending_states.set_revocation_queue(vault.db, [])
            vault.db.execute("DELETE FROM outbox")
        raise _rekey_not_sent(vault, user_id, exc) from exc
    return rekey_count""",
        (STORY + "[remove somebody who has an unsent edit]",),
        "leak for ever: the new folder key of a removal gets no answer, and the device forgets to send it",
    ),
    Mutant(
        "MR10", "branch", KC,
        """        except ConnectionError:
            lost = True
        except (ServerError, KeyEpochStale) as exc:""",
        """        except ConnectionError:
            return
        except (ServerError, KeyEpochStale) as exc:""",
        (STORY + "[new password]",),
        "a new password whose request is lost counts as done: the device opens with one password, the server knows another",
    ),
    Mutant(
        "MR11", "open", "src/sezam/vault/revocation.py",
        """        raise _rekey_not_sent(vault, user_id, exc) from exc
    return rekey_count""",
        """        vault.db.execute("UPDATE entries SET is_deleted = 1 WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write')")
        raise _rekey_not_sent(vault, user_id, exc) from exc
    return rekey_count""",
        (STORY + "[remove somebody while an edit of one's own waits]",),
        "lost text: an interrupted removal deletes the items that wait to be sent",
    ),
    Mutant(
        "MR12", "open", "src/sezam/vault/revocation.py",
        """    result = dict(client.push())
    refused = finish_queued_into(vault, client, rekeyed, blocked, too_large) or refused
""",
        """    try:
        result = dict(client.push())
    except RuntimeError as exc:
        if "removed from the team" in str(exc):
            vault.db.execute("UPDATE entries SET is_deleted = 1 WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write')")
        raise
    refused = finish_queued_into(vault, client, rekeyed, blocked, too_large) or refused
""",
        (STORY + "[remove somebody who has an unsent edit]",),
        "lost text: the server refuses a removed member's push, and his program throws away what he typed",
    ),
    Mutant(
        "MR13", "open", "src/sezam/vault/sync_push.py",
        """                    sync_reask.note_conflict(self._db, obj["id"], conflict)  # R13 x2""",
        """                    sync_reask.note_conflict(self._db, obj["id"], conflict)  # R13 x2
                    outbox.drop_write(self._db, obj["id"])
                    self._db.execute("UPDATE entries SET version = 0 WHERE id = ?", (obj["id"],))""",
        (STORY + "[edit at the same time, sent before looking, keep mine]",),
        "lost text: an edit the server refuses leaves the outbox, and the next pull puts theirs over it",
    ),
    # The replay made blind again where it was: it has to notice that itself.
    Mutant(
        "MR14", "open", "tests/model/replay.py",
        'f"for good: {name}, {where(last)}"',
        'last.what',
        (STORY + "[invite, join, admit]",),
        "what a cut leaves behind for good counts as something that waits for the next synchronisation",
    ),
    Mutant(
        "MR15", "open", "tests/model/program.py",
        'if r["object_type"] in ("dek", "dek_archive")]',
        'if r["object_type"] in ("dek",)]',
        (PLANTED + "[LEAK: the old folder key opens the new one on the server]",),
        "nobody tries the keys in the archive on the server",
    ),
    Mutant(
        "MR16", "open", "tests/model/telling.py",
        "if found is None and (label[0] in NO_DEVICE or not self.program.can(*label)):",
        "if found is None:",
        (PLANTED + "[LOST: a removed person's program throws away what the server refuses]",),
        "a step the rules do not offer is left out in silence",
    ),
    Mutant(
        "MR17", "open", "tests/model/telling.py",
        "went_on = self._goes_on(number, states, d)",
        "went_on = states",
        (PLANTED + "[LOST: nobody can type while a removal waits to be sent]",),
        "after a cut the replay synchronises before the person types on, which nobody told him to do",
    ),
    # What the second review planted: each was excused by an entry of the list
    # for another story, or never asked.
    Mutant(
        "MR18", "open", KC,
        """        except ConnectionError:
            lost = True
        except (ServerError, KeyEpochStale) as exc:""",
        """        except ConnectionError:
            lost = True
            if new.bundle is not None:
                client._advance_commit_anchor(2 ** 40, "00" * 16)
        except (ServerError, KeyEpochStale) as exc:""",
        (STORY + "[new keys]",),
        "new keys whose reply is lost: the device says for ever that the server lost data and synchronises no more",
    ),
    Mutant(
        "MR19", "open", "src/sezam/vault/revocation.py",
        """        lost = finish_lost_key_rekeys(vault, client)  # else the queue's""",
        """        for typed, version in (pending_states.rekey_batch(vault.db).get("rekeyed_versions") or {}).items():
            vault.db.execute("UPDATE entries SET is_deleted = 1 WHERE id = ? AND version != ?", (typed, version))
        lost = finish_lost_key_rekeys(vault, client)  # else the queue's""",
        (STORY + "[tiny; mistake=sealed when typed; the harm]",),
        "lost text: what the admin types while an interrupted removal waits goes away when the removal goes out",
    ),
    Mutant(
        "MR20", "open", "src/sezam/vault/sync_apply.py",
        "                    outbox.drop_write(self._db, obj_id)\n"
        '                if decision == "conflict":  # one',
        "                    outbox.drop_write(self._db, obj_id)\n"
        "                    if not teamlog.is_admin(self.team_state(), self._user_id):\n"
        '                        self._advance_commit_anchor(2 ** 40, "own")\n'
        '                if decision == "conflict":  # one',
        ("tests/model/replay.py::test_the_program_follows_the_rules[edit again before the answer to the first one is there]",),
        "a member's edit whose reply was lost comes back with a pull, and his device sends nothing any more",
    ),
    Mutant(
        "MR21", "open", KC,
        "keypair=generate_keypair() if rotate_identity else None,",
        "keypair=None,",
        (STORY + "[new keys]",),
        "leak: 'new keys' answers that it is done and leaves the old ones, which somebody else may have",
    ),
    # ── Step 3.1: a change of the password, the keys or the shares is on the
    # server, or did not happen (docs/ROOT_CAUSE_PLAN.md) ──
    Mutant(
        "KC1", "open", RULES,
        '    let signer_ok = signer_id == target_id\n        || is_admin',
        '    let signer_ok = is_admin',
        CORE_VECTORS, "SPEC Q8: a person's new keys wait for the admin again",
        py=("tests/test_core_team_log.py::test_every_vector_with_libsodium_checking_the_signatures",),
        web=("tests/test_team_log_web.py::test_web_team_log_matches_the_vectors",),
    ),
    Mutant(
        "KC2", "open", SERVER,
        '    if not core.may_hold_key(state, target_id, dek_id):\n        return "team log gives this account no access to the key"\n    granted',
        '    if user_id != target_id and not core.may_hold_key(state, target_id, dek_id):\n        return "team log gives this account no access to the key"\n    granted',
        (KCV + "test_a_member_seals_only_to_himself_and_only_what_he_holds",),
        "an account seals itself a team key the log does not let it hold",
    ),
    Mutant(
        "KC3", "open", "server/app/routers/sync.py",
        'and (existing is None or (existing[2], existing[6]) == (user_id, user_id))',
        'and True',
        (KCV + "test_a_member_does_not_replace_the_admins_envelope",),
        "a member writes over the envelope the admin sealed for him",
    ),
    Mutant(
        "KC4", "open", "server/app/routers/sync.py",
        'missing_dek_ids = server_dek_ids - requested_dek_ids - named\n',
        'missing_dek_ids = server_dek_ids - requested_dek_ids - (named or server_dek_ids)\n',
        (KCV + "test_a_named_key_that_does_not_open_stops_no_change",),
        "a change that misses a key made elsewhere meanwhile is taken: that key stays under the old password unseen",
    ),
    Mutant(
        "KC5", "revert", "server/app/routers/sync.py",
        'missing_dek_ids = server_dek_ids - requested_dek_ids - named\n',
        'missing_dek_ids = server_dek_ids - requested_dek_ids\n',
        (KCV + "test_a_named_key_that_does_not_open_stops_no_change",),
        "SPEC G4: one own key that does not open stops every change of the password",
    ),
    Mutant(
        "KC6", "open", "server/app/routers/recovery.py",
        '    proven = same_key and (with_new_password or (',
        '    proven = (same_key or with_new_password) and (with_new_password or (',
        (KCV + "test_a_planted_recovery_key_does_not_vouch_for_a_new_password",),
        "a thief of the signing key sets a new password with a recovery key of his own",
    ),
    Mutant(
        "KC7", "open", "server/app/routers/recovery.py",
        '    if req.key_epoch != account_epoch:\n        raise HTTPException(\n            status_code=status.HTTP_409_CONFLICT,\n            detail=(\n                f"The wrapped key',
        '    if False:\n        raise HTTPException(\n            status_code=status.HTTP_409_CONFLICT,\n            detail=(\n                f"The wrapped key',
        ("tests/test_org_recovery_blob_epoch_3b.py",),
        "the blob of an older key is stored as the current one",
    ),
    Mutant(
        "KC8", "open", "server/app/routers/sync.py",
        'with_new_password=req.key_epoch > server_key_epoch,',
        'with_new_password=req.key_rotation is not None,',
        (KCV + "test_a_login_record_sent_again_does_not_vouch_for_other_shares",),
        "lockout: a thief of the signing key alone makes the printed shares worthless",
    ),
    Mutant(
        "KC9", "revert", KC,
        '        except (ServerError, KeyEpochStale) as exc:\n            if not lost:\n                raise\n',
        '        except (ServerError, KeyEpochStale) as exc:\n            if exc:\n                raise\n',
        (KCR + "test_a_reset_sent_again_after_a_lost_answer_is_not_said_to_be_refused",),
        "after a lost answer a refusal of the second try says that nothing was changed, though it was",
    ),
    Mutant(
        "KC10", "open", KC,
        '        if has:\n            return\n        if refused is not None',
        '        if has or refused is not None:\n            return\n        if refused is not None',
        (KCT + "test_another_devices_change_that_came_first_is_not_taken_for_this_one",),
        "another device's change counts as this one's: the device takes a password the server does not have",
    ),
    Mutant(
        "KC11", "revert", KC,
        '        has = _has(client, new)\n',
        '        has = None\n',
        (KCT + "test_only_the_reply_was_lost_the_change_is_finished_here",),
        "after a lost answer nobody asks the server which password it has",
    ),
    Mutant(
        "KC12", "open", KC,
        '    return str(meta.get("argon2_salt") or "").lower() == new.salt.hex()\n',
        '    return bool(meta.get("argon2_salt"))\n',
        (KCT + "test_not_taken_by_the_server_nothing_changed",),
        "lockout: a change the server never got is taken over here",
    ),
    Mutant(
        "KC13", "open", KC,
        '    except NO_ANSWER as exc:\n        raise Offline() from exc\n',
        '    except NO_ANSWER as exc:\n        raise NotConfirmed() from exc\n',
        (KCT + "test_not_taken_by_the_server_nothing_changed",),
        "offline the user is not told that nothing changed",
    ),
    Mutant(
        "KC14", "open", KC,
        '                if exc.code not in _MOVED_ON or attempt == tries:\n                    raise NotChanged(reason(exc)) from exc\n',
        '                if exc.code not in _MOVED_ON or attempt == tries:\n                    break\n',
        (KCT + "test_not_taken_by_the_server_nothing_changed",),
        "lockout: a change the server refused is taken over here",
    ),
    Mutant(
        "KC15", "revert", KC,
        '    pending_states.refuse_old_change(client._db)\n',
        '',
        ("tests/test_old_key_change_left.py",),
        "a change on top of one an older version left half done",
    ),
    Mutant(
        "KC16", "open", KC,
        '    proof = vault.current_auth_proof(password)  # ValueError: the wrong password, before anything goes out\n',
        '    proof = vault.current_auth_proof(password) if password == new_password else bytearray(32)\n',
        ("tests/test_key_material_needs_password.py", "tests/test_vault.py"),
        "the password is changed without the one before it",
    ),
    Mutant(
        "KC17", "open", KC,
        '            if dek_id in foreign:\n                continue\n            try:\n                raw = bytearray',
        '            if True:\n                continue\n            try:\n                raw = bytearray',
        (KCT + "test_an_own_key_that_does_not_open_is_named_and_stops_nothing",),
        "SPEC G4: a key that does not open is not named, and the server refuses every change",
    ),
    Mutant(
        "KC81", "revert", "src/sezam/vault/sync_apply.py",
        '                or not self._dek_mgr.can_unwrap(obj_id, bytes(existing["encrypted_dek"]), existing["version"])\n',
        "",
        (KCKEEP + "test_a_key_the_server_still_opens_goes_with_the_change",),
        "the server's copy of an own key, which opens, does not take the place of the one here, which does not: "
        "after a password change nothing opens the folder",
    ),
    Mutant(
        "KC82", "revert", KC,
        "                raw = bytearray(vault.dek_mgr.unlock_dek(dek_id))  # kept here (key_store.py)\n",
        '                raise CryptoError("not here")\n',
        (KCKEEP + "test_a_key_only_this_device_keeps_open_goes_with_the_change",),
        "a folder this device still shows is lost with the password change",
    ),
    Mutant(
        "KC83", "revert", "src/sezam/vault/sync_own_keys.py",
        "if any(level == recipient[2] and opens(blob, recipient_pk) for level, blob in envelopes):",
        "if any(opens(blob, recipient_pk) for level, blob in envelopes):",
        (KCKEEP + "test_a_right_raised_while_the_member_changed_his_keys_reaches_him",),
        "SPEC G3: an envelope of a lower right counts, and the member has none he can use",
    ),
    Mutant(
        "KC84", "open", KC,
        "        if refused is not None and has is False:\n",
        "        if refused is not None and not has:\n",
        (KCR + "test_a_reset_taken_and_the_network_gone",),
        "a refused second try says that nothing was changed, though nobody could say what became of the first",
    ),
    Mutant(
        "KC85", "revert", KC,
        '            raise NotConfirmed(\n                f"The server has the change;',
        '            raise RuntimeError(\n                f"The server has the change;',
        (KCT + "test_cli_taken_by_the_server_and_not_by_this_device_is_no_nothing_changed",),
        "'Nothing was changed' although the server has the new password: the user throws it away",
    ),
    Mutant(
        "KC98", "revert", KCO,
        '        holds = _server_holds(client, blob["wrapped_kek"]) if lost else False\n',
        '        holds = _server_holds(client, blob["wrapped_kek"]) if refused is None else False\n',
        (KCR + "test_a_setup_taken_is_never_said_to_have_changed_nothing",),
        "lockout: the new shares are on the server, the user hears that nothing was changed and keeps the void ones",
    ),
    Mutant(
        "KC99", "open", KCO,
        "        if refused is None or holds is None:\n",
        "        if refused is None:\n",
        (KCR + "test_a_setup_taken_is_never_said_to_have_changed_nothing",),
        "a refused second try says that nothing was changed, though nobody could say what became of the first",
    ),
    Mutant(
        "KC18", "open", KC,
        '        if dek_id in foreign and teamlog.may_hold_key(team, me, dek_id):\n            seal(',
        '        if False:\n            seal(',
        (KCT + "test_a_members_new_keys_wait_for_no_admin",),
        "SPEC Q8: his own device seals nothing to the member's new keys",
    ),
    Mutant(
        "KC19", "open", KC,
        '            if admin:  # nobody else could open the folder after this\n',
        '            if False:\n',
        (KCT + "test_an_admin_who_cannot_open_a_team_folder_keeps_his_keys",),
        "lockout: an admin who cannot open a folder changes his keys, and nobody opens it again",
    ),
    Mutant(
        "KC20", "revert", KC,
        '                if named:\n                    absent |= named\n                    continue\n',
        '',
        (KCT + "test_an_account_the_server_lets_hold_nothing_stops_no_change[unknown]",),
        "one account the restored server does not know stops every change of the keys",
    ),
    Mutant(
        "KC21", "revert", KC,
        ' or code == REVOKED_ENVELOPE:',
        ':',
        (KCT + "test_an_account_the_server_lets_hold_nothing_stops_no_change[removed]",),
        "a member removed elsewhere stops every change of the keys",
    ),
    Mutant(
        "KC22", "revert", KCS,
        '            for payload, envelope_id in waiting:\n',
        '            for payload, envelope_id in ():\n',
        ("tests/test_r18_deep_reseed_pending_rotation.py::test_an_envelope_that_waits_goes_out_under_the_newest_keys",),
        "an envelope that waits for its member goes out under the keys before the change",
    ),
    Mutant(
        "KC23", "open", KCS,
        '            vault.adopt_account_kek(kek, salt, params, key_epoch=key_epoch, before_commit=bind, way_back=way_back)\n',
        '            bind()\n            vault.adopt_account_kek(kek, salt, params, key_epoch=key_epoch, way_back=way_back)\n',
        (KCT + "test_killed_at_any_statement_one_password_opens_it",),
        "lockout: the takeover is two transactions, and a cut between them leaves half",
    ),
    Mutant(
        "KC24", "open", KCS,
        '            if resync is None:\n                raise key_change.ServerWentBack() from exc\n',
        '            resync = resync or {"confirmed": True}\n',
        (KCL + "test_without_consent_nothing_is_taken_and_nothing_sent",),
        "the server's older state is taken without the user's word",
    ),
    Mutant(
        "KC25", "revert", KCS,
        'key_epoch=key_epoch, before_commit=still_ahead)',
        'key_epoch=key_epoch)',
        (KCL + "test_cut_at_every_request_one_password_opens_it",),
        "a cut in the resend leaves a device whose keys the server does not know and that no longer asks for the password",
    ),
    Mutant(
        "KC26", "revert", KCS,
        '                if self._linked_to is not None:  # what this device wrote since with the keys put back\n                    ring = (*ring, self._linked_to.signing_pk)\n',
        '',
        (KCL + "test_cut_at_every_request_one_password_opens_it",),
        "after a cut in the resend no full resync ever gets through: the device's own records do not verify",
    ),
    Mutant(
        "KC27", "revert", KCS,
        '        published = (same_keys and account_keypair.confirmed_genesis is not None\n',
        '        published = (False and account_keypair.confirmed_genesis is not None\n',
        ("tests/test_account_anchor_bundle.py",),
        "an anchor published with the answer lost never reaches this device",
    ),
    Mutant(
        "KC28", "open", KCO,
        '            except key_change.ServerWentBack:\n                if not take_server_state:\n                    raise\n',
        '            except key_change.ServerWentBack:\n',
        (KCR + "test_cli_asks_before_it_takes_a_server_that_went_back",),
        "a reset with shares takes the server's older state without asking",
    ),
    Mutant(
        "KC29", "revert", KCO,
        '            client.adopt_rotated_key_material(vault, new_password)\n            return\n',
        '            raise RuntimeError()\n',
        (KCR + "test_a_reset_taken_and_the_network_gone", KCR + "test_a_reset_killed_at_any_statement"),
        "lockout: after a reset whose answer was lost neither a second try nor the shares help",
    ),
    Mutant(
        "KC30", "open", KCO,
        "        if holds:\n            return\n",
        "        if lost:\n            return\n",
        (KCR + "test_a_setup_the_server_did_not_take_keeps_the_shares_printed_before",),
        "shares the server never got are printed as working",
    ),
    Mutant(
        "KC31", "revert", KCO,
        '        vault.keep_org_recovery(new)\n        try:\n',
        '        try:\n',
        (KCR + "test_the_setup_is_one_request_with_its_log_records", KCR + "test_a_reset_reaches_every_device_and_the_shares_go_on_working"),
        "the shares on the paper do not open this device",
    ),
    Mutant(
        "KC32", "revert", "src/sezam/cli.py",
        '        click.echo(f"Recovery failed: {e} The shares keep working.", err=True)\n        _session_by_shares(vault, parsed_shares)\n',
        '        click.echo(f"Recovery failed: {e} The shares keep working.", err=True)\n',
        (KCR + "test_cli_offline_the_shares_open_this_device",),
        "with the password forgotten and no server the shares open nothing",
    ),
    Mutant(
        "KC33", "revert", KCO,
        '            client._found_team_log_alone()\n            client.push()\n',
        '            pass\n',
        (KCR + "test_a_reset_after_the_server_went_back",),
        "lockout: a lone admin whose server lost the recovery key cannot reset with his shares",
    ),
    Mutant(
        "KC34", "open", KCS,
        '        pending_states.refuse_old_change(self._db)\n',
        '',
        ("tests/test_old_key_change_left.py",),
        "a sync over a change an older version left half done",
    ),
    Mutant(
        "KC35", "revert", KC,
        '        elif error == "envelope references unknown DEK":\n            left_out.add(obj["parent_ref"])\n',
        '',
        (KCL + "test_nor_does_the_folder_key_of_somebody_else",),
        "one folder newer than the backup stops every change of a member's keys",
    ),
    Mutant(
        "KC36", "revert", KCS,
        '                absent=key_change.folder_keys_not_sealed(vault, sender.team_state()),\n',
        '',
        (KCL + "test_a_folder_that_waits_for_its_next_key_stops_nothing",),
        "lockout: the keys wait for a folder's next key, which the server takes only with those keys",
    ),
    Mutant(
        "KC37", "revert", "src/sezam/vault/sync_resync.py",
        '        if self._resynced is not None:  # the takeover of the keys this one asked for did it\n',
        '        if False:\n',
        (KCL + "test_the_copy_the_command_names_holds_what_was_never_sent",),
        "the copy the command names is one from after the unsent changes were gone",
    ),
    Mutant(
        "KC38", "revert", KCS,
        '        """Perform challenge-response auth, get JWT."""\n        self._resynced = None\n',
        '        """Perform challenge-response auth, get JWT."""\n',
        (KCL + "test_a_full_resync_asked_for_later_is_one_of_its_own",),
        "a full resync asked for later does nothing and names an old copy",
    ),
    Mutant(
        "KC39", "revert", "src/sezam/cli.py",
        '            except KeyEpochStale:\n                # The full resync itself asks',
        '            except ZeroDivisionError:\n                # The full resync itself asks',
        (KCL + "test_the_copy_the_command_names_holds_what_was_never_sent",),
        "'sezam pull --full-resync', the way every message names, fails where the server lost the account's keys",
    ),
    Mutant(
        "KC40", "revert", KCS,
        '        remember()\n        with key_change.online():\n',
        '        with key_change.online():\n',
        (KCL + "test_cut_at_every_request_one_password_opens_it",),
        "after a cut the device takes the server's older keys for the newer ones, which its anchor refuses for good",
    ),
    Mutant(
        "KC41", "revert", KCS,
        '                remember()  # under the KEK the vault has now\n',
        '',
        (KCL + "test_cut_at_every_request_one_password_opens_it",),
        "the same after a cut in the middle of the full resync",
    ),
    Mutant(
        "KC42", "revert", KC,
        '                if exc.code != IDENTITY_KEY_RETIRED:\n                    raise\n',
        '                raise\n',
        ("tests/test_review10_readmit.py::test_a_member_who_lost_the_rotated_device_is_readmitted",),
        "a member whose keys the log retired cannot make new ones: no way back for him",
    ),
    Mutant(
        "KC43", "open", "src/sezam/vault/sync_resync.py",
        '            and server_versions[obj["id"]] >= own_wraps.get(obj["id"], (b"", 0))[1]\n',
        '',
        ("tests/test_sync_state_machine.py::test_sync_state_machine_saved_program"
         "[SecondAdminMachine-r13-d26-sa-reseed-behind-the-log]",),
        "a server that sends an old copy of a key after a password change takes the wrap that opens",
    ),
    Mutant(
        "KC44", "revert", KCJ,
        '        const has = unsure ? await taken() : false;\n',
        '        const has = false;\n',
        (KCP + "test_a_lost_reply_is_found_out_by_the_salt",),
        "the page does not ask what became of a try without an answer: the server has the new password, the "
        "page the old one",
    ),
    Mutant(
        "KC45", "branch", KCJ,
        '        if (!refused || has === null) continue;\n',
        '        if (!refused) continue;\n',
        (KCP + "test_a_refusal_after_an_unanswered_try_is_no_answer",),
        "after a try nobody answered, the next one's refusal says that nothing was changed, though it was",
    ),
    Mutant(
        "KC46", "revert", KCJ,
        '        if (failed.status !== 401) throw failed;\n',
        '        throw failed;\n',
        (KCP + "test_what_moved_on_meanwhile_is_taken_into_the_change[token]",),
        "a token that ran out while the person typed refuses the password change",
    ),
    Mutant(
        "KC47", "revert", KCJ,
        "const KEY_CHANGE_MOVED_ON = ['atomic_batch_conflict', 'key_change_misses_deks', 'team_log_head_moved'];\n",
        "const KEY_CHANGE_MOVED_ON = ['atomic_batch_conflict'];\n",
        (KCP + "test_what_moved_on_meanwhile_is_taken_into_the_change",),
        "a key made on another device meanwhile, or a moved log, refuses the page's change instead of a new "
        "pull",
    ),
    Mutant(
        "KC48", "open", KCJ,
        "    throw Object.assign(new Error(t(unsure ? 'key_change.not_confirmed' : 'key_change.offline')), { notConfirmed: unsure });\n",
        "    throw new Error(t('key_change.offline'));\n",
        (KCP + "test_no_answer_at_all_is_said_and_the_next_sync_asks",),
        "the page says that nothing was changed when it does not know",
    ),
    Mutant(
        "KC49", "open", KCJ,
        '        else if (own) unopened.push(obj.id);\n',
        "",
        (KCP + "test_a_key_that_does_not_open_does_not_stop_the_change",),
        "one own key that opens under no known password refuses every password change and every recovery, for "
        "good",
    ),
    Mutant(
        "KC50", "open", KCJ,
        '            const { put, from } = await webRecordsSealedAgain(kek, kdf, _sodium);\n',
        '            const { put, from } = { put: [], from: [] };\n',
        ("tests/test_r13_web_key_store_own_password_change.py",),
        "the kept keys stay under the old password (it opens them; a key the server lost is lost with it)",
    ),
    Mutant(
        "KC51", "open", KCJ,
        "    await again(webDirtyStateRecordId(), 'encrypted_dirty_state', webDirtyStateAAD(), { kdf }, async plain =>\n"
        '        new TextEncoder().encode(JSON.stringify(await underKek(JSON.parse(new TextDecoder().decode(plain))))));\n',
        "",
        (KCPS + "test_unsent_work_of_this_browser_survives_a_forgotten_password",),
        "what this browser had not sent stays under the forgotten password: lost",
    ),
    Mutant(
        "KC52", "open", KCJ,
        "        if (value.object_type === 'dek') {\n"
        '            return await rewrappedDek(',
        "        if (value.object_type === '') {\n"
        '            return await rewrappedDek(',
        (KCPS + "test_unsent_work_of_this_browser_survives_a_forgotten_password",),
        "a folder made offline goes out after the recovery with its key under the forgotten password: nobody "
        "opens it",
    ),
    Mutant(
        "KC53", "open", KCJ,
        '    if (session !== state.sessionSerial) throw signInAgain();  // locked meanwhile\n',
        "",
        (KCP + "test_a_change_never_touches_the_next_session_of_the_page",),
        "a change whose answer comes after a lock seals the next session's records under its own KEK",
    ),
    Mutant(
        "KC54", "open", KCJ,
        "        if (session === state.sessionSerial) endSessionWithMessage('key_change.sign_in_again');\n"
        '        throw signInAgain();\n'
        '    }\n'
        '    announce',
        '        throw signInAgain();\n'
        '    }\n'
        '    announce',
        (KCP + "test_the_session_ends_during_the_change[nothing can be stored]",),
        "a page that could not store the new password goes on under the old KEK and queues writes with it",
    ),
    Mutant(
        "KC55", "open", KCJ,
        '                return { org_recovery: blob, records: webOrgRecoveryRecords(blob, _sodium) };\n',
        '                return {};\n',
        (KCPS + "test_the_same_shares_work_after_every_recovery",),
        "the shares that set the new password open the KEK before it: a second recovery is locked out",
    ),
    Mutant(
        "KC56", "branch", KCJ,
        '                return { org_recovery: blob, records: webOrgRecoveryRecords(blob, _sodium) };\n',
        '                return { org_recovery: blob };\n',
        ("tests/test_review11_web_recovery_wrap_epoch.py",),
        "the log keeps the shares' wrap of the forgotten KEK: a server restored from a backup serves them "
        "that one",
    ),
    Mutant(
        "KC57", "revert", KCJ,
        '            !state.isAdmin ? null : (newKek, epoch) => {\n',
        '            (newKek, epoch) => {\n',
        (KCPS + "test_who_is_no_admin_any_more_still_gets_in_with_the_shares",),
        "who gave the admin role away cannot get in with the shares he holds: his new password is refused "
        "with them",
    ),
    Mutant(
        "KC58", "open", KCJ,
        '            return (await apiFetch(path)).wrapped_kek === blob.wrapped_kek;\n',
        '            await apiFetch(path);\n'
        '            return false;\n',
        (KCPS + "test_a_lost_reply_of_the_setup_is_found_out",),
        "after a lost reply the page throws away the shares the server took: the ones before are void too",
    ),
    Mutant(
        "KC59", "revert", KCJ,
        "            await idbKeysRequest('readwrite', store => store.delete(`pending_kek_rotation:${username}`));\n",
        "",
        (KCPS + "test_a_change_an_older_page_left_half_done",),
        "the journal of an older page stays in the browser for good, with its copy of the new KEK",
    ),
    Mutant(
        "KC60", "open", "server/app/routers/sync.py",
        '                    if _not_a_personal_dek(obj, kept):\n',
        '                    if _not_a_personal_dek(obj):\n',
        (KCV + "test_a_former_admin_seals_the_folder_keys_he_made_again",),
        "who gave the admin role away can never change his password again, nor set one with the printed "
        "shares",
    ),
    Mutant(
        "KC61", "open", "server/app/routers/sync.py",
        "kept = existing[5] if (\n"
        "                        admin_code is None and not obj.is_deleted and existing and existing[2] == user_id\n"
        "                    ) else None\n",
        'kept = obj.parent_ref\n',
        (KCV + "test_a_former_admin_seals_the_folder_keys_he_made_again",),
        "a member's own key names any folder, in any push",
    ),
    Mutant(
        "KC87", "revert", KC,
        '                             for obj in pending_states.held_for_their_signer(db).values()):\n',
        '                             for obj in ()):\n',
        (KCKEEP + 'test_the_admins_new_keys_wait_for_a_folder_key_that_waits_to_be_confirmed',),
        "the only admin's new keys leave a folder key behind that waits to be confirmed",
    ),
    Mutant(
        "KC88", "branch", KC,
        '            if admin and any(dek_id in (obj.get("id"), obj.get("parent_ref"))\n                             for obj in pending_states.held_for_their_signer(db).values()):\n',
        '            if admin:\n',
        (KCKEEP + 'test_a_folder_the_server_has_nothing_of_stops_no_new_keys',),
        'an admin can never change his own keys again once the server lost a folder the log names',
    ),
    Mutant(
        "KC89", "revert", KC,
        '                    "confirm the new keys it asks about (\'sezam status\' says what it waits for), then change yours")\n            unopened.append(name)\n',
        '                    "confirm the new keys it asks about (\'sezam status\' says what it waits for), then change yours")\n',
        (KCKEEP + 'test_a_members_new_keys_name_the_folder_that_waits_to_be_confirmed',),
        'a folder whose key waits is left behind without a word',
    ),
    Mutant(
        "KC86", "revert", "server/app/routers/sync.py",
        'admin_code is None and not obj.is_deleted and existing and',
        'not obj.is_deleted and existing and',
        ("tests/test_review11_lone_admin_without_log.py",),
        "the admin of an organisation without a log is told that only the password works, not that the log is missing",
    ),
    Mutant(
        "KC79", "open", KCJ,
        "    if ((state.outboxOps || []).length) throw new Error(t('team.publish_unsent'));\n",
        "    if ((state.outboxOps || []).length || Object.keys(state.outbox || {}).length) {\n"
        "        throw new Error(t('team.publish_unsent'));\n"
        "    }\n",
        (KCP + "test_what_this_browser_could_not_send_does_not_stop_the_change",),
        "an edit that waits, or a conflict nobody decided yet, refuses every password change on the page",
    ),
    Mutant(
        "KC80", "revert", KCJ,
        "            state.outboxLoaded = false;  // read again, as sealed above\n",
        "",
        (KCP + "test_what_this_browser_could_not_send_does_not_stop_the_change",),
        "a folder made offline goes out after the change with its key under the password before: nobody opens it",
    ),
    # The phone's half.
    Mutant(
        "KC62", "open", KCDS,
        "        await _sync(); // what the server has now, and what waits here goes out\n",
        "",
        (KCD + "test_what_moved_on_meanwhile_is_taken_into_the_change",),
        "a key made on another device refuses the phone's password change every time",
    ),
    Mutant(
        "KC63", "open", KCDS,
        "            ? await _servesSalt(username, keyRotation['argon2_salt'] as String)\n",
        "            ? false\n",
        (KCD + "test_an_answer_that_does_not_come_is_asked_for",),
        "the phone does not ask what became of a try without an answer: the server has the new password, the phone "
        "says that nothing was changed",
    ),
    Mutant(
        "KC64", "open", KCDS,
        "          if (last) throw const KeyChangeNotConfirmed();\n",
        "          if (last) rethrow;\n",
        (KCD + "test_no_answer_at_all_is_said_and_the_next_sync_asks",),
        "the phone says that nothing was changed when it does not know",
    ),
    Mutant(
        "KC65", "open", KCDS,
        "      (e.statusCode == 401 ||\n"
        "          const {\n"
        "            'atomic_batch_conflict',\n",
        "      (const {\n"
        "            'atomic_batch_conflict',\n",
        (KCD + "test_what_moved_on_meanwhile_is_taken_into_the_change",),
        "a token that ran out while the person typed refuses the phone's password change",
    ),
    Mutant(
        "KC66", "open", KCDS,
        "            'key_change_misses_deks',\n",
        "",
        (KCD + "test_what_moved_on_meanwhile_is_taken_into_the_change",),
        "a key made on another device between the phone's pull and its request refuses the change",
    ),
    Mutant(
        "KC67", "open", KCDS,
        "          'unopened_deks': unopened,\n",
        "",
        (KCD + "test_a_key_no_password_opens_stops_nothing",),
        "one own key that opens under no password refuses every password change on the phone, for good",
    ),
    Mutant(
        "KC68", "revert", KCDA,
        "    final kek = Uint8List.fromList(unlockedKek);\n"
        "    final keys = Uint8List.fromList([...signingSk, ...encryptionSk]);\n",
        "    final kek = unlockedKek;\n"
        "    final keys = Uint8List.fromList([...signingSk, ...encryptionSk]);\n",
        (KCD + "test_the_phones_rules_of_a_key_change",),
        "a phone that locks itself during the change goes on with a wiped KEK: no own key opens, all are named as "
        "left behind and stay under a password the server no longer takes",
    ),
    Mutant(
        "KC69", "revert", KCDA,
        "      if ((recoveredUserObjectId != null &&\n"
        "              (await _sync.unreadableOwnDeks(kek, userObjectId)).isNotEmpty) ||\n",
        "      if ((await _sync.unreadableOwnDeks(kek, userObjectId)).isNotEmpty ||\n",
        (KCD + "test_a_key_no_password_opens_stops_nothing",),
        "one own key that opens under no password keeps the phone shut offline: it asks for a previous password "
        "that no one has",
    ),
    Mutant(
        "KC70", "revert", "mobile/lib/services/vault_service.dart",
        "        // and the rest opens. It kept the whole vault shut (SPEC G4).\n",
        "        if (row['owner_id'] == _userId) rethrow;\n",
        (KCD + "test_a_key_no_password_opens_stops_nothing",),
        "one own key that opens under no password keeps the whole vault shut",
    ),
    Mutant(
        "KC71", "open", KCDA,
        "          recovery['configured'] == true && recovery['created_by'] == userId;\n",
        "          false;\n",
        (KCD + "test_an_account_with_printed_shares_is_told_to_print_them_again",),
        "nobody hears that the printed shares belong to the password before",
    ),
    Mutant(
        "KC72", "revert", KCDK,
        "    final dek = _rawDek(row, oldKek, crypto, isEnvelope);\n"
        "    if (dek == null) continue;\n"
        "    try {\n"
        "      final version = row['version'] as int? ?? 1;\n",
        "    final dek = _rawDek(row, oldKek, crypto, isEnvelope)!;\n"
        "    try {\n"
        "      final version = row['version'] as int? ?? 1;\n",
        (KCD + "test_the_phones_rules_of_a_key_change",),
        "an own key that neither password opens keeps the phone on the password before, for good",
    ),
    Mutant(
        "KC73", "open", KCDK,
        "    if (!_isOwnDek(row, userId) || row['queued'] == 1) continue;\n",
        "    if (!_isOwnDek(row, userId)) continue;\n",
        (KCD + "test_the_phones_rules_of_a_key_change",),
        "the change makes a key the server never had, at a version it refuses: no password change until it is sent",
    ),
    Mutant(
        "KC74", "revert", KCDA,
        "    final currentKek = Uint8List.fromList(unlocked);\n",
        "    final currentKek = unlocked;\n",
        (KCD + "test_the_phones_rules_of_a_key_change",),
        "a lock during a .sezam-key import wipes the KEK the keys move from: none moves, the import then drops it",
    ),
    Mutant(
        "KC75", "open", KCDA,
        "    final genesis = named ?? await readConfirmedTeamGenesis(userId);\n",
        "    const String? genesis = null;\n",
        (KCD + "test_a_change_keeps_the_team_the_keys_name",),
        "a new password drops what the account's keys say of the team: a new device trusts whatever the server shows",
    ),
    Mutant(
        "KC76", "open", KCDA,
        "    if (await _crypto.passwordReopensPreAnchor(newPassword, known)) return null;\n",
        "",
        (KCD + "test_a_change_keeps_the_team_the_keys_name",),
        "the password from before the anchor again: the server can hand a new device the keys without it",
    ),
    Mutant(
        "KC78", "open", KCDK,
        "          ownerId == userId ||\n"
        "          row['signer_id'] == userId);\n",
        "          ownerId == userId);\n",
        (KCD + "test_the_phones_rules_of_a_key_change",),
        "a server that calls an own key a colleague's keeps it under the password before the change",
    ),
    Mutant(
        "KC77", "open", KCDS,
        "        if (unsure && (!refused || taken == null)) {\n",
        "        if (unsure && !refused) {\n",
        (KCD + "test_no_answer_at_all_is_said_and_the_next_sync_asks",),
        "after a try nobody answered, the next one's refusal says on the phone that another device changed the "
        "password and nothing was changed here",
    ),
    # A lock and an unlock are no password change on another device.
    Mutant(
        "UL1", "revert", KCDS,
        "    if (adoptKeyEpoch &&\n"
        "        !await _holdsServerKeyMaterial(data['key_material_hash'])) {\n",
        "    if (adoptKeyEpoch) {\n",
        (KCD + "test_a_password_taken_over_is_not_asked_for_again",),
        "a phone that holds the server's keys asks for the password it was opened with, and sends nothing until then",
    ),
    Mutant(
        "UL2", "open", KCDS,
        "    if (adoptKeyEpoch &&\n"
        "        !await _holdsServerKeyMaterial(data['key_material_hash'])) {\n",
        "    if (serverKeyEpoch < 0) {\n",
        (KCD + "test_a_password_changed_elsewhere_stops_the_change_after_every_way",),
        "a phone takes the number of a password changed elsewhere without its keys, and goes on under the old one",
    ),
    Mutant(
        "UL3", "revert", KCDS,
        "      _toTell(await pull());\n"
        "      pushResult = await push();\n",
        "      rethrow;\n",
        (KCD + "test_a_password_taken_over_is_not_asked_for_again",),
        "a phone that took a password over and has something to send asks for that password again on every sync",
    ),
    Mutant(
        "UL4", "open", KCDA,
        "      if (e is SyncException && e.code == 'wrong_current_password') {\n",
        "      if (e is! Exception) {\n",
        (KCD + "test_another_password_at_the_same_number_stops_the_change",),
        "a phone whose server has another password says 'wrong password' to the right one, and names no way out",
    ),
    Mutant(
        "LK7", "revert", "src/sezam/cli.py",
        "        sp.unlink(missing_ok=True)\n",
        "        sp.unlink()\n",
        ("tests/test_ai_p4_mcp_serve_lock.py",),
        "'sezam lock' fails when a running mcp-serve deletes the overwritten marker first",
    ),
    Mutant(
        "LK8", "revert", "src/sezam/cli.py",
        "        content = sp.read_bytes()  # an overwritten marker is not text\n",
        "        content = sp.read_text(encoding=\"utf-8\").encode()\n",
        ("tests/test_ai_p4_mcp_serve_lock.py",),
        "a session marker overwritten by a lock stops the next command with an error",
    ),
    # ── Step 4.1: numbers are times (tests/model/RULES.md G6) ──
    Mutant(
        "NU1", "open", NUMBER,
        "    Ok(if n > HIGHEST { after(base)? } else { n })",
        "    Ok(n)",
        NUMBER_VECTORS, "a device gives a number the server does not take, and its change waits for ever",
        py=(NUV + "test_each_case",), web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU2", "open", NUMBER,
        "    n <= HIGHEST || last.checked_add(1) == Some(n)",
        "    n > 0 || last.checked_add(1) == Some(n)",
        NUMBER_VECTORS, "a row is pushed to the last number there is and nobody can change it any more",
        py=(NUV + "test_each_case", NUS + "test_a_row_is_never_numbered_to_where_nothing_follows"),
        web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU3", "branch", NUMBER,
        "    n <= HIGHEST || last.checked_add(1) == Some(n)",
        "    n <= HIGHEST",
        NUMBER_VECTORS, "a row somebody pushed to the highest number can never be changed again",
        py=(NUV + "test_each_case", NUS + "test_a_row_somebody_pushed_to_the_highest_number"),
        web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU4", "open", NUMBER,
        ".min(HIGHEST_TIME);",
        ".min(HIGHEST);",
        NUMBER_VECTORS, "an hour with a clock far ahead uses up the numbers: the next change is not newer any more",
        py=(NUV + "test_each_case", NUS + "test_a_clock_that_was_wrong_and_a_restore_block_nobody"),
        web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU5", "open", NUMBER,
        '        (Some(m), Some(s)) if s.number < m.number => "give",\n',
        "",
        NUMBER_VECTORS, "a server that was put back takes the newer password away from the device that has it",
        py=(NUV + "test_each_case",), web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU6", "open", NUMBER,
        '        _ if replaced => "give_keys",\n',
        "",
        NUMBER_VECTORS, "a device takes personal keys the team log names as replaced, and with them loses its place in the team",
        py=(NUV + "test_each_case",), web=(NUV + "test_the_page_gives_each_case",),
    ),
    Mutant(
        "NU7", "open", "server/app/routers/sync.py",
        "                if not _number_allowed(req.key_epoch, server_key_epoch):",
        "                if False:",
        (NUS + "test_a_login_record_is_never_numbered_to_where_nothing_follows",),
        "one request numbers a login record so high that the password can never be changed again",
    ),
    Mutant(
        "NU8", "open", "server/app/routers/sync.py",
        "                    if not _number_allowed(obj.version, existing[0]):",
        "                    if False:",
        (NUS + "test_a_row_is_never_numbered_to_where_nothing_follows",),
        "one change numbers a row so high that nobody can change it any more",
    ),
    Mutant(
        "NU10", "open", "server/app/routers/sync.py",
        "                    if not _number_allowed(obj.version, 0):",
        "                    if False:",
        (NUS + "test_a_row_is_never_numbered_to_where_nothing_follows",),
        "a new row starts at a number after which there is none",
    ),
    Mutant(
        "NU11", "open", "server/app/routers/sync.py",
        "            if len({obj.id for obj in objects}) != len(objects):",
        "            if len({obj.id for obj in req.objects}) != len(req.objects):",
        ("tests/test_a_request_names_an_id_once.py::test_one_id_twice_writes_nothing",),
        "one of two texts of an item is gone when the other lay in an uploaded part of the same request",
    ),
    Mutant(
        "NU12", "revert", "web/static/js/app.js",
        """    const items = Object.values(Object.fromEntries(webOutboxOps().filter(op => op.kind === 'item')
        .map(op => [op.objects[0].id, op.objects[0]])));
""",
        """    const items = webOutboxOps().filter(op => op.kind === 'item').map(op => op.objects[0]);
""",
        ("tests/test_a_request_names_an_id_once.py::test_the_page_sends_an_item_two_removals_left_once",),
        "an item two removals left in the page's queue makes the server refuse every sync of the page",
    ),
    Mutant(
        "NU13", "revert", "web/static/js/app.js",
        "[...activeObjects.filter(obj => !lostRefused.has(obj.id)), ...lostRefused.values()]",
        "[...activeObjects, ...lostRefused.values()]",
        (f"{INT9}::test_an_own_lost_copy_kept_apart_is_sealed_again_in_place_of_the_copy_taken",),
        "a removal names an item twice and is refused on every try: the member stays",
    ),
    # An edit keeps what this program has no name for (the phone's notes).
    Mutant(
        "UF1", "revert", "src/sezam/models.py",
        'fields=[EntryField.from_dict(f) for f in d["fields"]], others=_others(cls, d))',
        'fields=[EntryField.from_dict(f) for f in d["fields"]])',
        (UKT + "test_an_edit_on_the_desktop_keeps_the_notes_of_the_phone",
         UKT + "test_a_move_on_the_desktop_keeps_the_notes_of_the_phone"),
        "an edit or a move on the desktop deletes the notes typed on the phone",
    ),
    Mutant(
        "UF2", "revert", "src/sezam/vault/crud.py",
        "                f = {**same.others, **same.to_dict(), **f}\n",
        "                pass\n",
        (UKT + "test_an_edit_on_the_desktop_keeps_the_notes_of_the_phone",
         UKT + "test_a_removed_field_takes_what_belonged_to_it_along"),
        "an edit in the item window forgets that a field is a TOTP seed",
    ),
    Mutant(
        "UF3", "open", "src/sezam/models.py",
        "            \"sort_order\": self.sort_order,\n        }\n",
        "            \"sort_order\": self.sort_order,\n            **self.others,\n        }\n",
        (UKT + "test_what_the_desktop_does_not_know_is_not_read_out",),
        "a secret another program put into a field is shown, exported and given to the AI",
    ),
    Mutant(
        "UF4", "revert", "src/sezam/models.py",
        '            personal=d.get("personal") is True,\n            others=_others(cls, d),\n',
        '            personal=d.get("personal") is True,\n',
        (UKT + "test_a_folder_changed_on_the_desktop_keeps_what_it_does_not_know",),
        "a new name of a folder on the desktop deletes what another program noted with it",
    ),
    Mutant(
        "UF5", "revert", KCJ,
        "    const dataObj = { ...otherData, fields: fields || [] };\n",
        "    const dataObj = { fields: fields || [] };\n",
        (UKT + "test_the_page_keeps_what_its_form_does_not_show",),
        "an edit on the page deletes the notes typed on the phone",
    ),
    Mutant(
        "UF6", "revert", KCJ,
        "            payloadData: { ...(existingNode ? storedPayload(existingNode) : {}), name },\n",
        "            payloadData: { ...(isPersonalRoot ? { personal: true } : {}), name },\n",
        (UKT + "test_the_page_keeps_what_its_form_does_not_show",),
        "a new name of a folder on the page drops 'the AI may not read the secrets here'",
    ),
    Mutant(
        "UF7", "revert", KCJ,
        "                fields.push({ ...(at < 0 ? {} : heldFields.splice(at, 1)[0]), key, value, sensitive });\n",
        "                fields.push({ key, value, sensitive });\n",
        (UKT + "test_the_page_keeps_what_its_form_does_not_show",),
        "an edit on the page forgets that a field is a TOTP seed",
    ),
    Mutant(
        "UF8", "revert", KCJ,
        "    const { payload, payload_hash, parent_ref, write_policy } = taken || copy;\n",
        "    const { parent_ref, write_policy } = taken || copy, payload = '';\n"
        "    const payload_hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';\n",
        (UKT + "test_the_page_keeps_what_its_form_does_not_show",),
        "an item deleted on the page comes back from another device's trash without its content, its notes "
        "and AI settings among it (package 3.2: the delete carries the server's copy whole)",
    ),
    Mutant(
        "UF9", "revert", "mobile/lib/services/vault_service.dart",
        "    final (metaJson, dataJson) = await _openedHere(storedRow);\n",
        "    final metaJson = <String, dynamic>{if (existing.tier != null) 'tier': existing.tier};\n    final dataJson = <String, dynamic>{'fields': (await _openedHere(storedRow)).$2['fields']};\n",
        (UKT + "test_an_edit_on_the_phone_keeps_what_the_desktop_wrote",),
        "an edit on the phone deletes the item's AI settings and its time of creation",
    ),
    Mutant(
        "UF10", "revert", "mobile/lib/services/vault_service.dart",
        "        {...?_takeFirst(left, (f) => f['key'] == field.key), ...field.toJson()},\n",
        "        {...field.toJson()},\n",
        (UKT + "test_an_edit_on_the_phone_keeps_what_the_desktop_wrote",),
        "an edit on the phone forgets that a field is a TOTP seed",
    ),
    # Package 3.2, part C1: the key of unsent text is kept with it on the phone.
    Mutant(
        "KT1", "revert", "mobile/lib/services/database_service.dart",
        "      if (queued) await keepKeyOfText?.call(txn, objectType, payload);\n",
        "",
        (PHONE_KEY_STORE_RULES,),
        "a text typed on the phone is stored without its key: a pull that takes the key leaves it shut for good",
    ),
    Mutant(
        "KT3", "revert", "mobile/lib/services/vault_service.dart",
        "    await _keepKeysOfUnsent(load);\n",
        "",
        (PHONE_KEY_STORE_RULES,),
        "a text the phone stored while it locked itself stays without its key",
    ),
    Mutant(
        "KT5", "open", "mobile/lib/services/vault_service.dart",
        "    if (load.refused || (log != null && !load.trusted)) return;\n",
        "",
        (PHONE_RULES,),
        "a key kept while the team log is refused is kept without its record: it never again opens as the folder's key",
    ),
    # Package 3.2, part C2: only a pull ends what was typed on the phone, and only the sender
    # gives it number, key and signature.
    Mutant(
        "PQ32", "revert", "mobile/lib/services/database_service.dart",
        "      final theirs = questionCopy(rows.firstOrNull);\n      if (theirs == null) return false;\n      await _buildOn(txn, theirs);\n",
        "      final theirs = questionCopy(rows.firstOrNull);\n      await _buildOn(txn, theirs!);\n",
        (PHONE_RULES,),
        "web-p7 review 4 B3 (AH2): Keep builds on a server version whose hash is not here: HTTP 426 on every later push",
    ),
    Mutant(
        "US1", "revert", "mobile/lib/services/database_service.dart",
        '            "AND (object_type NOT IN (\'node\', \'entry\') "\n            \'OR (base_version = version AND base_hash = payload_hash))\',\n',
        "            '',\n",
        (UE + "test_the_server_went_back_after_it_took_mine",),
        "the server's answer ends what was typed: a server put back from a backup, or one that lied, has it and nobody sends it again",
    ),
    Mutant(
        "US2", "open", "mobile/lib/services/database_service.dart",
        "      if (ended > 0) await _dropWrite(txn, object['id'] as String);\n",
        "      await _dropWrite(txn, object['id'] as String);\n",
        (PHONE_PUSH_RULES,),
        "text lost: what was typed while the push was on its way counts as sent",
    ),
    Mutant(
        "US3", "open", "mobile/lib/services/database_service.dart",
        "  await holdQueuedBase(txn, asServerCopy(row));\n  await _dropQuestion",
        "  await _dropQuestion",
        (PHONE_RULES,),
        "the copy a change was made on stays behind its base: 'Use the server's version' and a delete take old bytes",
    ),
    Mutant(
        "US4", "branch", "mobile/lib/services/database_service.dart",
        "  await holdQueuedBase(txn, asServerCopy(row));\n  await _dropQuestion(txn, row['id']! as String);\n",
        "  await holdQueuedBase(txn, asServerCopy(row));\n",
        (PHONE_RULES,),
        "a change that was kept, or that builds on the pulled copy by itself, still has its question: it is never sent",
    ),
    Mutant(
        "US5", "open", "mobile/lib/services/queued_base.dart",
        "          held['version'] == row['base_version'] &&\n",
        "",
        (PHONE_RULES,),
        "a copy of another number counts as the one the change was made on",
    ),
    Mutant(
        "US6", "open", "mobile/lib/services/queued_base.dart",
        "          held['payload_hash'] == row['base_hash']\n",
        "          true\n",
        (PHONE_RULES,),
        "a copy with other bytes counts as the one the change was made on",
    ),
    Mutant(
        "US7", "open", "mobile/lib/services/database_service.dart",
        "            'id = ? AND version = ? AND payload_hash IS ? AND is_deleted = ? '\n            'AND $queuedSql',\n        whereArgs: [\n          id,\n          opened['version'],\n          opened['payload_hash'],\n          opened['is_deleted'],\n        ],\n",
        "            'id = ? AND version = ? AND $queuedSql',\n        whereArgs: [id, opened['version']],\n",
        (PHONE_RULES,),
        "text lost: what goes out is written over another text of the same number",
    ),
    Mutant(
        "US8", "revert", "mobile/lib/services/vault_service.dart",
        "      if (_isText(row) && !await _db.readyToSend(row, form)) continue;\n",
        "      if (_isText(row)) await _db.readyToSend(row, form);\n",
        (PHONE_PUSH_RULES,),
        "what was typed on since it was chosen goes out in its old form, and the phone knows nothing of that number",
    ),
    Mutant(
        "US9", "open", "mobile/lib/services/database_service.dart",
        "{'kind': 'write', 'object_id': id, 'body': body}",
        "{'kind': 'write', 'object_id': id}",
        (PHONE_RULES,),
        "a folder brought back forgets what was sent of it and of what lies below: its own text comes back as a colleague's",
    ),
    Mutant(
        "US10", "revert", "mobile/lib/services/database_service.dart",
        "        if (unsent.contains(id)) continue;\n",
        "",
        (PHONE_RULES,),
        "a full resync forgets the base copy, the sent numbers and the question of what is not sent",
    ),
    Mutant(
        "US11", "open", "mobile/lib/services/database_service.dart",
        "        } else if (object['object_type'] == 'dek' && mine) {\n",
        "        } else if (object['object_type'] == 'dek') {\n",
        (PHONE_RULES,),
        "a key somebody else signed replaces the one made here: what it seals does not open",
    ),
    Mutant(
        "US12", "open", "mobile/lib/services/database_service.dart",
        "                mine &&\n                sent.any(\n",
        "                sent.any(\n",
        (PHONE_RULES,),
        "a colleague's copy with my number and my bytes counts as my push",
    ),
    Mutant(
        "US13", "branch", "mobile/lib/services/database_service.dart",
        "        await _dropWrite(txn, id);\n        await _dropQuestion(txn, id);\n      }\n      await txn.insert('sync_state', {\n",
        "        await _dropWrite(txn, id);\n      }\n      await txn.insert('sync_state', {\n",
        (PHONE_RULES,),
        "the pull ends a change and its question stays: the user is asked about something that is gone",
    ),
    Mutant(
        "US14", "revert", "mobile/lib/services/sync_service.dart",
        "        notConfirmed = e;\n        break;\n",
        "        rethrow;\n",
        (UE + "test_the_server_went_back_after_it_took_mine",),
        "a push the server took is an error because the pull after it failed",
    ),
    Mutant(
        "US15", "branch", "mobile/lib/services/sync_service.dart",
        "    for (var round = 1; round <= 3; round++) {\n",
        "    for (var round = 1; round <= 1; round++) {\n",
        (UE + "test_the_new_log_is_here_and_not_the_new_key",),
        "what waited for a key the closing pull brought waits for the next Sync",
    ),
    Mutant(
        "US16", "revert", "mobile/lib/services/sync_service.dart",
        "      if (await _teamLogMovedOn()) {\n",
        "      if (false) {\n",
        (UE + "test_one_push_after_a_removal",),
        "leak: the first push after a removal goes under the key the removed member holds",
    ),
    Mutant(
        "US17", "open", "mobile/lib/services/sync_service.dart",
        "    } catch (e) {\n      behind = e;\n    }\n",
        "    } catch (_) {}\n",
        (UE + "test_the_new_log_is_here_and_not_the_new_key",),
        "leak: the pull that follows a new team log fails, and the team's text goes under the old key",
    ),
    Mutant(
        "US18", "branch", "mobile/lib/services/sync_service.dart",
        "    } catch (e) {\n      behind = e;\n    }\n",
        "    } catch (_) {\n      rethrow;\n    }\n",
        ("tests/test_inv7_fault_injection_phone.py",),
        "INV-7: a team log that does not come holds the private text back too",
    ),
    Mutant(
        "US19", "branch", "mobile/lib/services/sync_service.dart",
        "                (pulled.newObjects > 0 && said.containsKey(row['id']))),\n",
        "                false),\n",
        (UE + "test_the_new_log_is_here_and_not_the_new_key", UE + "test_a_new_key_just_before_the_request"),
        "what waited or was refused, and may go after the closing pull, waits for the next Sync",
    ),
    Mutant(
        "US20", "branch", "mobile/lib/services/sync_service.dart",
        '        if (open.contains(row[\'id\']))\n          "${row[\'id\']}: changed on another device too; choose \'Keep my "\n              "changes\' or \'Use server versions\'"\n        else if (said',
        "        if (said",
        (UE + "test_the_server_went_back_after_it_took_mine",),
        "a change with an open question is not sent, and the push does not say so",
    ),
    Mutant(
        "US21", "branch", "mobile/lib/services/sync_service.dart",
        "        if (await _db.getObject(id) == null) '$id: $why',\n",
        "        if (id == why) '$id: $why',\n",
        ("tests/test_phone_edit_of_a_deleted_item.py::test_a_refusal_that_names_an_unknown_item_stops_nothing",),
        "a refusal the server answers for an item that is not here is not shown",
    ),
    Mutant(
        "US22", "open", "mobile/lib/services/sync_service.dart",
        "        if (sent[id] == null || needed.contains(id)) continue;\n",
        "        if (sent[id] == null) continue;\n",
        (UE + "test_the_server_went_back_after_it_took_mine",),
        "a new folder's key goes once: a server put back from a backup has the folder and nobody can open it",
    ),
    Mutant(
        "US23", "open", "mobile/lib/services/sync_service.dart",
        "        if (row?['queued'] == 1) return questionCopy(questions[id]);\n",
        "        if (row?['queued'] == 1) return null;\n",
        (UE + "test_the_first_copy_asked_about_stays",),
        "the copy a question is about gives way to an older one, or to another of the same number, without a word",
    ),
    Mutant(
        "US24", "branch", "mobile/lib/services/sync_service.dart",
        "    if (conflictRows.isNotEmpty && _vault.isUnlocked) {\n",
        "    if (false) {\n",
        (UE + "test_one_push_after_a_removal",),
        "the user is asked to choose between two copies of the same words",
    ),
    Mutant(
        "US25", "branch", "mobile/lib/services/sync_service.dart",
        "              ...before.equivocations,\n",
        "",
        (UE + "test_the_first_copy_asked_about_stays",),
        "a push pulls twice, and what the first pull warned of is not said",
    ),
    Mutant(
        "US26", "open", "mobile/lib/services/sync_service.dart",
        "          } when (item['object'] as PullObject).version < base)\n",
        "          } when false)\n",
        (UE + "test_the_first_copy_asked_about_stays",),
        "a server that shows a copy older than the base of an unsent change stops the pull: STATE MISMATCH",
    ),
    Mutant(
        "US27", "branch", "mobile/lib/services/sync_service.dart",
        "    'parent_ref': (from ?? row)['parent_ref'],\n",
        "    'parent_ref': row['parent_ref'],\n",
        (PHONE_RULES,),
        "STATE MISMATCH at every pull while a change lies in another folder than the copy it was made on",
    ),
    Mutant(
        "US28", "revert", "mobile/lib/services/vault_service.dart",
        "    for (final key in [?_deks[dekId], ...await _keptKeys(dekId)]) {\n",
        "    for (final key in [?_deks[dekId]]) {\n",
        (PHONE_RULES,),
        "text the user typed does not open once its folder has another key",
    ),
    Mutant(
        "US29", "revert", "mobile/lib/services/vault_service.dart",
        "      bool hidden(String id) => !shown.contains(id) && !unsent.contains(id);\n",
        "      bool hidden(String id) => !shown.contains(id);\n",
        (PHONE_RULES,),
        "text the user typed is gone from the screen while the team log is refused",
    ),
    Mutant(
        "US30", "open", "mobile/lib/services/vault_service.dart",
        " || keyWidens(team!, lies, folder)) {\n",
        ") {\n",
        (PHONE_RULES,),
        "leak: typing goes on under a private key in a folder others read, or the other way round",
    ),
    Mutant(
        "US31", "branch", "mobile/lib/services/vault_service.dart",
        "    if (lies != null &&\n        teamLogRefusal != null &&\n",
        "    if (false &&\n        lies != null &&\n        teamLogRefusal != null &&\n",
        (PHONE_RULES,),
        "while the team log is refused nothing more can be typed into an unsent item",
    ),
    Mutant(
        "US32", "branch", "mobile/lib/services/vault_service.dart",
        "    if (!held) {\n      await _assertTeamLogAllows(\n",
        "    if (true) {\n      await _assertTeamLogAllows(\n",
        (PHONE_RULES,),
        "the same: the refused log stops the saving",
    ),
    Mutant(
        "US33", "open", "mobile/lib/services/vault_service.dart",
        " ||\n        (await _db.sentVersions(id)).isNotEmpty) {\n      return false;\n",
        ") {\n      return false;\n",
        (PHONE_RULES,),
        "an item whose answer was lost, deleted here, comes back from the server",
    ),
    Mutant(
        "US34", "open", "mobile/lib/services/vault_service.dart",
        "    if (all.any((r) => r['parent_ref'] == id && r['object_type'] != 'dek')) {\n",
        "    if (false) {\n",
        (PHONE_RULES,),
        "text lost: a new folder deleted before it was sent takes its key along while something lies in it",
    ),
    Mutant(
        "US35", "revert", "mobile/lib/services/vault_service.dart",
        "    final last = await queuedBaseOf(db, id) ?? row;\n",
        "    final last = row;\n",
        (PHONE_RULES,),
        "leak: a delete carries what was typed and not sent",
    ),
    Mutant(
        "US36", "open", "mobile/lib/services/vault_service.dart",
        "      final from = row['is_deleted'] == 1 ? await queuedBaseOf(db, id) : null;\n",
        "      final Map<String, Object?>? from = null;\n",
        (PHONE_RULES,),
        "a delete kept over a colleague's change waits for a key, or carries the text from before it",
    ),
    Mutant(
        "US37", "revert", "mobile/lib/services/vault_service.dart",
        "      final top = [base, for (final s in sent) s.version].reduce(max);\n",
        "      final top = base;\n",
        (PHONE_RULES,),
        "a number goes out twice with two texts: the server's copy of the first is taken for a colleague's",
    ),
    Mutant(
        "US38", "open", "mobile/lib/services/vault_service.dart",
        "          (version > base &&\n              sent.any(\n",
        "          (sent.any(\n",
        (PHONE_RULES,),
        "a change goes out again under a number its base has: refused on every push",
    ),
    Mutant(
        "US39", "branch", "mobile/lib/services/vault_service.dart",
        "          row['is_deleted'] != 1 &&\n          version == base &&\n",
        "          version == base &&\n",
        (PHONE_RULES,),
        "a delete with the bytes and the number of its base (a stranger's delete) counts as nothing typed: it never lands",
    ),
    Mutant(
        "US40", "branch", "mobile/lib/services/vault_service.dart",
        "      if (!atBase &&\n          (!numbered",
        "      if ((!numbered",
        (PHONE_RULES,),
        "a row that says what its base says is numbered and sealed again on every push",
    ),
    Mutant(
        "US41", "branch", "mobile/lib/services/vault_service.dart",
        " || !_mySeal(form))) {\n",
        ")) {\n",
        (PHONE_RULES,),
        "what was signed with a key this account replaced is refused on every push",
    ),
    Mutant(
        "US42", "branch", "mobile/lib/services/vault_service.dart",
        "        if (number > maxObjectVersion) throw StateError('has no next number');\n",
        "",
        (PHONE_RULES,),
        "one item without a next number holds back everything the phone sends (422)",
    ),
    Mutant(
        "US43", "open", "mobile/lib/services/vault_service.dart",
        "    if (home != place) {\n",
        "    if (false) {\n",
        (PHONE_RULES,),
        "leak: private text, or text for another folder, goes out where other people read",
    ),
    Mutant(
        "US44", "revert", "mobile/lib/services/vault_service.dart",
        "          (!numbered || (key != null && key != sealed) || !_mySeal(form))) {\n",
        "          (!numbered || !_mySeal(form))) {\n",
        (PHONE_RULES,),
        "leak: the text goes out under the key the removed member holds",
    ),
    Mutant(
        "US45", "branch", "mobile/lib/services/vault_service.dart",
        "        if (!missing.contains(row['parent_ref'])) continue;\n",
        "        continue;\n",
        (PHONE_RULES,),
        "what lies in a new folder that stays is sent without it: the colleagues get an item in no folder",
    ),
    Mutant(
        "US46", "branch", "mobile/lib/services/vault_service.dart",
        "              (await madeFrom(db, row))?['is_deleted'] == 1)) {\n",
        "              false)) {\n",
        (PHONE_RULES,),
        "the same below a folder that comes back out of the trash for it",
    ),
    Mutant(
        "US47", "open", "mobile/lib/services/vault_service.dart",
        "          !newest(theirs) ||\n",
        "",
        (PHONE_RULES,),
        "the second pass takes a copy although the server showed a newer one",
    ),
    Mutant(
        "US48", "open", "mobile/lib/services/vault_service.dart",
        "          !newest(theirs) ||\n          !_mayWriteThere(theirs, rows)) {\n",
        "          !newest(theirs)) {\n",
        (PHONE_RULES,),
        "the second pass takes the copy of somebody who may not write there any more",
    ),
    Mutant(
        "US49", "open", "mobile/lib/services/vault_service.dart",
        "              _sameReaders(theirs, from) &&\n",
        "",
        (PHONE_RULES,),
        "the second pass takes a copy under a key of other people: the next edit goes out under it",
    ),
    Mutant(
        "US51", "open", "mobile/lib/services/vault_service.dart",
        "    if (teamLogRefusal != null) return;\n    final questions",
        "    final questions",
        (PHONE_RULES,),
        "questions end by a team log this phone does not trust",
    ),
    Mutant(
        "US52", "revert", "mobile/lib/services/vault_service.dart",
        "      await _loadDEKs();\n      await _settleQuestions();\n\n",
        "      await _loadDEKs();\n\n",
        (PHONE_RULES,),
        "an app killed right after the pull asks about nothing the user typed",
    ),
    Mutant(
        "US53", "open", "mobile/lib/services/vault_service.dart",
        "    return a['parent_ref'] == b['parent_ref'] &&\n        a['is_deleted'] == b['is_deleted'] &&\n",
        "    return a['is_deleted'] == b['is_deleted'] &&\n",
        (PHONE_RULES,),
        "a colleague's move is taken for nothing new",
    ),
    Mutant(
        "US54", "open", "mobile/lib/services/vault_service.dart",
        "        (a['write_policy'] ?? 'owner_only') ==\n            (b['write_policy'] ?? 'owner_only') &&\n",
        "",
        (PHONE_RULES,),
        "a colleague's change of who may edit is taken for nothing new",
    ),
    Mutant(
        "US55", "open", "mobile/lib/services/vault_service.dart",
        "        same(saysA.$1, saysB.$1) &&\n        same(saysA.$2, saysB.$2);\n",
        "        same(saysA.$2, saysB.$2);\n",
        (PHONE_RULES,),
        "text lost: a colleague's new name is taken for nothing new",
    ),
    Mutant(
        "US56", "open", "mobile/lib/services/vault_service.dart",
        "        same(saysA.$1, saysB.$1) &&\n        same(saysA.$2, saysB.$2);\n",
        "        same(saysA.$1, saysB.$1);\n",
        (PHONE_RULES,),
        "text lost: a colleague's new password is taken for nothing new",
    ),
    Mutant(
        "US57", "branch", "mobile/lib/services/vault_service.dart",
        "    if (openedOn == null || !sameEntryContent(existing, openedOn)) {\n",
        "    if (true) {\n",
        (PHONE_RULES,),
        "what is typed into an open editor is refused because the sender gave the same text a number",
    ),
    Mutant(
        "US58", "open", "mobile/lib/services/vault_service.dart",
        "    if (openedOn == null || !sameEntryContent(existing, openedOn)) {\n",
        "    if (openedOn == null) {\n",
        (PHONE_RULES,),
        "text lost: an open editor saves over what a pull brought meanwhile",
    ),
    Mutant(
        "US59", "branch", "mobile/lib/widgets/push_told.dart",
        "    if (pulled.conflicts.isNotEmpty)\n      '${pulled.conflicts.length} change(s) of yours were changed elsewhere '\n          'too. Both texts are kept: tap Sync to choose.',\n",
        "",
        (PHONE_RULES,),
        "the screens that only push say nothing of a question",
    ),
    Mutant(
        "US60", "open", "mobile/lib/services/vault_service.dart",
        "      if (asked.contains(id)) {\n",
        "      if (false) {\n",
        (PHONE_RULES,),
        "an edit goes over a colleague's text the user was asked about",
    ),
    Mutant(
        "US61", "revert", "mobile/lib/services/sync_service.dart",
        "        final has = row?[row['queued'] == 1 ? 'base_version' : 'version'];\n",
        "        final has = row?['version'];\n",
        ("tests/test_inv7_fault_injection_phone.py",),
        "the pull that brought my change back could not check it, and lets it go: the change stays unsent for good",
    ),
    Mutant(
        "US66", "branch", "mobile/lib/services/vault_service.dart",
        "      if (row['is_deleted'] == 1 && _isText(row)) await _dropNeverSent(row);\n",
        "",
        (PHONE_RULES,),
        "leak: an older version queued the delete of what was never sent, and its text goes out with it",
    ),
    Mutant(
        "US67", "revert", "mobile/lib/services/vault_service.dart",
        "    // The screens show what was there until all of it is read again.\n",
        "    _nodes.clear();\n    _entries.clear();\n",
        (PHONE_RULES,),
        "each push reads the vault again some times, and the lists are empty meanwhile: what was typed seems gone",
    ),
    Mutant(
        "US70", "revert", "mobile/lib/services/vault_service.dart",
        "    final last = await queuedBaseOf(db, id) ?? row;\n",
        "    final last = row['queued'] == 1 ? await madeFrom(db, row) ?? row : row;\n",
        (PHONE_RULES,),
        "leak: a delete above a copy no log takes carries what was typed and not sent",
    ),
    Mutant(
        "US71", "revert", "mobile/lib/services/vault_service.dart",
        "      final from = row['is_deleted'] == 1 ? await queuedBaseOf(db, id) : null;\n",
        "      final from = row['is_deleted'] == 1 ? await madeFrom(db, row) : null;\n",
        (PHONE_RULES,),
        "leak: the same for a delete an older version queued",
    ),
    Mutant(
        "US72", "revert", "mobile/lib/services/vault_service.dart",
        "      await _aboveStrangersCopies();\n      await _resealOwnSent();\n",
        "      await _resealOwnSent();\n",
        (UE + "test_a_delete_over_a_strangers_delete",),
        "my delete stays unsent for good under a stranger's with the same number and bytes",
    ),
    Mutant(
        "US73", "revert", "mobile/lib/services/vault_service.dart",
        "      await noteStateBeforeKeep(db, id, theirs, await _counted(row));\n",
        "",
        (UE + "test_a_delete_over_a_strangers_delete",),
        "a cut right after it: STATE MISMATCH on every pull",
    ),
    Mutant(
        "US74", "revert", "mobile/lib/services/vault_service.dart",
        "    await _aboveStrangersCopies();\n    final why",
        "    final why",
        (UE + "test_a_delete_over_a_strangers_delete",),
        "the user is asked about a stranger's delete of what he deletes",
    ),
    Mutant(
        "US75", "open", "mobile/lib/services/sync_service.dart",
        "                if (row['queued'] == 1)\n                  if (await queuedBaseOf(",
        "                if (row['queued'] == 2)\n                  if (await queuedBaseOf(",
        (UE + "test_a_delete_over_a_strangers_delete",),
        "a stranger's delete ends mine: gone here, and there for everybody else",
    ),
    Mutant(
        "US76", "revert", "mobile/lib/services/sync_service.dart",
        "    refused.addAll(\n      hiddenOverMine(\n",
        "    <String>{}.addAll(\n      hiddenOverMine(\n",
        (UE + "test_my_very_bytes_under_a_strangers_name",),
        "my private text ends and is hidden once the server shows its very bytes under another account's name",
    ),
    Mutant(
        "US77", "branch", "mobile/lib/services/write_authority.dart",
        "            when had['queued'] == 1 || isOwnRow(had, ownUserId))\n",
        "            when isOwnRow(had, ownUserId))\n",
        (PHONE_RULES,),
        "the same, where the server names another owner of what is typed here",
    ),
    Mutant(
        "US78", "branch", "mobile/lib/services/write_authority.dart",
        "            when had['queued'] == 1 || isOwnRow(had, ownUserId))\n",
        "            when had['queued'] == 1)\n",
        (PHONE_RULES, UE + "test_my_very_bytes_under_a_strangers_name"),
        "a private item that had arrived is hidden by a stranger's copy of it",
    ),
    Mutant(
        "US79", "branch", "mobile/lib/services/write_authority.dart",
        "      if (row['signer_id'] != ownUserId)\n        if (held[row['id']]",
        "      if (true)\n        if (held[row['id']]",
        (UE + "test_my_very_bytes_under_a_strangers_name",),
        "my own item is refused because a stranger's copy of its folder came with it",
    ),
    Mutant(
        "US80", "branch", "mobile/lib/services/write_authority.dart",
        "              teamFolderAbove(held, team, had['parent_ref'] as String?) ==\n                  null))\n",
        "              true))\n",
        (PHONE_RULES,),
        "an item a colleague moved out of a team folder, as the log lets him, stays there on this phone",
    ),
    Mutant(
        "US81", "branch", "mobile/lib/services/vault_service.dart",
        "          theirs.hash != row['payload_hash'] ||\n          await _db.getSyncConflict(id) != null) {\n",
        "          theirs.hash != row['payload_hash']) {\n",
        (PHONE_RULES,),
        "an open question is dropped unasked, and mine goes over what it was about",
    ),
    Mutant(
        "US82", "open", "mobile/lib/services/vault_service.dart",
        "          row['payload_hash'] == row['base_hash'] &&\n          (await refusedCopyOf(db, id))?.version != base;\n",
        "          row['payload_hash'] == row['base_hash'];\n",
        (UE + "test_my_very_bytes_under_a_strangers_name",),
        "text above a stranger's copy with its bytes counts as nothing typed: the push ends it",
    ),
    Mutant(
        "US83", "revert", "mobile/lib/screens/entry_detail_screen.dart",
        "                  if (stale) opened = _entry ?? opened;\n",
        "                  if (stale) return Navigator.pop(ctx);\n",
        (FORM_RULES,),
        "the edit form closes over an item that changed meanwhile: what was typed is gone",
    ),
    Mutant(
        "US84", "revert", "mobile/lib/screens/entry_detail_screen.dart",
        "                  if (stale) opened = _entry ?? opened;\n",
        "",
        (FORM_RULES,),
        "what was typed over an item that changed meanwhile can never be saved",
    ),
    Mutant(
        "US85", "revert", "mobile/lib/screens/entry_detail_screen.dart",
        "                        : teamLogErrorText(e) ?? '$e',\n",
        "                        : null,\n",
        (FORM_RULES,),
        "Save does nothing visible and nobody says the item is not saved",
    ),
    Mutant(
        "US86", "revert", "mobile/lib/screens/entry_detail_screen.dart",
        "                if (ctx.mounted) Navigator.pop(ctx);\n                if (mounted) setState(_loadEntry);\n                await pushAndTell(mounted ? context : null, _sync);\n",
        "                await pushAndTell(mounted ? context : null, _sync);\n                if (ctx.mounted) Navigator.pop(ctx);\n",
        (FORM_RULES,),
        "the form stays open while the text is sent: what is typed on goes with it",
    ),
    Mutant(
        "US87", "revert", "mobile/lib/services/vault_service.dart",
        "        : sealed != null && (ownKey || above == null)\n",
        "        : sealed != null\n",
        (UE + "test_private_text_goes_under_the_key_of_the_folder_it_is_in",),
        "leak: private text goes out under the key of the folder it left, whose new readers open it",
    ),
    Mutant(
        "US88", "branch", "mobile/lib/services/vault_service.dart",
        "        : sealed != null && (ownKey || above == null)\n",
        "        : sealed != null && above == null\n",
        (UE + "test_private_text_goes_under_the_key_of_the_folder_it_is_in",),
        "a tier-2 item loses the key of its own when it is typed in",
    ),
    Mutant(
        "US89", "branch", "mobile/lib/services/vault_service.dart",
        "        : sealed != null && (ownKey || above == null)\n",
        "        : sealed != null && ownKey\n",
        (UE + "test_my_very_bytes_under_a_strangers_name",),
        "a personal folder's name goes out under another key than its own",
    ),
    Mutant(
        "US90", "revert", "mobile/lib/services/sync_service.dart",
        "                  when _signedByAccount(servedById[item['id']]!, accountKeys) =>\n",
        "                  when true =>\n",
        (UE + "test_what_a_colleague_typed_on_the_restored_server_stays",),
        "text lost: after the server went back my older text replaces what a colleague typed there, unasked",
    ),
    Mutant(
        "US91", "branch", "mobile/lib/services/sync_service.dart",
        "                  when _signedByAccount(servedById[item['id']]!, accountKeys) =>\n",
        "                  when false =>\n",
        (UE + "test_what_a_colleague_typed_on_the_restored_server_stays",),
        "after the server went back every item I had sent is there twice",
    ),
    Mutant(
        "US69", "revert", "mobile/lib/services/sync_service.dart",
        "        if (!private(row)) row,\n",
        "        row,\n",
        ("tests/test_inv7_phone_way_out.py",),
        "to leave a lost team log the user has to give up his private changes, also those the server has",
    ),
    Mutant(
        "US68", "open", "mobile/lib/services/vault_service.dart",
        "    if (!isUnlocked) return _forgetAll();\n",
        "",
        (PHONE_RULES,),
        "a phone locked while it reads the vault again keeps the names in memory",
    ),
    Mutant(
        "US62", "branch", "mobile/lib/services/vault_service.dart",
        "ownKey: text?.$1['tier'] == 2);\n",
        "ownKey: false);\n",
        ("tests/test_team_log_phone.py::test_phone_unconfirmed_team_writes_preserve_queue[tier2]",),
        "an item under a key of its own, in a shared folder, never leaves the phone",
    ),
    Mutant(
        "US63", "branch", "mobile/lib/services/vault_service.dart",
        "        : home == row['id']\n        ? home\n",
        "",
        (PHONE_RULES,),
        "a shared folder whose name is under its own key is never sent",
    ),
    Mutant(
        "US64", "branch", "mobile/lib/services/vault_service.dart",
        "        : TeamLog.isTeamFolder(team, id)\n        ? id\n",
        "",
        (PHONE_RULES,),
        "the user is asked about a shared folder that only has a new key",
    ),
    Mutant(
        "US65", "open", "mobile/lib/services/sync_service.dart",
        "    if (_vault.userId != null && _vault.teamLogRefusal == null) {\n      requireConfirmedGenesis(\n",
        "    if (false) {\n      requireConfirmedGenesis(\n",
        ("tests/test_team_log_phone.py::test_qr_anchor_survives_join_failure_retry_and_restart[fragment-none-False]",),
        "a phone without the team log the user confirmed pushes all the same",
    ),
    # Package 3.2, part 0: what a pulled copy does to an unsent change (tests/vectors/decide_pulled.json).
    Mutant(
        "DP1", "revert", "core/src/pull.rs",
        "                && base_deleted.is_none_or(|deleted| deleted == pulled.is_deleted))\n",
        "                )\n",
        ("decide_pulled_vectors",),
        "a colleague's delete with the number and the bytes of the base is taken for the base: nobody is asked",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP2", "revert", "core/src/pull.rs",
        "                && base_folder.is_none_or(|folder| *folder == pulled.parent_ref)\n",
        "\n",
        ("decide_pulled_vectors",),
        "the base's number and bytes in another folder are taken for the base",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP3", "revert", "core/src/pull.rs",
        "    if pulled.is_deleted && unsent.is_deleted && base_deleted.is_some() {\n",
        "    if false {\n",
        ("decide_pulled_vectors",),
        "two people deleted the same item, and one is asked about it",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP15", "open", "core/src/pull.rs",
        "    if pulled.is_deleted && unsent.is_deleted && base_deleted.is_some() {\n",
        "    if pulled.is_deleted && unsent.is_deleted {\n",
        ("decide_pulled_vectors",),
        "a page or a phone from before the package lets what was typed before the delete go without a question",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP4", "open", "core/src/pull.rs",
        "            !pulled.is_deleted\n"
        "                && (pulled.parent_ref == unsent.parent_ref\n",
        "            true\n"
        "                && (pulled.parent_ref == unsent.parent_ref\n",
        ("decide_pulled_vectors",),
        "a delete becomes the base of newer text and is undone without a word",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP5", "open", "core/src/pull.rs",
        "        None => unsent.version >= pulled.version,\n",
        "        None => true,\n",
        ("decide_pulled_vectors",),
        "a client that does not number at sending yet builds on a copy above its own number: refused on every push",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP6", "revert", "core/src/pull.rs",
        "    if pulled.says_mine {\n",
        "    if false {\n",
        ("decide_pulled_vectors",),
        "a copy that says the same as the change is a question",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP7", "revert", "core/src/pull.rs",
        "    if pulled.says_base {\n",
        "    if false {\n",
        ("decide_pulled_vectors",),
        "a copy with only a new key is a question",
        py=(DPT + "test_each_case",),
        web=(DPT + "test_the_page_module_gives_each_case",),
    ),
    Mutant(
        "DP8", "open", "src/sezam/vault/sync_apply.py",
        "obj_id, version, payload_hash) and self._signer_id(obj) == self._user_id\n",
        "obj_id, version, payload_hash)\n",
        (DPT + "test_the_desktop_gives_each_case[a_colleagues_change_below_my_number]",),
        "a colleague's copy with the number and the bytes of a lost move counts as this device's own",
    ),
    Mutant(
        "DP9", "revert", "src/sezam/vault/sync_apply.py",
        "                        **queued_base.place(self._db, obj_id, found)}},\n",
        "                        }},\n",
        (DPT + "test_the_desktop_gives_each_case[the_bases_number_and_bytes_but_deleted]",),
        "the desktop does not say in which folder its base was, nor that it was live",
    ),
    Mutant(
        "DP10", "open", "src/sezam/vault/sync_apply.py",
        "                if gives_way and (in_batch or not self._keep_typed_before_delete(\n",
        "                if gives_way and (not self._keep_typed_before_delete(\n",
        (DPT + "test_a_row_of_a_waiting_re_key_is_asked_about_as_before",),
        "a delete drops out of the waiting re-key, which is short of it on every push",
    ),
    Mutant(
        "DP11", "open", "src/sezam/vault/sync_apply.py",
        '                    mine.update(hash=payload_hash, parent_ref=theirs["parent_ref"])\n',
        "                    pass\n",
        ("tests/test_decide_pulled_vectors.py::test_a_delete_of_a_too_large_item_keeps_it_whole_after_a_lost_reply",
         "tests/test_a_delete_carries_the_servers_text.py"),
        "lost text: a delete that went with the text the server has takes what was typed out of the trash here",
    ),
    Mutant(
        "DP12", "open", "src/sezam/vault/sync_held_edits.py",
        '        if typed and not is_node and not self._keep_replaced_fields(obj["id"], row, deleted=True):\n',
        "        if False:\n",
        (DPT + "test_what_i_typed_before_both_deleted_it_is_among_the_older_versions",
         DPT + "test_a_deleted_text_that_does_not_open_here_is_asked_about",),
        "lost text: what was typed before both deleted the item is gone",
    ),
    Mutant(
        "DP13", "open", "src/sezam/vault/queued_base.py",
        '        held["hung"] = held["parent"] == db.get_meta("root_node_id")\n',
        "",
        (DPT + "test_the_desktop_gives_each_case[the_folder_is_not_known_the_delete_mark_is]",),
        "an item a pull hung below the root is a question about nothing",
    ),
    Mutant(
        "DP14", "open", "src/sezam/vault/queued_base.py",
        '    return held if base is None or (held["version"], name) == tuple(base) else None\n',
        "    return held\n",
        (DPT + "test_a_made_from_copy_that_is_not_the_base_says_nothing",),
        "the folder of an older copy counts as the base's",
    ),
    Mutant(
        "OT1", "open", "src/sezam/vault/own_text.py",
        "        if theirs is not None and theirs.text == mine.text:\n",
        "        if False:\n",
        (OTT + "test_what_was_not_typed_here_stays_shut[new_key_not_here]",),
        "an item that was only sealed again opens with a kept key though nothing was typed in it",
    ),
    Mutant(
        "OT2", "open", "src/sezam/vault/own_text.py",
        '    if (row["version"], row_payload_hash(row["meta"], row["data"])) == base and (\n'
        "            made_from is None or same_place or _hung_here(db, row, made_from)):\n",
        "    if False:\n",
        ("tests/test_own_unsent_text_opens.py::test_what_was_not_typed_here_stays_shut[new_key_not_here]",),
        "an unchanged item that is queued to carry something counts as typed and opens with a kept key",
    ),
    Mutant(
        "OT3", "revert", "src/sezam/vault/own_text.py",
        'for k in ("parent", "is_deleted"))\n',
        'for k in ("is_deleted",))\n',
        ("tests/test_own_unsent_text_opens.py::test_every_reader_shows_my_unsent_text[new_key_not_here]",),
        "a folder I moved and did not rename is not shown while its new folder's key is not here",
    ),
    Mutant(
        "OT4", "revert", "src/sezam/vault/own_text.py",
        'for k in ("parent", "is_deleted"))\n',
        'for k in ("parent",))\n',
        ("tests/test_own_unsent_text_opens.py::test_every_reader_shows_my_unsent_text[new_key_not_here]",),
        "an item I took out of the trash is not shown while its folder's key is not here",
    ),
    Mutant(
        "OT5", "revert", "src/sezam/vault/own_text.py",
        "        except CryptoError:\n            continue\n",
        "        except CryptoError:\n            return None\n",
        (OTT + "test_of_several_kept_keys_of_one_name_each_is_tried",),
        "of two keys kept under one name only the first is tried on my text",
    ),
    Mutant(
        "OT6", "revert", "src/sezam/vault/crud.py",
        """            mine = own_text(self.dek_mgr, row["id"])
""",
        "            mine = None\n",
        (OTT + "test_every_reader_shows_my_unsent_text[log_refused]",),
        "no reader shows my unsent text once its key is not the folder's or the log is refused",
    ),
    Mutant(
        "OT7", "revert", "src/sezam/vault/crud.py",
        "            mine = own_text(self.dek_mgr, object_id)\n",
        "            mine = None\n",
        (OTT + "test_i_type_on_my_unsent_text[new_key_not_here]",),
        "typing on my unsent text is refused while the folder's new key is not here",
    ),
    Mutant(
        "OT8", "revert", "src/sezam/vault/crud.py",
        """        if own and dek_id_str == row["dek_id"]:
            stored_dek_id = dek_id_str""",
        """        if False:
            stored_dek_id = dek_id_str""",
        (OTT + "test_an_item_that_leaves_tier_2_waits_under_its_own_key",),
        "an item that leaves tier 2 while its folder's key is not here lies under a key its row does not name",
    ),
    Mutant(
        "OT9", "revert", "src/sezam/vault/crud.py",
        "        except NOT_OPENED as exc:  # SPEC G4: why_closed says it\n",
        "        except ArithmeticError as exc:\n",
        (OTT + "test_every_reader_shows_my_unsent_text[new_key_not_here]",),
        "a folder whose key is not here lists nothing, not even what I typed there",
    ),
    Mutant(
        "OT10", "revert", "src/sezam/vault/crud.py",
        "        except NOT_OPENED:\n            return \"This folder does not open: its key has not reached this device",
        "        except NOT_OPENED:\n            return None and \"This folder does not open: its key has not reached this device",
        (OTT + "test_what_was_not_typed_here_stays_shut[new_key_not_here]",),
        "a folder that does not open looks empty",
    ),
    Mutant(
        "OT11", "open", "src/sezam/mcp/broker.py",
        '        return not self._vault._opens_node(node["id"]) or (\n            _policy_tier',
        '        return (\n            _policy_tier',
        (OTT + "test_an_agent_sees_nothing_below_a_folder_that_does_not_open",),
        "an agent sees what I typed in a folder the log closed to this device",
    ),
    Mutant(
        "OT12", "revert", "src/sezam/mcp/broker.py",
        "        if self._hidden_by_folder(node_id):\n",
        "        if self._get_effective_node_tier(self._vault.read_node(node_id)) >= 2:\n",
        ("tests/test_dead_own_key_shuts_nothing.py::test_ai_access_sees_the_rest_and_nothing_it_may_not",),
        "an agent's list of a folder that does not open is an error, not an empty list",
    ),
    Mutant(
        "OT13", "revert", "src/sezam/vault/crud.py",
        "            key_store.keep_opened(self.dek_mgr, dek_id)  # the key is stored with the text (own_text.py)\n",
        "",
        (OTT + "test_the_key_is_stored_with_the_text[create_node]",),
        "create_node: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT14", "revert", "src/sezam/vault/crud.py",
        """                (entry_id, node_id, encrypted_meta, encrypted_data, entry_dek_id_str),
            )
            key_store.keep_opened(self.dek_mgr, dek_id)
""",
        """                (entry_id, node_id, encrypted_meta, encrypted_data, entry_dek_id_str),
            )
""",
        (OTT + "test_the_key_is_stored_with_the_text[create_entry]",),
        "create_entry: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT15", "revert", "src/sezam/vault/crud.py",
        "            key_store.keep_opened(self.dek_mgr, dek_id_str)\n",
        "",
        (OTT + "test_the_key_is_stored_with_the_text[update_entry]",),
        "update_entry: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT16", "revert", "src/sezam/vault/crud.py",
        "            key_store.keep_opened(self.dek_mgr, parent_dek_id)\n",
        "",
        (OTT + "test_the_key_is_stored_with_the_text[rename_node]",),
        "rename_node: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT17", "revert", "src/sezam/vault/crud.py",
        "            key_store.keep_opened(self.dek_mgr, new_dek_id)\n",
        "",
        (OTT + "test_the_key_is_stored_with_the_text[move_entry]",),
        "move_entry: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT18", "revert", "src/sezam/vault/crud.py",
        "            key_store.keep_opened(self.dek_mgr, new_parent_dek_id)\n",
        "",
        (OTT + "test_the_key_is_stored_with_the_text[move_node]",),
        "move_node: the text is written, but its key only by the next pull",
    ),
    Mutant(
        "OT19", "revert", "src/sezam/vault/trash.py",
        "            key_store.keep_opened(vault.dek_mgr, dek_id)  # the key is stored with the text (own_text.py)\n",
        "            pass\n",
        (OTT + "test_the_key_is_stored_with_the_text[restore_node]",),
        "restore_node: the text is written, but its key only by the next pull",
    ),
)

# Package 3.2 parts B1 and B2 (desktop): only a pull ends or moves an unsent edit; the sender
# alone gives it number and key; a delete carries the text the server has.
OPT = "tests/test_only_a_pull_ends_an_unsent_edit.py::"
SGT = "tests/test_only_the_sender_gives_the_key.py::"
DCT = "tests/test_a_delete_carries_the_servers_text.py::"
CUT = "tests/test_a_cut_at_every_step.py::"
NQT = "tests/test_a_needless_question_goes.py::"
SCT = "tests/test_the_saved_copy_goes_up_after_a_restore.py::"
WHO = "tests/test_who_reads_it_before_and_after.py::"
BCK = "tests/test_what_the_saved_copy_brings_back.py"
AREA = "tests/test_typed_text_stays_in_its_area.py::"
MUTANTS += (
    Mutant(
        "PE1", "revert", "src/sezam/vault/sync_push.py",
        '                if obj is None or not (obj["object_type"] not in ("node", "entry") or obj_id in in_batch or (\n'
        '                        obj.get("base_version"), obj.get("base_payload_hash")) == (obj["version"], obj["payload_hash"])):\n',
        "                if obj is None:\n",
        (OPT + "test_accepted_ends_nothing_and_sent_again_it_is_already_there",
         OPT + "test_what_a_colleague_writes_on_top_before_my_pull_is_a_question"),
        "the server's answer ends what was typed, and a colleague's text over it is taken without a question",
    ),
    Mutant(
        "PE2", "branch", "src/sezam/vault/sync_push.py",
        "obj_id in in_batch or (\n"
        '                        obj.get("base_version"), obj.get("base_payload_hash")) == (obj["version"], obj["payload_hash"])):\n',
        "obj_id in in_batch):\n",
        ("tests/test_r13_demoted_writer_keeps_her_items.py",
         "tests/test_sync_conformance.py",
         "tests/test_integration_client_server.py"),
        "a folder queued only to carry something stays marked unsent for good",
    ),
    Mutant(
        "PE3", "open", "src/sezam/vault/sync_send.py",
        "pending_states.reseed_state(self._db) or not (\n",
        "not (\n",
        (OPT + "test_no_pull_during_a_re_seed_or_after_the_server_went_back[reseed]",),
        "a push of a half done re-seed pulls from a server that is not complete",
    ),
    Mutant(
        "PE4", "open", "src/sezam/vault/sync_send.py",
        '        if resp.get("rollback_warning") or pending_states',
        "        if pending_states",
        (OPT + "test_no_pull_during_a_re_seed_or_after_the_server_went_back[went_back]",),
        "the push pulls from a server that just went back",
    ),
    Mutant(
        "PE5", "revert", "src/sezam/vault/sync_send.py",
        "MAX_ROUNDS = 3\n",
        "MAX_ROUNDS = 1\n",
        (OPT + "test_what_was_typed_on_goes_on_top_of_what_was_accepted",),
        "what was typed on after an accepted push waits for the next sync",
    ),
    Mutant(
        "PE6", "open", "src/sezam/vault/sync_send.py",
        "MAX_ROUNDS = 3\n",
        "MAX_ROUNDS = 9\n",
        (OPT + "test_at_most_three_rounds",),
        "a push goes round as long as somebody types",
    ),
    Mutant(
        "PE7", "open", "src/sezam/vault/sync_send.py",
        '            resp["not_confirmed"] = str(exc) or repr(exc)\n'
        "            return False\n",
        "            raise\n",
        (OPT + "test_what_the_closing_pulls_had_to_say_is_passed_on",),
        "a push that was accepted fails because its pull did",
    ),
    Mutant(
        "PE8", "revert", "src/sezam/vault/sync_send.py",
        '        resp["pulled"] = {**pulled, **{\n'
        "            key: before[key] + pulled[key] if pulled.get(key) else before[key]  # a list, or how many\n"
        "            for key in _TOLD_ONCE if before.get(key)}}\n",
        '        resp["pulled"] = pulled\n',
        (OPT + "test_what_the_closing_pulls_had_to_say_is_passed_on",),
        "what the pull of the first round warned about is told to nobody",
    ),
    Mutant(
        "PE9", "revert", "src/sezam/vault/sync_send.py",
        'refused_server_copy(self._db, row["id"], refused.get(row["id"]) or {})\n'
        "                or self",
        "self",
        ("tests/test_r13_r2_launder.py",),
        "a change refused over a copy no log takes waits for the next sync",
    ),
    Mutant(
        "PE10", "open", "src/sezam/vault/sync_send.py",
        "\n                and _form(row, keys) not in self._tried)\n",
        ")\n",
        (OPT + "test_what_the_server_refuses_for_good_is_asked_once",),
        "the same request goes out three times to the same refusal",
    ),
    Mutant(
        "PE11", "open", "src/sezam/vault/sync_send.py",
        'if i in loose or i not in self._waits and not row["asked"]}\n',
        "if i in loose or i not in self._waits}\n",
        (OPT + "test_an_edit_with_an_open_question_stays_and_is_named",),
        "an edit with an open question goes out over the colleague's text",
    ),
    Mutant(
        "PE12", "revert", "src/sezam/vault/sync_send.py",
        'if c.get("id") not in settled] + asked\n',
        'if c.get("id") not in settled]\n',
        (OPT + "test_an_edit_with_an_open_question_stays_and_is_named",),
        "a push does not say that an edit waits for an answer",
    ),
    Mutant(
        "PE13", "revert", "src/sezam/vault/sync_send.py",
        '[c for c in resp.get("conflicts") or [] if c.get("id") not in settled]',
        'list(resp.get("conflicts") or [])',
        ("tests/test_only_a_pull_ends_an_unsent_edit.py",
         "tests/test_a_cut_at_every_step.py"),
        "a push names a refusal its own pull has settled",
    ),
    Mutant(
        "PE14", "revert", "src/sezam/vault/sync_collect.py",
        '("version", "is_deleted", "parent_ref", "payload_hash")] != [\n'
        '                row["version"], row["is_deleted"], carried["parent"], hashlib.sha256(payload).hexdigest()]:',
        '("version", "is_deleted")] != [row["version"], row["is_deleted"]]:',
        (OPT + "test_the_same_number_with_other_content_is_signed_again",),
        "the push sends the text it signed before under that number, not the one typed",
    ),
    Mutant(
        "PE15", "revert", "src/sezam/vault/sync_apply.py",
        "                if self._question_stands(obj):\n"
        "                    return\n",
        "",
        (OPT + "test_a_question_is_about_the_newest_copy_seen",),
        "an older copy takes the place of the colleague's text a question is about",
    ),
    Mutant(
        "PE16", "open", "src/sezam/vault/sync_apply.py",
        '        if obj["version"] == asked["version"]:\n'
        '            logger.warning("EQUIV',
        "        if False:\n"
        '            logger.warning("EQUIV',
        (OPT + "test_a_question_is_about_the_newest_copy_seen",),
        "the server shows two texts under one number and nobody is told",
    ),
    Mutant(
        "PE17", "revert", "src/sezam/vault/sync_apply.py",
        '                    self._db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (obj_id,))\n'
        "                    self._set_base(",
        "                    self._set_base(",
        (OPT + "test_a_question_goes_when_the_pull_ends_the_mark_or_moves_the_base",),
        "a question stays open about an edit that arrived",
    ),
    Mutant(
        "PE18", "open", "src/sezam/vault/second_pass.py",
        '                or (not_taken.get(object_id) or 0) >= question["server_version"]\n'
        '                or base == (question["server_version"], question["server_payload_hash"])):\n',
        '                or (not_taken.get(object_id) or 0) >= question["server_version"]):\n',
        (OPT + "test_a_question_whose_copy_is_the_base_stays",
         NQT + "test_only_the_newest_copy_the_pull_took_answers_a_question"),
        "a question the re-key asked on purpose is answered without the user",
    ),
    Mutant(
        "PE19", "revert", "src/sezam/vault/sync_pull.py",
        '        self._set_base(object_id, version, server_hash, parent=parent or "")\n'
        "        queued_base.follow(self._db, object_id, question",
        '        self._rebase_local(object_id, question["object_type"], version, server_hash, server_parent=parent or "")\n'
        "        queued_base.follow(self._db, object_id, question",
        (OPT + "test_keep_mine_seals_nothing_and_the_push_numbers_it",),
        "'keep mine' fails while the folder's new key is not here",
    ),
    Mutant(
        "PE21", "revert", "src/sezam/vault/crud.py",
        "                    new_version = queued_base.number_above_all(self._db, entry_id)\n",
        "                    new_version = version + 1\n",
        (SGT + "test_the_key_change_after_keep_mine_goes_above_the_copy_kept_over",),
        "after 'keep mine' the key change gives an item the number the server's copy has",
    ),
    Mutant(
        "PE22", "revert", "src/sezam/vault/crud.py",
        "                    new_version = queued_base.number_above_all(self._db, meta_node_id)\n",
        "                    new_version = meta_version + 1\n",
        (SGT + "test_the_key_change_after_keep_mine_goes_above_the_copy_kept_over",),
        "after 'keep mine' the key change gives a folder the number the server's copy has",
    ),
    Mutant(
        "PE23", "revert", "src/sezam/vault/misplaced.py",
        '    queued_base.follow(db, object_id, obj["object_type"], obj["version"], base64.b64decode(obj["payload"]),\n'
        '                       obj.get("parent_ref"), obj.get("is_deleted"), obj["payload_hash"])\n',
        "",
        ("tests/test_r13_edit_vs_move.py::test_an_unsent_delete_takes_her_edit_into_the_trash",),
        "the change goes above a member's refused edit, and a delete of it then carries the text before hers",
    ),
    Mutant(
        "PE24", "revert", "src/sezam/vault/sync_resync.py",
        "                    if obj_id in two_copies:\n"
        "                        outbox.queue_write(self._db, obj_id)\n"
        '                        self._set_base(obj_id, 0, NO_SERVER_COPY_HASH, parent="")\n'
        "                        continue\n",
        "",
        ("tests/test_r13_d14_sa_kept_copy_below_a_refused_folder.py::test_two_copies_of_one_number_below_a_refused_folder_are_a_question",),
        "two devices hold two texts under one number for good, and nobody is asked",
    ),
    Mutant(
        "PE25", "open", "src/sezam/vault/pending_states.py",
        '                        db.execute("DELETE FROM sync_conflicts WHERE object_id = ?", (row["id"],))\n',
        "",
        ("tests/test_r18_h3_unopened_deleted_folder.py",),
        "the question about work that was discarded stops the re-key of its folder for good",
    ),
    Mutant(
        "NQ1", "open", "src/sezam/vault/second_pass.py",
        "        if (row is None or object_id in batch or",
        "        if (row is None or",
        (NQT + "test_only_the_newest_copy_the_pull_took_answers_a_question",),
        "an item drops out of the waiting re-key",
    ),
    Mutant(
        "NQ2", "open", "src/sezam/vault/second_pass.py",
        " or object_id in two_versions\n",
        "\n",
        (NQT + "test_only_the_newest_copy_the_pull_took_answers_a_question",),
        "one of two copies the server shows under one number counts as arrived",
    ),
    Mutant(
        "NQ3", "open", "src/sezam/vault/second_pass.py",
        "    not_taken = {i: copy[0] for i, copy in (db.get_meta_json(REFUSED_COPIES_META) or {}).items()}\n",
        "    not_taken = {}\n",
        (NQT + "test_only_the_newest_copy_the_pull_took_answers_a_question",),
        "a copy counts as the newest though a newer one was refused",
    ),
    Mutant(
        "NQ4", "open", "src/sezam/vault/second_pass.py",
        '            not_taken[object_id] = max(not_taken.get(object_id) or 0, obj.get("version") or 0)\n',
        "            pass\n",
        (NQT + "test_only_the_newest_copy_the_pull_took_answers_a_question",),
        "a copy counts as the newest though a newer one is held back",
    ),
    Mutant(
        "NQ5", "open", "src/sezam/vault/second_pass.py",
        '        if made_from is None or made_from.get("hung"):\n',
        "        if made_from is None:\n",
        (NQT + "test_a_change_whose_first_copy_is_not_known_keeps_its_question",),
        "an item a pull hung below the root is taken for one moved there",
    ),
    Mutant(
        "NQ6", "open", "src/sezam/vault/second_pass.py",
        'and _one_area(db, team, before.dek_id, theirs["key"]):\n',
        "and True:\n",
        (NQT + "test_a_copy_for_other_readers_is_not_the_one_the_change_was_made_on",),
        "a copy under another folder's key becomes what the change was made on",
    ),
    Mutant(
        "NQ7", "open", "src/sezam/vault/second_pass.py",
        "    return was is not None and now is not None and was[0] == now[0]\n",
        "    return True\n",
        (NQT + "test_a_copy_for_other_readers_is_not_the_one_the_change_was_made_on",),
        "a copy under another shared folder's key becomes what the change was made on",
    ),
    Mutant(
        "NQ8", "open", "src/sezam/vault/second_pass.py",
        '        return not {old, new} & set(db.get_meta_json("foreign_dek_ids") or [])\n',
        "        return True\n",
        (NQT + "test_between_private_keys_only_my_own_are_one_place",),
        "another account's private key counts as my own",
    ),
    Mutant(
        "NQ9", "open", "src/sezam/vault/second_pass.py",
        '(theirs["parent"] or None, bool(theirs["is_deleted"])) == (\n'
        '        row["parent"] or None, bool(row["is_deleted"])) and _content',
        "_content",
        (NQT + "test_a_copy_that_differs_in_anything_stays_a_question",),
        "a copy in another folder, or a deleted one, says the same as the change",
    ),
    Mutant(
        "NQ10", "revert", "src/sezam/vault/second_pass.py",
        "        return [json.dumps(json.loads(text[kind]), sort_keys=True) for kind in sorted(text)]\n",
        "        return sorted(text.items())\n",
        (NQT + "test_a_copy_that_says_what_was_typed_here_has_arrived",),
        "the same text written by another program in another order is a question",
    ),
    Mutant(
        "NQ11", "revert", "src/sezam/vault/second_pass.py",
        '            db.execute("DELETE FROM object_sent_version WHERE object_id = ? AND version = ? AND payload_hash <> ?",\n'
        '                       (object_id, question["server_version"], question["server_payload_hash"]))\n',
        "",
        ("tests/test_a_needless_question_goes.py::test_the_same_text_under_another_key_has_arrived_too_and_is_the_only_one_of_its_number",),
        "a number the server never took from here still counts as sent",
    ),
    Mutant(
        "PE26", "open", "src/sezam/vault/sync_push.py",
        "                if builds_on:\n",
        "                if base:\n",
        (SCT + "test_what_somebody_typed_on_the_restored_server_is_asked_about",
         SCT + "test_a_colleagues_older_copy_is_asked_about_too"),
        "a saved copy takes the place of what somebody typed on the restored server, and nobody is asked",
    ),
    Mutant(
        "PE27", "revert", "src/sezam/vault/sync_push.py",
        "                builds_on = theirs == self._base(object_id)\n",
        "                builds_on = False\n",
        (SCT + "test_a_change_that_got_lost_on_the_way_goes_up_on_the_copy_it_was_made_on",),
        "a change is asked about over the very copy it was made on",
    ),
    Mutant(
        "PE28", "revert", "src/sezam/vault/sync_push.py",
        "lost_by_server(made_on, served)",
        "lost_by_server([], served)",
        (SCT + "test_what_the_server_lost_goes_up_again_from_the_saved_copy[edit, typed on]",),
        "an unsent change made on a copy the server lost is refused for good, and nobody is asked",
    ),
    Mutant(
        "PE29", "revert", "src/sezam/vault/sync_push.py",
        "                outbox.queue_write(self._db, object_id)  # first: it takes the row itself for the base\n"
        "                if builds_on:\n"
        '                    self._set_base(object_id, *theirs, parent=parents.get(object_id, ""))\n'
        "                else:  # none, or an older one: the pull knows whether this device sent it, else it asks\n"
        '                    self._set_base(object_id, 0, NO_SERVER_COPY_HASH, parent="")\n',
        "                if builds_on:\n"
        '                    self._set_base(object_id, *theirs, parent=parents.get(object_id, ""))\n'
        "                else:\n"
        '                    self._set_base(object_id, 0, NO_SERVER_COPY_HASH, parent="")\n'
        "                outbox.queue_write(self._db, object_id)\n",
        (SCT + "test_what_the_server_lost_goes_up_again_from_the_saved_copy",),
        "what this desktop had sent and the server lost never goes up again from the saved copy",
    ),
    Mutant(
        "PE30", "open", "src/sezam/vault/sync_push.py",
        '.union(pending_states.rekey_batch(self._db).get("object_ids") or [])\n        made_on',
        "\n        made_on",
        (SCT + "test_what_a_waiting_new_key_names_keeps_its_base",),
        "a restored copy touches the rows of a waiting re-key",
    ),
    Mutant(
        "PE31", "revert", "src/sezam/vault/sync_push.py",
        '        sent = counted(dict(row) for row in sent)\n',
        '        sent = [dict(row) for row in sent]\n',
        (BCK,),
        'after a loss my confirmed delete is deleted here alone, and nothing says so',
    ),
    Mutant(
        "PE32", "revert", "src/sezam/vault/sync_push.py",
        'lost_by_server(counted(confirmed_copies(self, known, served)), served)',
        'lost_by_server(confirmed_copies(self, known, served), served)',
        (BCK,),
        "after a loss a colleague's delete holds here alone, and nothing says so",
    ),
    Mutant(
        "PE33", "branch", "src/sezam/vault/sync_push.py",
        ' for copy in copies if copy["id"] in live or not copy["is_deleted"]]\n',
        ' for copy in copies]\n',
        (BCK,),
        'after a loss every item in the trash goes to a server that never had it',
    ),
    Mutant(
        "PE34", "branch", "src/sezam/vault/sync_push.py",
        'for copy in lost_by_server(made_on, served) if copy["base"]]\n',
        'for copy in lost_by_server(made_on, served)]\n',
        (SCT + "test_a_delete_of_what_the_server_lost_carries_no_typed_text",),
        'a delete carries what was typed and never sent when the server lost the item',
    ),
    Mutant(
        "PE35", "revert", "src/sezam/vault/sync_push.py",
        '                self._question_ends(row["object_id"])\n',
        '                pass\n',
        (SCT + "test_a_question_about_a_copy_the_server_lost_goes_with_it",),
        "'keep mine' builds on a copy the server lost, and is refused for good",
    ),
    Mutant(
        "DC19", "revert", "src/sezam/vault/sync_held_edits.py",
        '.hex() if deleted else None,\n',
        '.hex() if False else None,\n',
        (DCT + "test_a_colleagues_delete_in_place_of_mine_keeps_the_name_and_the_tags_i_had_typed",),
        'both of us deleted the item, and the name or the tags I had typed are gone',
    ),
    Mutant(
        "DC20", "revert", "src/sezam/vault/trash.py",
        ',\n                       **read_history_name(vault, entry_id, snapshot_id))\n',
        ')\n',
        (DCT + "test_a_colleagues_delete_in_place_of_mine_keeps_the_name_and_the_tags_i_had_typed",),
        'an older version with a name comes back without it',
    ),
    Mutant(
        "DC22", "revert", "src/sezam/cli.py",
        '            named = read_history_name(vault, entry["id"], show_id)\n',
        "            named = {}\n",
        (DCT + "test_a_colleagues_delete_in_place_of_mine_keeps_the_name_and_the_tags_i_had_typed",),
        "'sezam history --show' does not say that an older version has another name",
    ),
    Mutant(
        "DC21", "branch", "src/sezam/vault/sync_held_edits.py",
        '.hex() if deleted else None,\n',
        '.hex(),\n',
        ("tests/test_r13_edit_vs_move.py",),
        'an older version that a colleague wrote brings an old name back too',
    ),
    Mutant(
        "NQ12", "revert", "src/sezam/vault/second_pass.py",
        "            client._keep_mine(question)\n",
        "            pass\n",
        (NQT + "test_a_copy_that_says_what_the_change_was_made_on_becomes_its_base",),
        "a mere new key of the folder is a question about a text nobody changed",
    ),
    Mutant(
        "SG1", "open", "src/sezam/vault/sync_send.py",
        "        if (named[0] if named else None) != team_folder_at_or_above(self.db, self.team, folder):\n"
        "            raise OtherReaders(SEALED_FOR_OTHERS)\n",
        "",
        (SGT + "test_private_text_does_not_go_to_the_readers_the_folder_above_got_meanwhile",),
        "leak: private text goes to the readers the folder above got meanwhile",
    ),
    Mutant(
        "SG2", "open", "src/sezam/vault/sync_send.py",
        "            return self.opened(self.replaced.get(current, current))\n",
        "            return self.opened(lies)\n",
        (SGT + "test_nothing_goes_out_under_the_key_a_removed_member_holds",),
        "leak: an edit goes out under the key a removed member holds",
    ),
    Mutant(
        "SG3", "open", "src/sezam/vault/sync_send.py",
        "            except NOT_OPENED as exc:\n"
        "                key = exc\n"
        "            yield",
        "            except NOT_OPENED:\n"
        '                key = (header_key(row["encrypted_meta"]), None)\n'
        "            yield",
        (SGT + "test_nothing_goes_out_under_the_key_a_removed_member_holds",),
        "leak: what cannot get the new key goes out as it lies",
    ),
    Mutant(
        "SG4", "open", "src/sezam/vault/sync_send.py",
        '                    lies, dek = keys.opened(header_key(row["encrypted_meta"]))\n'
        '                    mine = OwnText(lies, dek, open_row(row["id"], unsent_row(self._db, row["id"]), dek))\n',
        "                    pass\n",
        (SGT + "test_nothing_goes_out_under_the_key_a_removed_member_holds[text_does_not_open]",),
        "an edit that does not open here goes out under a key it is not sealed with",
    ),
    Mutant(
        "SG5", "revert", "src/sezam/vault/sync_send.py",
        "            if key_wait.holders_of(self.team, key_id) and not isinstance(exc, KeyUnavailable):\n"
        "                raise KeyUnavailable(key_id, self.team) from exc\n",
        "",
        (SGT + "test_nothing_goes_out_under_the_key_a_removed_member_holds",),
        "the user is not told who holds the key his edit waits for",
    ),
    Mutant(
        "SG6", "revert", "src/sezam/vault/sync_send.py",
        "                key_id != lies):\n"
        "            number = queued_base.number_above_all(self._db, object_id)\n",
        "                key_id != lies):\n"
        '            number = row["version"] + 1\n',
        (OPT + "test_keep_mine_seals_nothing_and_the_push_numbers_it",),
        "an edit kept over a colleague's goes out under a number the server has",
    ),
    Mutant(
        "SG7", "open", "src/sezam/vault/sync_send.py",
        'number == sent > (row["base_version"] or 0)\n'
        "                and self._own_sent_version(object_id, sent, self._carried_hash(row))) or (",
        'number == sent > (row["base_version"] or 0)) or (',
        ("tests/test_only_a_pull_ends_an_unsent_edit.py",
         "tests/test_a_cut_at_every_step.py",
         "tests/test_a_delete_carries_the_servers_text.py"),
        "a number that went out once goes out again with another text",
    ),
    Mutant(
        "SG8", "open", "src/sezam/vault/sync_send.py",
        'or obj["id"] in loose or going.get(obj["id"]) == (obj["version"], obj["payload_hash"])]\n',
        'or obj["id"] not in self._waits]\n',
        ("tests/test_only_the_sender_gives_the_key.py",
         "tests/test_only_a_pull_ends_an_unsent_edit.py",
         "tests/test_a_cut_at_every_step.py"),
        "what is typed between the numbering and the sending goes out under the old key",
    ),
    Mutant(
        "SG9", "revert", "src/sezam/vault/sync_send.py",
        "        return self._without_what_stays(objects, rows)\n",
        "        return objects\n",
        (SGT + "test_a_new_folder_that_waits_keeps_back_what_lies_in_it",),
        "what lies in a new folder is sent without it and refused",
    ),
    Mutant(
        "SG10", "revert", "src/sezam/vault/sync_send.py",
        'if obj["id"] not in left | keys and not (',
        'if obj["id"] not in left and not (',
        (SGT + "test_a_new_folder_that_waits_keeps_back_what_lies_in_it",),
        "the key of a new folder goes out without the folder",
    ),
    Mutant(
        "SG11", "open", "src/sezam/vault/sync_send.py",
        '            if row["asked"] or row["id"] in keys.in_batch:\n',
        '            if row["asked"]:\n',
        ("tests/test_r13_rekey_net.py::test_an_unsent_edit_meets_the_lost_race_as_a_conflict[2]",),
        "the sender numbers a row of the waiting re-key again, and the batch is refused",
    ),
    Mutant(
        "SG12", "revert", "src/sezam/vault/sync_send.py",
        "self.replaced.get(current, current)",
        "current",
        (SGT + "test_what_is_typed_beside_a_waiting_new_key_goes_with_that_key",),
        "an edit beside a waiting re-key goes out under the key the re-key replaces",
    ),
    Mutant(
        "SG13", "revert", "src/sezam/vault/sync_push.py",
        'self._to_send({}, only=lambda row: personal(row["type"], row["id"], row["parent"]))',
        "self._to_send({})",
        ("tests/test_inv7_personal_push_while_refused.py",),
        "while the log is refused nothing of my own tree goes out",
    ),
    Mutant(
        "SG15", "revert", "src/sezam/vault/sync_rekey.py",
        "                self._name_waits(key_waits)\n",
        "",
        ("tests/test_rekey_rebase_waits_for_missing_key.py",
         "tests/test_only_the_sender_gives_the_key.py"),
        "a pull does not say which edits wait for a key",
    ),
    Mutant(
        "SG16", "revert", "src/sezam/vault/crud.py",
        "if old_parent_id == new_parent_id and (own_key or not self._sealed_elsewhere(name_key, new_parent_id)):\n",
        "if old_parent_id == new_parent_id:\n",
        ("tests/test_r13_r2_launder_review2.py::test_what_was_deleted_offline_in_a_folder_shared_meanwhile_comes_back_for_its_readers",),
        "no way out: a folder that waits cannot be given to the readers of the one it is in",
    ),
    Mutant(
        "SG17", "revert", "src/sezam/vault/sync_send.py",
        '        if row["type"] == "entry" and key_id != lies:\n',
        "        if False:\n",
        (SGT + "test_the_note_of_the_key_an_item_was_left_on_goes_when_it_gets_another",),
        "an item keeps the note of its old key, and this device looks for its text under it",
    ),
    Mutant(
        "SG18", "open", "src/sezam/vault/sync_rekey.py",
        "                left_to_the_sender |= for_the_sender(self._db, self._dek_mgr)\n",
        "",
        (SGT + "test_the_new_key_of_the_folder_is_given_by_the_sender_in_one_push",
         "tests/test_reseal_ownership_rules.py"),
        "a pull seals and numbers what was typed",
    ),
    Mutant(
        "SG19", "open", "src/sezam/vault/team_log_local.py",
        "folder, changes, trash=False)\n",
        "folder, changes, trash=False, typed_too=True)\n",
        (SGT + "test_private_text_does_not_go_to_the_readers_the_folder_above_got_meanwhile",),
        "leak: private text in a subfolder is sealed for the readers of the folder above",
    ),
    Mutant(
        "SG20", "open", "src/sezam/vault/personal_root.py",
        '            if entry["id"] in the_senders:\n'
        "                continue\n"
        "            if apart:",
        "            if apart:",
        (SGT + "test_a_pulled_move_seals_nothing_that_was_typed",),
        "a pulled move seals the item typed here with the new folder's key",
    ),
    Mutant(
        "SG21", "open", "src/sezam/vault/personal_root.py",
        '            if child["id"] in the_senders:\n'
        "                continue\n"
        "            if apart:",
        "            if apart:",
        (SGT + "test_a_pulled_move_seals_nothing_that_was_typed",),
        "a pulled move seals the folder named here with the new folder's key",
    ),
    Mutant(
        "SG22", "open", "src/sezam/vault/misplaced.py",
        'moved_subtree_keys(db, row["id"], key_id, False, logged))\n',
        'moved_subtree_keys(db, row["id"], key_id, False, logged), typed_too=True)\n',
        (SGT + "test_what_a_pulled_move_leaves_at_home_takes_along_what_was_typed_as_it_lies",),
        "what a pull brings home takes along the text typed in it, sealed and numbered by the pull",
    ),
    Mutant(
        "SG23", "open", "src/sezam/vault/sync_send.py",
        "keys.in_batch - waits.keys() |",
        "keys.in_batch |",
        ("tests/test_rekey_rebase_waits_for_missing_key.py::test_an_unsent_change_under_a_key_held_elsewhere_waits",),
        "an item a waiting re-key names goes out under the old key while the new one is not here",
    ),
    Mutant(
        "SG24", "open", "src/sezam/vault/sync_send.py",
        '        if self.refused and current["dek_id"] != lies:\n'
        '            raise KeyError(f"Folder {folder} has another key, and the team log is not confirmed")\n',
        "",
        (SGT + "test_while_the_log_is_refused_nothing_goes_out_under_the_key_of_the_folder_it_came_from",),
        "while the log is refused what was typed for a shared folder is sealed for my own tree",
    ),
    Mutant(
        "SG25", "revert", "src/sezam/vault/sync_send.py",
        '                    mine = OwnText(lies, dek, open_row(row["id"], unsent_row(self._db, row["id"]), dek))\n',
        "                    raise CryptoError(NOT_READABLE)\n",
        ("tests/test_key_store_survives_full_resync.py::test_full_resync_keeps_first_what_no_pull_kept",),
        "what was typed in a vault that kept no keys yet is not sent",
    ),
    Mutant(
        "SG26", "revert", "src/sezam/vault/own_text.py",
        "made_from is None or same_place or _hung_here(db, row, made_from)):",
        "made_from is None or same_place):",
        ("tests/test_r13_i10_reseed_without_the_founder.py::test_daves_other_desktop_brings_what_the_reseeding_laptop_never_saw",),
        "a folder whose name does not open here keeps back everything in it after a loss of the server",
    ),
    Mutant(
        "SG27", "revert", "src/sezam/vault/sync_send.py",
        'row["base_hash"], keys.now(row))\n',
        'row["base_hash"])\n',
        ("tests/test_one_push_after_a_new_key.py::test_what_was_typed_alone_goes_out_in_one_push",),
        "what was typed alone while its folder got a new key waits for a second push",
    ),
    Mutant(
        "SG28", "revert", "src/sezam/vault/sync_send.py",
        " | waits.keys()  # refused in a round before, and it waits now\n",
        "\n",
        ("tests/test_one_push_after_a_new_key.py::test_when_the_new_key_does_not_open_here_the_push_says_who_has_it",),
        "a push names an edit as refused that waits for a key",
    ),
    Mutant(
        "SG29", "open", "src/sezam/vault/sync_send.py",
        "\"SELECT 1 FROM deks WHERE id = ? AND scope = 'tier2'\"",
        "\"SELECT 1 FROM deks WHERE id = ? AND (scope = 'tier2' OR node_id IS NOT NULL)\"",
        (AREA + "test_what_is_typed_in_a_folder_without_a_key_goes_under_the_key_of_where_it_is_now",),
        "leak: what I typed goes out under the key of the folder it left, and whoever that is shared with opens it",
    ),
    Mutant(
        "SG30", "open", "src/sezam/vault/sync_send.py",
        "\"SELECT 1 FROM deks WHERE id = ? AND scope = 'tier2'\"",
        '"SELECT 1 FROM deks WHERE id = ? AND 0"',
        (AREA + "test_an_item_with_a_key_of_its_own_keeps_it",),
        "an item with a key of its own goes out under the folder's",
    ),
    Mutant(
        "SG31", "open", "src/sezam/vault/personal_root.py",
        "    left = () if typed_too else for_the_sender(db, dek_mgr)\n",
        "    left = ()\n",
        (AREA + "test_a_crossed_move_that_goes_back_leaves_what_i_typed_there_to_me",),
        "leak: a move the server refuses takes my private text to the readers of the shared folder",
    ),
    Mutant(
        "SG32", "revert", "src/sezam/vault/crud.py",
        "reseal_moved_subtree(self._db, self.dek_mgr, node_id, changes, typed_too=True)\n",
        "reseal_moved_subtree(self._db, self.dek_mgr, node_id, changes)\n",
        (AREA + "test_what_i_typed_in_a_folder_goes_where_i_move_it",),
        "who moves a folder leaves what he typed in it behind, unsent",
    ),
    Mutant(
        "SG33", "revert", "src/sezam/vault/personal_root.py",
        "reseal_moved_subtree(db, dek_mgr, root_id, changes, typed_too=True)\n",
        "reseal_moved_subtree(db, dek_mgr, root_id, changes)\n",
        ("tests/test_r18_h2_prejoin.py",),
        "what a vault held before it joined stays under keys the server does not take",
    ),
    Mutant(
        "SG34", "open", "src/sezam/vault/queued_base.py",
        ' UNION ALL "\n'
        '        "SELECT MAX(version) FROM object_sent_version WHERE object_id = ?", (object_id,) * 3))\n',
        '", (object_id,) * 2))\n',
        ("tests/test_the_sender_two_more_guards.py::test_a_number_that_left_this_device_carries_one_text",),
        "a number that went out and got lost goes out again with another text",
    ),
    Mutant(
        "SG35", "open", "src/sezam/vault/sync_send.py",
        '        if current is None or self.team is not None and self.made.get(current["dek_id"], current["dek_id"]) '
        "in self.team.dek_index:\n",
        "        if current is None:\n",
        ("tests/test_the_sender_two_more_guards.py::test_a_private_text_does_not_take_the_key_of_a_shared_folder",),
        "leak: a private text takes the key of a shared folder its own is bound to by mistake",
    ),
    Mutant(
        "SG36", "revert", "src/sezam/vault/crud.py",
        '(own_key or not self',
        '(name_key == row["dek_id"] or not self',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'no way out: a waiting folder without a key of its own cannot be given to the readers of the one it is in',
    ),
    Mutant(
        "SG37", "open", "src/sezam/vault/crud.py",
        '            changes = without_what_waits(\n                self._db, self.dek_mgr, changes, for_the_sender(self._db, self.dek_mgr) - {node_id, *to_others})\n',
        '',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'leak: a shared folder I move seals the private folder that waits in it for its readers',
    ),
    Mutant(
        "SG38", "revert", "src/sezam/vault/crud.py",
        ' - {node_id, *to_others})\n',
        ' - {node_id})\n',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'a folder moved to another shared folder leaves behind what waited in it',
    ),
    Mutant(
        "SG45", "open", "src/sezam/vault/crud.py",
        " - {node_id, *to_others})\n",
        " - to_others.keys())\n",
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        "leak: what I type in a folder I took out of a shared one into a private one that waits goes to its readers",
    ),
    Mutant(
        "SG39", "revert", "src/sezam/vault/misplaced.py",
        ', (team.dek_index.get(name_key) or (None,))[0]}',
        '}',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'a waiting folder given to the readers of where it is keeps back what is in it',
    ),
    Mutant(
        "SG40", "revert", "src/sezam/vault/misplaced.py",
        'was_in = {team_folder_at_or_above(db, team, moved_from), ',
        'was_in = {',
        (WHO + "test_a_move_out_of_another_shared_folder_takes_everything_along",),
        'what waits in a folder moved from one shared folder to another stays behind',
    ),
    Mutant(
        "SG41", "open", "src/sezam/vault/personal_root.py",
        'waits = SendKeys(db, dek_mgr, confirmed_team(db)), {row["id"] for row in db.fetchall(\n        "SELECT id FROM nodes WHERE is_deleted = 1 AND base_version = version AND NULLIF(base_parent, \'\') <> parent_id")}\n',
        'waits = SendKeys(db, dek_mgr, confirmed_team(db)), set()\n',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'leak: a waiting folder that was in the trash comes back under the key of the folder it is in',
    ),
    Mutant(
        "SG42", "open", "src/sezam/vault/personal_root.py",
        'if folder in changes and folder in left\n',
        'if folder in left\n',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'a folder put into a waiting one does not take its key, and stays behind when that one is given away',
    ),
    Mutant(
        "SG43", "open", "src/sezam/vault/personal_root.py",
        'and (row["base_parent"] or None) != (row["parent"] or None) and keys.now(row)',
        'and keys.now(row)',
        (WHO + "test_a_folder_renamed_here_and_moved_by_my_other_desktop_is_where_that_one_put_it",),
        'what is typed in a folder that is in Ops for everybody stays from the readers of Ops',
    ),
    Mutant(
        "SG44", "revert", "src/sezam/vault/personal_root.py",
        'not waits & set(_folders_above(db, f))',
        'f not in waits',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'leak: what is below a waiting folder is sealed for the readers of the shared one above it',
    ),
    Mutant(
        "SG46", "open", "src/sezam/vault/personal_root.py",
        '    if not typed_too:\n        changes = without_what_waits(db, dek_mgr, changes, left)\n',
        '',
        ("tests/test_a_private_folder_put_in_stays_private.py",),
        'leak: a refused move that goes back seals the private folder put into it for the readers of the shared one',
    ),
    Mutant(
        "SG47", "open", "src/sezam/vault/personal_root.py",
        '    changes = without_what_waits(db, dek_mgr, changes, the_senders)\n',
        '',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'another device moves the shared folder, and the private one that waits in it falls apart',
    ),
    Mutant(
        "SG48", "revert", "src/sezam/vault/team_log_local.py",
        '        if missing:  # a folder that waits there is not one of them\n',
        '        if False:\n',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'each sync says that a waiting folder takes the key of the shared one, and it does not',
    ),
    Mutant(
        "SG49", "revert", "src/sezam/vault/queued_base.py",
        '                       (row["base_parent"], object_id))\n',
        '                       (None, object_id))\n',
        (WHO + "test_a_private_folder_in_a_shared_one_waits_whatever_is_moved_above_it",),
        'a waiting folder deleted and restored counts as one the server has where it waits',
    ),
    Mutant(
        "SG50", "branch", "src/sezam/vault/queued_base.py",
        '        if row["base_version"] == row["version"]:  # the delete',
        '        if True:  # the delete',
        (WHO + "test_a_folder_back_from_the_trash_is_known_to_be_where_the_server_has_it",),
        'a folder back from the trash counts as one in the folder this device once sent it from',
    ),
    Mutant(
        "SG51", "revert", "src/sezam/vault/sync_writers.py",
        'f"SELECT CASE WHEN {outbox.queued(\'n\')} AND n.base_parent IS NOT NULL THEN NULLIF(n.base_parent, \'\') "\n                "ELSE n.parent_id END AS parent_id',
        '"SELECT n.parent_id',
        (WHO + "test_what_was_typed_in_a_waiting_folder_where_the_server_has_it_arrives",),
        'lost: what my other desktop types in a folder that waits here is refused, then replaced by what I type next',
    ),
    Mutant(
        "SG53", "revert", "src/sezam/vault/sync_pull.py",
        "        if is_node and not question[\"server_is_deleted\"] and object_id not in self._pulled_moves:\n",
        "        if False:\n",
        ("tests/test_a_folder_in_a_waiting_one_stays_in_sight.py",),
        "a folder that waits no more keeps its old keys: what is typed in it afterwards never goes out",
    ),
    Mutant(
        "SG54", "revert", "src/sezam/vault/crud.py",
        "            if team is not None and header_dek_id in of and of[header_dek_id] != of.get(usual[0]) and not replaced_in_log(\n"
        "                    team, batch_replaced(self._db), header_dek_id):\n",
        "            if False:\n",
        ("tests/test_a_folder_in_a_waiting_one_stays_in_sight.py",),
        "what is below a folder that waits on my other device is missing from the list, without a word",
    ),
    Mutant(
        "SG55", "open", "src/sezam/vault/crud.py",
        "header_dek_id in of and of[header_dek_id] != of.get(usual[0]) and not replaced_in_log(\n"
        "                    team, batch_replaced(self._db), header_dek_id):\n",
        "header_dek_id in of:\n",
        ("tests/test_own_unsent_text_opens.py",),
        "a folder's name under an older key of the same folder is opened, which somebody removed still holds",
    ),
    Mutant(
        "RL141", "open", "src/sezam/vault/sync_push.py",
        "                if there.get(row[\"object_id\"]) != (row[\"server_version\"], row[\"server_payload_hash\"]):\n",
        "                if True:\n",
        ("tests/test_the_saved_copy_goes_up_after_a_restore.py::"
         "test_a_question_about_the_copy_my_change_is_built_on_stays_after_a_loss",),
        "after a loss a question nobody asks again is gone, and my text goes over a colleague's unasked",
    ),
    Mutant(
        "RL142", "revert", "src/sezam/vault/sync_push.py",
        "                if there.get(row[\"object_id\"]) != (row[\"server_version\"], row[\"server_payload_hash\"]):\n",
        "                if False:\n",
        ("tests/test_the_saved_copy_goes_up_after_a_restore.py",),
        "a question about a copy the server lost stays, and nobody takes the 'keep mine' built on it",
    ),
    Mutant(
        "SG52", "branch", "src/sezam/vault/sync_writers.py",
        " if node_id in rekeyed else\n",
        " if False else\n",
        ("tests/test_r13_edit_vs_move.py::test_the_rebase_of_a_re_key_takes_her_edit_along",),
        "a colleague's edit under the folder a waiting re-key moves stops every sync",
    ),
    Mutant(
        "DC1", "revert", "src/sezam/vault/sync_collect.py",
        "        carried = carried_by_delete(self._db, row)\n",
        "        carried = None\n",
        (DCT + "test_the_request_has_the_text_the_server_has_and_the_trash_what_was_typed",),
        "a delete carries the text I typed and deleted without sending",
    ),
    Mutant(
        "DC14", "revert", "src/sezam/vault/sync_collect.py",
        'carried is None or not typed(self._dek_mgr, row["id"])[0] or (',
        "carried is None or (",
        ("tests/test_r13_i22_envelope_of_a_replaced_key.py",),
        "a delete sent again after the server lost it stays on a key nobody else has",
    ),
    Mutant(
        "DC15", "branch", "src/sezam/vault/sync_collect.py",
        'carried is None or not typed(self._dek_mgr, row["id"])[0] or (',
        'carried is None or carried["is_deleted"] or (',
        (DCT + "test_taken_out_of_the_trash_typed_in_and_deleted_again_it_carries_the_delete_the_server_has",),
        "a delete carries what was typed after the item came back from the trash",
    ),
    Mutant(
        "DC2", "revert", "src/sezam/vault/sync_collect.py",
        '"parent": carried["parent"]}\n',
        '"parent": row["parent"]}\n',
        (DCT + "test_moved_and_then_deleted_it_is_deleted_where_the_server_has_it",),
        "leak: a private item moved and then deleted goes into the trash of the readers of the new folder",
    ),
    Mutant(
        "DC3", "revert", "src/sezam/vault/sync_collect.py",
        " or (\n"
        '                row["id"] in (pending_states.rekey_batch(self._db).get("object_ids") or [])):\n',
        ":\n",
        (DCT + "test_a_waiting_re_key_sends_the_deletes_it_names_as_it_sealed_them",),
        "a waiting re-key sends another copy of a delete than the one it sealed",
    ),
    Mutant(
        "DC16", "revert", "src/sezam/vault/sync_send.py",
        "        if self._same_as_a_refused_delete(row):\n",
        "        if False:\n",
        (DCT + "test_over_a_copy_the_log_does_not_take_a_delete_carries_the_text_it_was_made_on",),
        "my delete stays unsent for good over a stranger's with the same text",
    ),
    Mutant(
        "DC17", "revert", "src/sezam/vault/sync_send.py",
        "                or self._same_as_a_refused_delete(row)\n",
        "",
        (DCT + "test_over_a_copy_the_log_does_not_take_a_delete_carries_the_text_it_was_made_on",),
        "my delete waits for the next sync when only its own pull showed the stranger's",
    ),
    Mutant(
        "DC18", "revert", "src/sezam/vault/queued_base.py",
        "None if above_refused else base)",
        "base)",
        (DCT + "test_over_a_copy_the_log_does_not_take_a_delete_carries_the_text_it_was_made_on",),
        "above a copy no log takes a delete carries what was typed",
    ),
    Mutant(
        "DC4", "revert", "src/sezam/vault/crud.py",
        "                (entry_id,),\n"
        "            )\n"
        "            queued_base.leave_the_queue(self._db)\n"
        "        self._search.remove_entry(entry_id)\n",
        "                (entry_id,),\n"
        "            )\n"
        "        self._search.remove_entry(entry_id)\n",
        (DCT + "test_what_never_left_the_device_is_not_sent_when_it_is_deleted",),
        "an item that never left the device is marked unsent until the next push",
    ),
    Mutant(
        "DC5", "revert", "src/sezam/vault/crud.py",
        "            queued_base.leave_the_queue(self._db)\n"
        "            self._db.commit()\n",
        "            self._db.commit()\n",
        (DCT + "test_what_never_left_the_device_is_not_sent_when_it_is_deleted",),
        "a folder that never left the device is marked unsent until the next push",
    ),
    Mutant(
        "DC6", "revert", "src/sezam/vault/sync_send.py",
        "            leave_the_queue(db)\n",
        "",
        ("tests/test_r13_r2_launder_review2.py::test_what_was_deleted_offline_in_a_folder_shared_meanwhile_comes_back_for_its_readers",),
        "a private folder deleted before it was ever sent goes to the readers the folder above got",
    ),
    Mutant(
        "DC7", "open", "src/sezam/vault/queued_base.py",
        '            if row["id"] not in batch and not _left_this_device(db, row["id"]):\n',
        '            if not _left_this_device(db, row["id"]):\n',
        (DCT + "test_never_sent_and_named_by_a_waiting_new_key_its_delete_goes_with_that_key",),
        "a delete the waiting re-key names drops out of it",
    ),
    Mutant(
        "DC8", "open", "src/sezam/vault/queued_base.py",
        'and not _left_this_device(db, row["id"]):\n',
        "and True:\n",
        (DCT + "test_sent_once_and_never_seen_again_it_is_deleted_on_the_server_too",
         DCT + "test_a_delete_waits_for_no_key"),
        "a delete of what the server has is not sent",
    ),
    Mutant(
        "DC9", "revert", "src/sezam/vault/queued_base.py",
        '        db.execute(f"UPDATE {table} SET base_version = ?, base_hash = ? WHERE id = ?",\n'
        '                   (row["version"], served_hash(db, object_id, row), object_id) if _left_this_device(db, object_id)\n'
        "                   else (None, None, object_id))\n",
        "",
        ("tests/test_a_delete_carries_the_servers_text.py",),
        "what is taken out of the trash builds on a copy no server has",
    ),
    Mutant(
        "DC10", "revert", "src/sezam/vault/queued_base.py",
        '    return held["payload_hash"] if held else row_payload_hash',
        "    return row_payload_hash",
        ("tests/test_a_delete_carries_the_servers_text.py",),
        "a deleted item is named by the text typed here, which no server has",
    ),
    Mutant(
        "DC11", "revert", "src/sezam/vault/sync_state.py",
        "                payload_hash = None if is_deleted else hashlib.sha256(payload).hexdigest()\n",
        "                payload_hash = hashlib.sha256(payload).hexdigest()\n",
        (DCT + "test_a_delete_that_arrived_is_in_the_lists_of_a_new_identity",),
        "a delete that arrived is missing in the lists of a new identity, and the server refuses it",
    ),
    Mutant(
        "DC13", "branch", "src/sezam/vault/sync_apply.py",
        'mine.update(hash=payload_hash, parent_ref=theirs["parent_ref"])',
        "mine.update(hash=payload_hash)",
        (DCT + "test_moved_and_then_deleted_it_is_deleted_where_the_server_has_it",),
        "my own delete of a moved item takes the server's copy over what was typed",
    ),
)

PR = ("O2", "R13", "R14", "W1", "T1", "P1", "P2", "RB1", "RB2", "FK1", "KR3")
# Review 11 R11-P2-4: and these after the python job's suite on every push.
PUSH = ("O12w", "N1", "N1d", "N1w", "N7b", "RB1", "D1")


MUTANTS += (
    # SPEC G4: one own key that opens nowhere keeps nothing else shut.
    Mutant(
        "DK01", "revert", "src/sezam/vault/dek.py",
        '        closed, and only an open vault can ask the server for the keys."""\n'
        '        self.unopened()\n',
        '        closed, and only an open vault can ask the server for the keys."""\n'
        '        if self.unopened() and len(self.unopened()) == len(self._db.fetchall("SELECT id FROM deks")):\n'
        '            raise KeyDoesNotOpen()\n',
        (DOKF + "test_a_vault_whose_keys_are_all_damaged_opens_and_says_so[damaged]", DOKF + "test_a_vault_with_a_server_opens_with_no_key_and_heals[all of them-damaged]",),
        "lockout: a vault in which no key opens stays shut with the right password and cannot ask the server for them",
    ),
    Mutant(
        "DK02", "revert", "src/sezam/vault/dek.py",
        '        closed, and only an open vault can ask the server for the keys."""\n'
        '        self.unopened()\n',
        '        closed, and only an open vault can ask the server for the keys."""\n'
        '        if self.unopened():\n'
        '            raise KeyDoesNotOpen()\n',
        (DOKF + "test_the_right_password_opens_everything_else[root-another password]",),
        "lockout: one own key that opens nowhere shuts the whole vault",
    ),
    Mutant(
        "DK03", "revert", "src/sezam/vault/dek.py",
        '        except (CryptoError, ValueError) as failed:',
        '        except CryptoError as failed:',
        (DOKF + "test_the_right_password_opens_everything_else[folder-no key at all]",),
        "lockout: a row that is no wrapped key at all shuts the whole vault",
    ),
    Mutant(
        "DK04", "revert", "src/sezam/vault/dek.py",
        '            except KeyDoesNotOpen:\n'
        '                continue\n'
        '        return self.create_dek("audit")\n',
        '            except KeyDoesNotOpen:\n'
        '                raise\n'
        '        return self.create_dek("audit")\n',
        (DOKF + "test_dead_on_the_server_too_another_device_of_the_account_brings_it[audit]",),
        "nothing can be typed beside an audit key that does not open",
    ),
    Mutant(
        "DK05", "revert", "src/sezam/vault/dek.py",
        '                foreign_dek_ids |= {dek_id} & was_foreign\n',
        '                foreign_dek_ids.add(dek_id)\n',
        (DOKF + "test_the_right_password_opens_everything_else[folder-another password]",),
        "a new password calls the dead own key another account's: it is not named and not asked for any more",
    ),
    Mutant(
        "DK06", "revert", "src/sezam/vault/sync_collect.py",
        '            self._dek_mgr.mend_rows()\n',
        '            pass\n',
        (DOKF + "test_a_key_that_opens_only_from_the_kept_copy_is_sent[False]",
         DOKF + "test_a_full_resync_keeps_a_key_that_opens_only_from_the_kept_copy"),
        "a folder goes to the server without its key, and no device but this one ever opens it",
    ),
    Mutant(
        "DK07", "revert", "src/sezam/vault/sync_apply.py",
        '        if existing and existing["version"] and not opens and self._dek_mgr is not None and mine and (\n',
        '        if False and existing and existing["version"] and not opens and self._dek_mgr is not None and mine and (\n',
        (DOKF + "test_a_copy_that_does_not_open_replaces_no_key_that_does",),
        "a dead copy the server serves is written over the row that opens",
    ),
    Mutant(
        "DK08", "open", "src/sezam/vault/sync_apply.py",
        '            self._dek_mgr.reseal_own(obj_id, version)\n'
        '            return\n',
        '            return\n',
        (DOKF + "test_a_copy_that_does_not_open_replaces_no_key_that_does",),
        "the device that still opens the key never sends it: every other device waits for good",
    ),
    Mutant(
        "DK09", "revert", "src/sezam/vault/sync_apply.py",
        '            foreign = not opens and not mine\n',
        '            foreign = not opens\n',
        (DOKF + "test_a_new_device_gets_a_dead_key_and_then_one_that_opens[folder-None]",),
        "a new device calls the account's own dead key another account's and never names it",
    ),
    Mutant(
        "DK10", "open", "src/sezam/vault/sync_collect.py",
        '            if self._dek_mgr is not None and not self._dek_mgr.can_unwrap(obj_id, row["encrypted_dek"], row["version"]):\n'
        '                continue  # SPEC G4: a copy that opens nothing goes nowhere\n',
        '',
        (DOKF + "test_a_key_that_was_damaged_before_it_was_ever_sent",),
        "a dead row goes to the server over the copy other devices open",
    ),
    Mutant(
        "DK11", "revert", "src/sezam/vault/sync_pull.py",
        '                self._dek_mgr.unopened()):\n',
        '                False):\n',
        ("tests/test_sync_state_machine.py::test_sync_state_machine_full_resync_lies_about_a_new_key[check_token]",),
        "the server's good copy lies below the checkpoint and is never asked for",
    ),
    Mutant(
        "DK12", "revert", "src/sezam/vault/sync_pull.py",
        '                if dek_id not in foreign and not self._dek_mgr.does_not_open(dek_id) and (\n',
        '                if dek_id not in foreign and (\n',
        (DOKF + "test_a_new_device_gets_a_dead_key_and_then_one_that_opens[personal-None]",),
        "a personal folder's key pulled in a copy that does not open is taken for the account's root key, for good",
    ),
    Mutant(
        "DK13", "open", "src/sezam/vault/sync_resync.py",
        '            as_they_are = held_ids + dead + (\n',
        '            as_they_are = held_ids + (\n',
        (DOKF + "test_a_full_resync_beside_a_dead_key[opens nowhere]",),
        "a full resync writes over the row of a dead own key",
    ),
    Mutant(
        "DK14", "open", "src/sezam/vault/sync_resync.py",
        '            kept_dek_ids += self._own_deks_still_in_use([*own_wraps, *dead], kept_dek_ids)\n',
        '            kept_dek_ids += self._own_deks_still_in_use(list(own_wraps), kept_dek_ids)\n',
        (DOKF + "test_a_full_resync_beside_a_dead_key[opens nowhere]",),
        "a full resync deletes the row of a dead own key the server does not list",
    ),
    Mutant(
        "DK15", "open", "src/sezam/vault/sync_resync.py",
        '                    self._dek_mgr.reseal_own(dek_id, server_versions[dek_id])\n',
        '                    pass\n',
        (DOKF + "test_a_full_resync_beside_a_dead_key[opens here]",),
        "after a full resync no other device ever gets the key only this one opens",
    ),
    Mutant(
        "DK16", "revert", "src/sezam/vault/sync_state.py",
        '            if obj_id in dead:\n'
        '                continue',
        '            if False:\n'
        '                continue',
        (DOKF + "test_new_own_keys_beside_a_row_that_is_not_the_servers",),
        "one dead own key refuses new own keys for good",
    ),
    Mutant(
        "DK17", "revert", "src/sezam/vault/personal_root.py",
        '    except KeyDoesNotOpen:  # SPEC G4: what this device called it while it opened\n'
        '        personal = ',
        '    except KeyDoesNotOpen:\n'
        '        personal = False and ',
        (DOKF + "test_a_member_changes_his_password_beside_a_personal_folder_that_does_not_open",),
        "a member whose personal folder does not open can change no password while an item in it has its own key",
    ),
    Mutant(
        "DK18", "revert", "src/sezam/vault/personal_root.py",
        '            closed = closed or row\n'
        '            continue\n',
        '            continue\n',
        (DOKF + "test_a_new_device_gets_a_dead_key_and_then_one_that_opens[root-None]",),
        "a new device sends a second root beside the account's own, whose key does not open yet: everything below it is out of sight for good",
    ),
    Mutant(
        "DK19", "open", "src/sezam/vault/personal_root.py",
        '    return closed if team is None or teamlog.is_admin(team, db.get_meta("user_id")) else None\n',
        '    return closed\n',
        (DOKF + "test_a_members_new_device_takes_no_folder_that_does_not_open_for_its_root",),
        "a member takes for his root a top folder no key of his opens",
    ),
    Mutant(
        "DK20", "revert", "src/sezam/vault/dek.py",
        '                self.reseal_own(row["id"], max(row["version"], sent.get(row["id"]) or 0))\n',
        '                self.reseal_own(row["id"], row["version"])\n',
        (DOKF + "test_a_key_that_opens_here_again_goes_above_the_servers_dead_copy",),
        "a key that opens again is sent at the version of the server's dead copy and refused at every push",
    ),
    Mutant(
        "DK21", "revert", "src/sezam/vault/crud.py",
        '                if self._has_a_line(row["id"], whose):\n',
        '                if row["id"] in shared_tops:\n',
        (DOKF + "test_the_right_password_opens_everything_else[root-another password]",),
        "below a top folder that does not open every folder disappears",
    ),
    Mutant(
        "DK22", "revert", "src/sezam/vault/crud.py",
        '            own_tops |= {',
        '            _ = {',
        (DOKF + "test_a_new_device_gets_a_dead_key_and_then_one_that_opens[personal-None]",),
        "a top folder of this account's that does not open is not listed",
    ),
    Mutant(
        "DK23", "revert", "src/sezam/vault/crud.py",
        "SPEC G4: why_closed says it\n            missing = exc  #",
        "SPEC G4: why_closed says it\n            raise  #",
        (DOKF + "test_the_right_password_opens_everything_else[folder-another password]",),
        "the list of a folder that does not open is an error, not what still opens in it",
    ),
    Mutant(
        "DK24", "revert", "src/sezam/vault/crud.py",
        '        makes = [r for r in rows if self.opens_key(r["dek_id"]) or not self._db.fetchone(\n',
        '        makes = [r for r in rows if True or not self._db.fetchone(\n',
        (DOKF + "test_a_member_is_removed_beside_a_team_folder_that_does_not_open",),
        "after a member is removed one dead team key stops every sync of the admin",
    ),
    Mutant(
        "DK25", "revert", "src/sezam/vault/team_folders_home.py",
        '    except KeyDoesNotOpen:  # SPEC G4: they stay where they are\n'
        '        return []\n',
        '    except KeyDoesNotOpen:\n'
        '        raise\n',
        (DOKF + "test_team_folders_stay_where_they_are_while_the_top_key_does_not_open",),
        "a server restored from nothing is not filled again while the admin's top key does not open",
    ),
    Mutant(
        "DK26", "open", "src/sezam/mcp/broker.py",
        '            return {"id": node_id, "parent_id": None, "tier": 2, "ai_read_secret": False}\n',
        '            return {"id": node_id, "parent_id": None, "tier": 0, "ai_read_secret": False}\n',
        (DOKF + "test_ai_access_sees_the_rest_and_nothing_it_may_not",),
        "security: a folder whose rule cannot be read counts as open to AI programs",
    ),
    Mutant(
        "DK27", "revert", "src/sezam/mcp/broker.py",
        '        except (CryptoError, KeyError, ValueError):\n'
        '            return {"id": node_id,',
        '        except KeyError:\n'
        '            return {"id": node_id,',
        (DOKF + "test_ai_access_sees_the_rest_and_nothing_it_may_not",),
        "one folder that does not open stops AI access to everything",
    ),
    Mutant(
        "DK28", "revert", "src/sezam/cli.py",
        '        except (VaultSchemaRefused, KeyDoesNotOpen) as exc:\n',
        '        except VaultSchemaRefused as exc:\n',
        (DOKF + "test_a_session_the_shares_and_the_programs_open_it",),
        "the terminal answers with a traceback instead of the reason",
    ),
    Mutant(
        "DK29", "revert", "server/app/routers/sync.py",
        '                        admin_code is None and not obj.is_deleted and existing and existing[2] == user_id\n',
        '                        rotation is not None and admin_code is None and existing and existing[2] == user_id\n',
        (KCV + "test_a_former_admin_seals_the_folder_keys_he_made_again",),
        "a former admin's device that still opens his folder's key cannot replace the copy that opens nowhere, and every push of it is refused",
    ),
    Mutant(
        "DK30", "open", "web/static/js/app.js",
        '    if (webClosedFolders().has(parentRef)) {\n',
        '    if (false) {\n',
        (DOKP + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[folder]",),
        "the page seals into a folder that does not open with another key, where no device looks for it",
    ),
    Mutant(
        "DK31", "open", "web/static/js/app.js",
        '    if (webClosedFolders().has(node.id)) return false;\n',
        '',
        (DOKP + "test_a_folder_that_does_not_open_is_not_offered",),
        "the window offers a folder that does not open",
    ),
    Mutant(
        "DK32", "revert", "web/static/js/app.js",
        '        : !node._undecryptable || node.signer === state.userId;\n',
        '        : !node._undecryptable;\n',
        (DOKP + "test_a_folder_that_does_not_open_is_not_offered",),
        "below a top folder that does not open the window offers none of the folders that do",
    ),
    Mutant(
        "DK33", "revert", "web/static/js/app.js",
        "classList.toggle('hidden', !canEdit || !!entry._undecryptable);",
        "classList.toggle('hidden', !canEdit);",
        (DOKP + "test_an_item_that_does_not_open_is_not_typed_over",),
        "the page offers an empty form over an item that does not open; saved, the item is gone",
    ),
    Mutant(
        "DK34", "revert", "web/static/js/app.js",
        '    if (!opens && !held) return null;\n',
        '    if (!opens) return null;\n',
        (DOKP + "test_a_key_the_page_still_has_goes_with_the_new_password",),
        "a key only this tab still opens is lost with the new password",
    ),
    Mutant(
        "DK35", "revert", "web/static/js/app.js",
        '        if (state.allNodes.some(node => !node.parent_ref && node._undecryptable && node.signer === state.userId)) return 0;\n',
        '',
        (DOKP + "test_no_second_root_is_made_beside_one_that_does_not_open",),
        "the page makes a second root beside the admin's own that does not open",
    ),
    Mutant(
        "DK36", "revert", "web/static/js/app.js",
        "    if (closed.has(node.id)) displayName += ` ${escapeHtml(t('tree.does_not_open'))}`;\n",
        '',
        (DOKP + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[folder]",),
        "the page shows a folder that does not open as an empty one",
    ),
    Mutant(
        "DK37", "open", "mobile/lib/services/vault_service.dart",
        '    if (doesNotOpen(parentRef)) {\n      // What is in there',
        '    if (false) {\n      // What is in there',
        (DOKD + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[folder]",),
        "the phone seals into a folder that does not open with another key",
    ),
    Mutant(
        "DK38", "open", "mobile/lib/services/vault_service.dart",
        '    if (doesNotOpen(nodeId)) throw StateError(folderDoesNotOpen);\n',
        '',
        (DOKD + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[folder]",),
        "the phone deletes a folder with what is in it unseen",
    ),
    Mutant(
        "DK39", "revert", "mobile/lib/services/vault_service.dart",
        '          !own && !_folderDekIds.containsKey(id)) {\n',
        '          !_folderDekIds.containsKey(id)) {\n',
        (DOKD + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[root]",),
        "the phone does not show a top folder that does not open, nor what lies in it",
    ),
    Mutant(
        "DK40", "revert", "mobile/lib/services/vault_service.dart",
        '      _rootNodeId ??= id;\n',
        '',
        (DOKD + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[root]",),
        "the phone has no root while its own does not open: nothing below it shows",
    ),
    Mutant(
        "DK41", "revert", "mobile/lib/services/sync_service.dart",
        '        _vault.hasDeadOwnKeys;\n',
        '        false;\n',
        (DOKD + "test_a_key_damaged_on_the_phone_comes_from_the_server[folder]",),
        "the phone never asks for the server's good copy of a key damaged on it",
    ),
    Mutant(
        "DK42", "branch", "mobile/lib/services/sync_service.dart",
        '    if (ownKeysToo) _ownKeysAsked = true;\n',
        '',
        (DOKD + "test_everything_else_is_read_and_typed_and_the_folder_opens_again[folder]",),
        "the phone asks for everything from 0 at every sync while a key stays dead",
    ),
    Mutant(
        "DK43", "open", "web/static/js/app.js",
        "    const own = obj => !obj.signer || obj.signer === state.userId;\n    for (const node",
        "    const own = obj => obj.signer === state.userId;\n    for (const node",
        ("tests/test_review2_web_crit.py::test_own_unreadable_ancestor_still_fails_closed",),
        "a folder that does not open and whose signer is unknown is passed over, and what is typed goes under another key",
    ),
    Mutant(
        "DK44", "open", "web/static/js/app.js",
        '        if (existing?.parent_ref === parentRef && Number(existing.tier) === 2 && state.deks?.[existing.dekId]) return existing.dekId;\n',
        '',
        ("tests/test_page_dead_own_key.py::test_an_item_with_a_key_of_its_own_is_typed_in_a_folder_that_does_not_open[folder]",),
        'the page changes and deletes no item that opens in a folder that does not',
    ),
    Mutant(
        "DK45", "open", "web/static/js/app.js",
        'if (existing?.parent_ref === parentRef && Number(existing.tier) === 2 && state.deks?.[existing.dekId]) return',
        'if (Number(existing?.tier) === 2 && state.deks?.[existing.dekId]) return',
        ("tests/test_review_web.py::test_write_dek_follows_header_then_folder_then_root",),
        'an item moved into a folder that does not open takes its old key along',
    ),
    Mutant(
        "DK46", "open", "mobile/lib/services/vault_service.dart",
        "      if (_deks.containsKey(existingDekId)) return existingDekId!;\n",
        "",
        (DOKD + "test_an_item_with_a_key_of_its_own_is_typed_in_a_folder_that_does_not_open[folder]",),
        "the phone changes no item that opens in a folder that does not",
    ),
    Mutant(
        "DK47", "open", "web/static/js/app.js",
        "if (existing?.parent_ref === parentRef && Number(existing.tier) === 2 && state.deks?.[existing.dekId]) return",
        "if (existing?.parent_ref === parentRef && state.deks?.[existing.dekId]) return",
        ("tests/test_page_dead_own_key.py::test_another_key_that_opens_says_nothing_of_the_key_of_the_folder",),
        "a change is sealed under another key though nothing says which key its folder has",
    ),
    Mutant(
        "DK48", "revert", "src/sezam/vault/crud.py",
        '        return [folder_id, *(row["id"] for row in left), *(row["id"] for row in self._db.fetchall(\n',
        '        return [folder_id, *(row["id"] for row in left), *(row["id"] for row in [] and self._db.fetchall(\n',
        (DOKF + "test_the_old_top_folder_is_seen_when_its_key_opens_again",),
        "everything below the account's first top folder is out of sight for good once its key opens again",
    ),
    Mutant(
        "DK49", "open", "src/sezam/vault/crud.py",
        '            if not (self.does_not_open(row["id"]) or is_personal_root(self._db, self.dek_mgr, row["id"])))]\n',
        '            if not is_personal_root(self._db, self.dek_mgr, row["id"]))]\n',
        (DOKF + "test_the_old_top_folder_is_seen_when_its_key_opens_again",),
        "what lies below a top folder that does not open is listed twice",
    ),
    Mutant(
        "DK50", "revert", "src/sezam/vault/crud.py",
        '            if self._content_is_closed():\n'
        '                return  # SPEC G4: such a copy may be the last one that opens what this vault does not\n',
        '',
        (DOKF + "test_a_new_password_keeps_the_saved_copy_that_still_opens_the_key[before]",),
        "a new password deletes the last copy that opens a folder this vault does not open",
    ),
    Mutant(
        "DK51", "revert", "src/sezam/vault/crud.py",
        '            if self._content_is_closed():\n'
        '                return  # as above\n',
        '',
        (DOKF + "test_a_new_password_keeps_the_saved_copy_that_still_opens_the_key[after]",),
        "the first unlock with the new password deletes the last copy that opens a folder",
    ),
    Mutant(
        "DK52", "open", "src/sezam/vault/crud.py",
        '                    "node_id": row["node_id"],\n'
        '                    "name": meta.name,\n',
        '                    "name": meta.name,\n',
        (DOKF + "test_the_old_top_folder_is_seen_when_its_key_opens_again",),
        "an AI program is told the names of what lies in a top folder whose rule nobody can read",
    ),
    Mutant(
        "DK53", "open", "src/sezam/vault/crud.py",
        '            if not (self.does_not_open(row["id"]) or is_personal_root(self._db, self.dek_mgr, row["id"])))]\n',
        '            if not self.does_not_open(row["id"]))]\n',
        ("tests/test_r13_phone_member_shared_folder.py::test_a_root_that_became_a_personal_folder_is_no_root_of_the_laptops[last]",),
        "a root that became a personal folder is listed as that folder and, a second time, as part of the root",
    ),
    Mutant(
        "DK54", "revert", "src/sezam/vault/sync_resync.py",
        '            self._db.set_meta_json("foreign_dek_ids", sorted(\n'
        '                set(self._db.get_meta_json("foreign_dek_ids") or []) & retired_held.keys()))\n',
        '            self._db.set_meta_json("foreign_dek_ids", [])\n',
        (DOKF + "test_a_colleagues_key_is_not_taken_for_a_dead_one_of_mine",),
        "a colleague's private folder is named as one of the admin's own that does not open, for good",
    ),
    Mutant(
        "DK56", "revert", "src/sezam/vault/crud.py",
        "        return bool(self.closed() - {LOG_DETAILS})\n",
        "        return bool(self.closed())\n",
        (DOKF + "test_a_dead_key_of_the_log_keeps_no_copy_the_old_password_opens",),
        "with a dead key of the log every copy of an old password stays for good",
    ),
    Mutant(
        "DK55", "open", "src/sezam/vault/crud.py",
        """d.id = n.dek_id AND d.scope = 'root' "\n""",
        """d.id = n.dek_id "\n""",
        ("tests/test_r18_l7_member_lists_shared_folder.py::"
         "test_a_member_lists_and_finds_a_folder_shared_from_the_admin_root",),
        "a member sees each folder shared with him twice",
    ),
    Mutant(
        "UK01", "open", "src/sezam/teamlog.py",
        '    except (CryptoError, ValueError):\n        return False\n    return True\n\n\ndef key_recipients',
        '    except (CryptoError, ValueError):\n        return True\n    return True\n\n\ndef key_recipients',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served',),
        "a member whose public key takes nothing ends the admin's sync",
    ),
    Mutant(
        "UK02", "open", "src/sezam/teamlog.py",
        ' for r in _ask(state, "key_recipients", folder) if takes_a_key(r[1])]',
        ' for r in _ask(state, "key_recipients", folder)]',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served', SEAL + 'test_a_removal_beside_him_gives_everybody_else_the_next_key',),
        'he stays in the list each new folder key is sealed to',
    ),
    Mutant(
        "UK03", "revert", "src/sezam/teamlog.py",
        'if member.active and not takes_a_key(member.encryption_pk))',
        'if member.active and takes_a_key(member.encryption_pk))',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served',),
        'the wrong members are named as having no usable key',
    ),
    Mutant(
        "UK04", "revert", "src/sezam/crypto/envelope_crypto.py",
        '    if not takes_a_key(recipient_pk.hex()):\n',
        '    if False:\n',
        (SEAL + 'test_nothing_is_shared_with_him_or_handed_over_to_him',),
        "a share with him ends with 'Unexpected library error'",
    ),
    Mutant(
        "UK05", "open", "src/sezam/vault/key_change.py",
        '        if not teamlog.takes_a_key(encryption_pk.hex()):\n            return  #',
        '        if False:\n            return  #',
        (SEAL + 'test_a_new_folder_key_without_a_team_log_leaves_him_out',),
        "his public key stops the change of the account's own keys",
    ),
    Mutant(
        "UK06", "open", "src/sezam/vault/key_change.py",
        '        if not teamlog.takes_a_key(encryption_pk.hex()):\n            continue\n',
        '',
        (SEAL + 'test_what_waits_is_sealed_with_new_keys_for_everybody_else',),
        'new own keys are not taken over beside a grant of his that waits',
    ),
    Mutant(
        "UK07", "open", "src/sezam/vault/crud.py",
        '                    if not teamlog.takes_a_key(bytes(key_row["encryption_pk"]).hex()):\n',
        '                    if False:\n',
        (SEAL + 'test_a_new_folder_key_without_a_team_log_leaves_him_out',),
        'a removal without a team log ends at his public key',
    ),
    Mutant(
        "UK08", "open", "src/sezam/vault/sync_rekey.py",
        '\n                        or not takes_a_key(bytes(key_row["encryption_pk"]).hex())):\n',
        '):\n',
        (SEAL + 'test_a_waiting_grant_of_his_does_not_go_onto_the_next_key',),
        'a waiting grant of his ends the sync after a re-key',
    ),
    Mutant(
        "UK09", "open", "src/sezam/vault/rekey_abandon.py",
        '    if pin is None or not takes_a_key(bytes(pin["encryption_pk"]).hex()):\n',
        '    if pin is None:\n',
        (SEAL + 'test_a_re_key_given_up_leaves_him_out',),
        'a re-key cannot be given up beside a grant of his',
    ),
    Mutant(
        "UK10", "open", "src/sezam/vault/team_migration.py",
        '    if user_id in teamlog.without_a_usable_key(state):\n',
        '    if False:\n',
        (SEAL + 'test_nothing_is_shared_with_him_or_handed_over_to_him',),
        'the admin role goes to somebody who can be given no key',
    ),
    Mutant(
        "UK11", "open", "src/sezam/vault/sync_pull.py",
        '            result["unusable_keys"] = unusable\n',
        '            pass\n',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served',),
        'a pull leaves him out without a word',
    ),
    Mutant(
        "UK12", "open", "src/sezam/vault/revocation.py",
        '    lines += [(True, line) for line in result.get("unusable_keys") or []]\n',
        '',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served',),
        'a push leaves him out without a word',
    ),
    Mutant(
        "UK13", "branch", "src/sezam/vault/sync_common.py",
        '    if state is None or not teamlog.is_admin(state, me):\n        return []\n    return ["Warning: "',
        '    if state is None:\n        return []\n    return ["Warning: "',
        (SEAL + 'test_he_is_left_out_and_named_and_the_others_are_served',),
        'every member is warned at each sync of something only the admin can settle',
    ),
    Mutant(
        "UK14", "open", "server/app/models/schemas.py",
        '    invitation_token: str = Field(min_length=1, max_length=256)\n    username: Username\n    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: EncryptionKey\n',
        '    invitation_token: str = Field(min_length=1, max_length=256)\n    username: Username\n    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: str = Field(pattern=HEX_KEY)\n',
        (SEAL + 'test_no_request_brings_one[RegisterRequest]', SEAL + 'test_the_server_refuses_it_at_registration',),
        'an account registers with a public key nothing can be sealed to',
    ),
    Mutant(
        "UK15", "open", "server/app/models/schemas.py",
        'class BootstrapRequest(BaseModel):\n    username: Username\n    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: EncryptionKey\n',
        'class BootstrapRequest(BaseModel):\n    username: Username\n    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: str = Field(pattern=HEX_KEY)\n',
        (SEAL + 'test_no_request_brings_one[BootstrapRequest]',),
        "the first admin's account is made with such a key",
    ),
    Mutant(
        "UK16", "open", "server/app/models/schemas.py",
        '    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: EncryptionKey\n    key_epoch',
        '    signing_pk: str = Field(pattern=HEX_KEY)\n    encryption_pk: str = Field(pattern=HEX_KEY)\n    key_epoch',
        (SEAL + 'test_no_request_brings_one[RejoinRequest]',),
        'an account comes back with such a key',
    ),
    Mutant(
        "UK17", "open", "server/app/models/schemas.py",
        '    new_encryption_pk: EncryptionKey\n',
        '    new_encryption_pk: str = Field(pattern=HEX_KEY)\n',
        (SEAL + 'test_no_request_brings_one[IdentityRotation]',),
        'an account changes to such a key',
    ),
    Mutant(
        "UK18", "open", "server/app/team_log.py",
        '    if kind in ("member.add", "member.keys") and not history and not core.takes_a_key(data["encryption_pk"]):\n',
        '    if kind in ("member.keys",) and not history and not core.takes_a_key(data["encryption_pk"]):\n',
        (SEAL + 'test_the_log_of_the_server_asks_it_of_each_new_record[member.add]',),
        'an account an older server registered with such a key comes into the log',
    ),
    Mutant(
        "UK19", "open", "server/app/team_log.py",
        '    if kind in ("member.add", "member.keys") and not history and not core.takes_a_key(data["encryption_pk"]):\n',
        '    if kind in ("member.add",) and not history and not core.takes_a_key(data["encryption_pk"]):\n',
        (SEAL + 'test_the_log_of_the_server_asks_it_of_each_new_record[member.keys]',),
        'a member.keys record brings such a key into the log',
    ),
    Mutant(
        "UK20", "branch", "server/app/team_log.py",
        '    if kind in ("member.add", "member.keys") and not history and not core.takes_a_key(data["encryption_pk"]):\n',
        '    if kind in ("member.add", "member.keys") and not core.takes_a_key(data["encryption_pk"]):\n',
        (SEAL + 'test_the_log_of_the_server_asks_it_of_each_new_record[member.add]',),
        'a log that holds such a key is refused at a restore: the whole team is shut out',
    ),
    Mutant(
        "UK21", "open", "web/static/js/app.js",
        '        if (!takesAKey(recipientPk, _sodium)) continue;\n        const sealed',
        '        const sealed',
        (SEAL + 'test_the_admins_page_opens_beside_him',),
        "the admin's page does not open beside such a member",
    ),
    Mutant(
        "UK22", "open", "web/static/js/app.js",
        '                if (!takesAKey(recipientPk, _sodium)) continue;\n',
        '',
        (SEAL + 'test_the_admins_page_opens_beside_him',),
        'a removal on the page ends at his public key',
    ),
    Mutant(
        "UK23", "open", "web/static/js/app.js",
        '    if (unusable.length) lines.push(',
        '    if (false) lines.push(',
        (SEAL + 'test_the_admins_page_opens_beside_him',),
        'the page leaves him out without a word',
    ),
    Mutant(
        "UK24", "open", "src/sezam/vault/misplaced.py",
        '    readers = teamlog.readers(team, target)\n',
        '    readers = {row[0] for row in teamlog.key_recipients(team, target)}\n',
        (SEAL + "test_he_still_counts_as_a_reader[True]",),
        "an item is sealed with a key he holds from before, because his public key takes no new one",
    ),
)

IMP = "tests/test_an_import_names_what_it_leaves_out.py::"
HELD = "tests/test_what_is_held_is_listed.py::"

MUTANTS += (
    # What a program holds is listed, with a stand-in name when it does not open.
    Mutant(
        "WL1", "revert", "src/sezam/vault/sync_pull.py",
        '            self._folders_leave_a_strangers_key(team, foreign)\n',
        '',
        (HELD + "test_a_folder_moved_into_a_shared_one_is_in_everybodys_tree[the others synced before the move]",),
        'a private folder moved into a shared one stays on its private key at everybody who held its row: he sees none of its subfolders',
    ),
    Mutant(
        "WL2", "open", "src/sezam/vault/sync_pull.py",
        '            if row["dek_id"] in foreign and row["id"] not in team.folders:\n',
        '            if row["dek_id"] in foreign:\n',
        (HELD + "test_a_subfolder_with_a_key_of_its_own_stands_closed_until_it_is_shared_too",),
        'a shared folder in another one gets the key of the one above: it looks open to people who may not read it',
    ),
    Mutant(
        "WL3", "open", "src/sezam/vault/sync_pull.py",
        '            if row["dek_id"] in foreign and row["id"] not in team.folders:\n',
        '            if row["id"] not in team.folders:\n',
        ("tests/test_who_reads_it_before_and_after.py",),
        'a folder below a shared one leaves a key that opens here too, and what lies under that key is not found any more',
    ),
    Mutant(
        "WL4", "revert", "src/sezam/vault/crud.py",
        '                if whose is not None and missing is None and not whose',
        '                if whose is not None and node_id == self._db.get_meta("root_node_id") and not whose',
        (HELD + "test_what_does_not_open_stands_in_the_list_without_its_name",),
        'an item that does not open is left out without a word, in every folder but the root',
    ),
    Mutant(
        "WL5", "revert", "src/sezam/vault/whose.py",
        '            alone = whose == ANOTHERS or whose == THE_TEAMS and in_root\n',
        '            alone = whose in (ANOTHERS, THE_TEAMS) and in_root\n',
        (HELD + "test_what_a_colleague_puts_in_a_folder_he_took_home_has_no_line[Bob-for his own]",),
        "what a colleague puts, for himself, in a folder he took home has a line at everybody whose change to it waits",
    ),
    Mutant(
        "WL6", "revert", "src/sezam/vault/crud.py",
        '        entries = self.list_entries(node_id, closed=True)\n        all_items = (\n',
        '        entries = self.list_entries(node_id)\n        all_items = (\n',
        (HELD + "test_what_does_not_open_stands_in_the_list_without_its_name",),
        "'sezam list' leaves out an item that does not open",
    ),
    Mutant(
        "WL7", "open", "src/sezam/vault/crud.py",
        '    def list_entries(self, node_id: str, closed: bool = False) -> list[dict]:\n',
        '    def list_entries(self, node_id: str, closed: bool = True) -> list[dict]:\n',
        (HELD + "test_an_ai_agent_sees_nothing_of_what_does_not_open",),
        'an AI agent is shown items whose own rule for it nobody can read',
    ),
    Mutant(
        "WL8", "branch", "src/sezam/vault/crud.py",
        '                if whose is not None and missing is None and not whose',
        '                if whose is not None and not whose',
        (HELD + "test_a_subfolder_with_a_key_of_its_own_stands_closed_until_it_is_shared_too",),
        'each item in a folder that does not open is told once more, one line each',
    ),
    Mutant(
        "WL9", "revert", "src/sezam/gui/main_window.py",
        '        entries = self._vault.list_entries(node_id, closed=True)\n',
        '        entries = self._vault.list_entries(node_id)\n',
        (HELD + "test_the_window_shows_what_does_not_open",),
        'the tree of the window leaves out an item that does not open',
    ),
    Mutant(
        "WL10", "revert", "src/sezam/gui/entry_detail.py",
        '        entries = vault.list_entries(node_id, closed=True)\n',
        '        entries = vault.list_entries(node_id)\n',
        (HELD + "test_the_window_shows_what_does_not_open",),
        'the window counts one item less in the folder than it holds',
    ),
    Mutant(
        "WL11", "revert", "src/sezam/vault/crud.py",
        '        return [folder_id, *(row["id"] for row in left), *(',
        '        return [folder_id, *(',
        (HELD + "test_what_was_put_into_a_folder_while_it_was_deleted_is_seen[an item-moved]",),
        'an item somebody put into a folder while it was deleted elsewhere stands in no tree',
    ),
    Mutant(
        "WL12", "branch", "src/sezam/vault/crud.py",
        '            extra = sorted((own_tops | shared_tops) - {root_id} - {row["id"] for row in rows})\n',
        '            extra = sorted((own_tops | shared_tops) - {root_id})\n',
        (HELD + "test_what_was_put_into_a_folder_while_it_was_deleted_is_seen[a folder-moved]",),
        'a folder that lives on in a deleted one is listed twice',
    ),
    Mutant(
        "WL13", "branch", "src/sezam/vault/crud.py",
        '            if row is None or row["is_deleted"]:  # what is left in a deleted folder stands in the root\n',
        '            if row is None:\n',
        (HELD + "test_what_was_put_into_a_folder_while_it_was_deleted_is_seen[an item-moved]",),
        'the search gives a path that leads nowhere for what was left in a deleted folder',
    ),
    Mutant(
        "WL14", "revert", "src/sezam/vault/crud.py",
        '                    parts.append(_sealed_folder_name(current, shared_top))  # as list_nodes names it\n',
        '                    parts.append(_sealed_folder_name(current) if shared_top else "?")\n',
        (HELD + "test_what_does_not_open_stands_in_the_list_without_its_name",),
        'the search gives a path that leads nowhere for an item in a folder whose name does not open',
    ),
    Mutant(
        "WL15", "revert", "src/sezam/vault/crud.py",
        'is_his(r, whose) and not self._has_a_line(r["parent_id"], whose)]\n',
        'is_his(r, whose) and not self._opens_node(r["parent_id"]) and not self.does_not_open(r["parent_id"])]\n',
        (HELD + "test_a_folder_in_one_that_does_not_open_is_listed_once",),
        'a folder in one that does not open is listed twice, there and in the root',
    ),
    Mutant(
        "WL16", "open", "src/sezam/vault/crud.py",
        ' if below is None else not whose.anothers_alone(below, root_id)\n',
        ' if below is None else True\n',
        (HELD + "test_a_folder_of_the_team_he_may_not_read_is_no_business_of_his",),
        "what lives on in a deleted folder of the team is listed at people who never could read that folder",
    ),
    Mutant(
        "WL17", "open", "src/sezam/vault/crud.py",
        '            if folder_id == root_id or row["is_deleted"]:  #',
        '            if folder_id == root_id:  #',
        (HELD + "test_what_lives_on_with_a_key_of_its_own_below_a_deleted_folder_is_seen",),
        'a shared folder that lives on in a deleted one whose key is not here stands nowhere',
    ),
    Mutant(
        "WL18", "revert", "src/sezam/vault/crud.py",
        '        while folder_id not in seen:\n            seen.add(folder_id)\n            row = self._db.fetchone(\n                "SELECT id, parent_id, encrypted_meta, is_deleted',
        '        while True:\n            seen.add(folder_id)\n            row = self._db.fetchone(\n                "SELECT id, parent_id, encrypted_meta, is_deleted',
        (HELD + "test_folders_that_lie_in_each_other_end_no_listing",),
        'two folders that lie in each other hang the list for good',
    ),
    Mutant(
        "WL19", "revert", "src/sezam/vault/whose.py",
        '        } | {folder for folder in (team.folders if team is not None else ()) if me in teamlog.readers(team, folder)}\n',
        '        }\n',
        (HELD + "test_a_shared_folder_that_waits_for_its_key_does_not_vanish[nothing typed]",),
        'a shared folder vanishes from the tree of a member while its new key is on the way',
    ),
    Mutant(
        "WL20", "open", "src/sezam/vault/whose.py",
        'if me in teamlog.readers(team, folder)}\n',
        '}\n',
        (HELD + "test_a_folder_of_the_team_he_may_not_read_is_no_business_of_his",),
        "every folder of the team stands in everybody's tree",
    ),
    Mutant(
        "WL21", "revert", "src/sezam/vault/whose.py",
        '            f"WHERE is_deleted = 0 AND {outbox.queued(\'t\')} UNION ALL "\n',
        '            f"WHERE 0 AND {outbox.queued(\'t\')} UNION ALL "\n',
        (HELD + "test_what_he_typed_is_seen_while_the_log_of_the_team_is_refused[an item]",),
        'an item typed in a shared folder and not sent stands nowhere while the log of the team is refused',
    ),
    Mutant(
        "WL22", "revert", "src/sezam/vault/whose.py",
        '            f"WHERE is_deleted = 0 AND {outbox.queued(\'t\')}") if',
        '            f"WHERE 0 AND {outbox.queued(\'t\')}") if',
        (HELD + "test_what_he_typed_is_seen_while_the_log_of_the_team_is_refused[a folder]",),
        'a folder made in a shared one and not sent stands nowhere while the log of the team is refused',
    ),
    Mutant(
        "WL23", "branch", "src/sezam/cli.py",
        '    skipped["entries"] += live + left_there - len(entries)\n',
        '    skipped["entries"] += live - len(entries)\n',
        (HELD + "test_what_was_put_into_a_folder_while_it_was_deleted_is_seen[an item-moved]",),
        'what was left in a deleted folder hides from the export that something else does not open',
    ),
    Mutant(
        "WL24", "revert", "src/sezam/vault/sync_state.py",
        '                "WHERE f.is_deleted = 0 AND f.parent_id IS NOT NULL"\n',
        '                "WHERE 0"\n',
        (HELD + "test_what_was_put_into_a_folder_while_it_was_deleted_is_seen[a folder-typed on]",),
        'what is typed in a folder that lives on in a deleted one is refused on every push',
    ),
    Mutant(
        "WL25", "open", "src/sezam/cli.py",
        '            skipped["folders"] += 1  # what opens',
        '            pass  # what opens',
        ("tests/test_r13_member_export.py::test_a_shared_folder_no_longer_hides_a_folder_left_out[csv]",),
        'an export that lost the name of a folder says that it is complete',
    ),
    Mutant(
        "WL26", "open", "src/sezam/cli.py",
        '        if hidden_from_ai(entry["node_id"]):',
        '        if folder_tier == 2:',
        (HELD + "test_what_does_not_open_stands_in_the_list_without_its_name",),
        'an AI agent may see, after an import, what a folder hid from it whose name and rule are lost',
    ),
    Mutant(
        "WL27", "open", "src/sezam/vault/whose.py",
        '            "SELECT id, encrypted_meta, parent_id, id FROM nodes t "\n',
        '            "SELECT id, encrypted_meta, parent_id, parent_id FROM nodes t "\n',
        (HELD + "test_what_he_typed_is_seen_while_the_log_of_the_team_is_refused[a folder]",),
        "a folder made in a shared one and not sent gives the folder it lies in a line, and has none itself",
    ),
    Mutant(
        "WL28", "open", "src/sezam/vault/crud.py",
        '            if self._is_his(row, whose):\n',
        '            if row["id"] in whose.mine:\n',
        (HELD + "test_a_members_private_folder_moved_into_a_shared_one_is_in_the_admins_tree[he syncs after it only]",),
        "each folder in a member's private one is listed twice, there and in the root",
    ),
    Mutant(
        "WL29", "open", "src/sezam/vault/crud.py",
        ') if self._is_his(r, whose) and',
        ') if self._opens_node(r["id"]) and',
        (HELD + "test_a_shared_folder_that_waits_for_its_key_does_not_vanish[something typed]",),
        "a shared folder whose new key is on the way vanishes, with what was typed in it",
    ),
    Mutant(
        "WL30", "revert", "src/sezam/vault/crud.py",
        '                    shared_top = bool(parent_id) and self._has_a_line(',
        '                    shared_top = False and self._has_a_line(',
        (HELD + "test_a_strangers_folder_hung_in_the_root_is_not_listed",),
        "the search gives a path that leads nowhere for an item in a folder shared out of a private one",
    ),
    # Whose is what does not open: the key of its name says it (whose.py), and an export asks the broker.
    Mutant(
        "WL31", "open", "src/sezam/vault/whose.py",
        '            alone = whose == ANOTHERS or whose == THE_TEAMS and in_root\n',
        '            alone = whose == ANOTHERS\n',
        (HELD + "test_a_folder_of_the_team_he_may_not_read_is_no_business_of_his",),
        "what a pull hung in the root out of a shared folder he may not read has a line there",
    ),
    Mutant(
        "WL32", "open", "src/sezam/vault/whose.py",
        '            alone = in_root and row["id"] in (self._db.get_meta_json(REATTACHED_META) or {})\n',
        '            alone = False\n',
        (HELD + "test_a_folder_the_server_leaves_out_brings_no_line_for_what_lies_in_it[the folder and its key]",),
        "a server that leaves out a colleague's private folder and its key brings what lies in it into the list",
    ),
    Mutant(
        "WL33", "revert", "src/sezam/vault/whose.py",
        '            alone = in_root and row["id"] in (self._db.get_meta_json(REATTACHED_META) or {})\n',
        '            alone = in_root\n',
        (HELD + "test_an_item_that_may_be_his_is_never_hidden",),
        "an own item in the root is left out without a word when its key is not here",
    ),
    Mutant(
        "WL34", "open", "src/sezam/vault/crud.py",
        ' or not whose.anothers_alone(row, row["parent_id"]) and self._opens_node(row["id"])\n',
        ' or self._opens_node(row["id"])\n',
        (HELD + "test_what_a_colleague_puts_in_a_folder_he_took_home_has_no_line[Bob-for his own]",),
        "a colleague's private folder looks open where it hangs here, and what is typed in it is never sent",
    ),
    Mutant(
        "WL35", "open", "src/sezam/vault/crud.py",
        '            if whose.anothers_alone(row, row["parent_id"]):\n                return False\n',
        '',
        (HELD + "test_what_a_colleague_puts_in_a_folder_he_took_home_has_no_line[Bob-for his own]",),
        "a colleague's private folder has a line in a folder he took home and something of mine waits in",
    ),
    Mutant(
        "WL36", "open", "src/sezam/vault/whose.py",
        'if not self.anothers_alone(row, row["place"])\n',
        'if row\n',
        (HELD + "test_what_a_colleague_puts_in_a_folder_he_took_home_has_no_line[Bob-for his own]",),
        "a colleague's private rows get lines when they wait to be sent from here again",
    ),
    Mutant(
        "WL37", "revert", "src/sezam/vault/whose.py",
        '            return THE_TEAMS if named or self._team is None else ANOTHERS\n',
        '            return THE_TEAMS if named else ANOTHERS\n',
        (HELD + "test_what_he_typed_is_seen_while_the_log_of_the_team_is_refused[an item]",),
        "while the log of the team is refused, what does not open in a shared folder is left out without a word",
    ),
    Mutant(
        "WL38", "revert", "src/sezam/vault/whose.py",
        '            self._dek_mgr.unlock_dek(key)\n            return HIS\n',
        '            self._dek_mgr.unlock_dek(key)\n',
        (HELD + "test_an_item_that_may_be_his_is_never_hidden",),
        "an item of a shared folder with a damaged name vanishes when a pull hung it in the root",
    ),
    Mutant(
        "WL39", "open", "src/sezam/mcp/broker.py",
        '            return node is not None and (self._hides(node) or hidden(node["parent_id"]))\n',
        '            return node is not None and self._hides(node)\n',
        (HELD + "test_an_export_and_import_opens_nothing_to_an_ai_agent",),
        "after an export and import an AI agent sees what lay below a folder closed to it",
    ),
    Mutant(
        "WL40", "revert", "src/sezam/vault/sync_pull.py",
        '                        (shared, row["id"]))\n',
        '                        (row["parent_id"], row["id"]))\n',
        (HELD + "test_an_inner_folder_older_than_the_one_it_lies_in_is_open_after_one_sync",),
        "a moved folder takes the key the folder above it still has: it opens only after one more sync",
    ),
    Mutant(
        "WL41", "revert", "src/sezam/vault/crud.py",
        '            "OR EXISTS (SELECT 1 FROM nodes n WHERE n.parent_id = f.id AND n.is_deleted = 0)) ORDER BY id")\n',
        '            ") ORDER BY id")\n',
        (HELD + "test_a_folder_whose_key_is_dead_is_seen_when_it_lives_on_in_a_deleted_one",),
        "a folder whose key is dead stands nowhere once the folder it lies in is deleted",
    ),
    Mutant(
        "WL42", "revert", "src/sezam/importers/into_vault.py",
        '        return None if item["tier"] == 2 and self.shared(folder)',
        '        return None if False and self.shared(folder)',
        (HELD + "test_bob_takes_back_what_he_saved[skip]",
         HELD + "test_the_admin_takes_back_a_shared_folder_closed_to_an_ai_agent"),
        "nothing of a shared folder comes back from a member's own export",
    ),
    Mutant(
        "WL43", "open", "src/sezam/importers/into_vault.py",
        ' and self.hidden_from_ai(folder) else item["tier"]\n',
        ' else item["tier"]\n',
        (HELD + "test_an_item_closed_to_an_ai_agent_does_not_come_back_open",),
        "an item the file calls closed to an AI agent goes into a shared folder the agent sees",
    ),
    Mutant(
        "WL44", "revert", "src/sezam/cli.py",
        '    skipped["entries"] += live + left_there - len(entries)\n',
        '    skipped["entries"] += live - sum(1 for entry in entries if entry["node_id"] == node_id)\n',
        (HELD + "test_the_export_counts_what_does_not_open_in_a_deleted_folder",),
        "the export says it is whole although an item left in a deleted folder does not open",
    ),
    Mutant(
        "WL45", "revert", "src/sezam/vault/crud.py",
        ' and not whose.anothers_alone(row, node_id):\n',
        ' and not whose.anothers_alone(row, self._db.get_meta("root_node_id")):\n',
        (HELD + "test_an_item_of_the_team_that_does_not_open_has_a_line_in_a_folder_that_does",),
        "an item of the team that does not open vanishes from a shared folder that does",
    ),
    Mutant(
        "WL46", "revert", "src/sezam/vault/whose.py",
        '        return alone and not self._opens_by_itself(row["id"])\n',
        '        return alone\n',
        (HELD + "test_an_own_folder_that_opens_is_listed_when_the_one_above_it_was_left_out",),
        "an own folder whose items open stands nowhere when the server leaves out the folder above it",
    ),
    Mutant(
        "WL47", "revert", "src/sezam/vault/whose.py",
        '        return alone and not self._opens_by_itself(row["id"])\n',
        '        return alone and (whose != NOBODY_KNOWS or not self._opens_by_itself(row["id"]))\n',
        (HELD + "test_what_an_admin_before_her_shared_stands_in_her_tree[the one she had]",),
        "a folder the admin before her shared out of his private one stands nowhere in the tree of who is admin now",
    ),
    Mutant(
        "WL48", "revert", "mobile/lib/services/vault_service.dart",
        '        trusted &&\n        _encryptionSecretKey != null &&\n        _encryptionPublicKey != null) {\n',
        '        await readConfirmedTeamGenesis(_userId!) == team.genesisHash &&\n'
        '        _encryptionSecretKey != null &&\n        _encryptionPublicKey != null) {\n',
        ("tests/test_the_founder_is_not_the_admin.py::test_a_founder_reads_what_the_next_admin_seals_for_her[phone]",),
        "the phone of who founded the team opens no folder whose key another admin sealed for her",
    ),
)

# Guards for package X (docs/SIMPLIFICATION.md, step 4): stories a person lives
# through, green before and after the old recovery after a loss is taken out.
# Each of these breaks the one line its guard is about.
GX_H = "tests/test_guard_held_back.py::"
GX_R = "tests/test_guard_removals.py::"
GX_B = "tests/test_guard_after_a_backup.py::"
GX_S = "tests/test_guard_on_the_server.py::"

MUTANTS += (
    Mutant(
        "GX1", "revert", "src/sezam/vault/sync_apply.py",
        'if not dek_id or not self._db.fetchone("SELECT 1 FROM deks WHERE id = ?", (dek_id,)):',
        "if not dek_id:",
        (GX_H + "test_a_share_whose_key_is_kept_back_stops_no_pull",),
        "a share that comes without its key stops the whole pull",
    ),
    Mutant(
        "GX2", "revert", "src/sezam/vault/sync_rekey.py",
        ' or row["id"] in not_served):',
        "):",
        (GX_H + "test_a_folder_left_out_of_the_whole_list_starts_nothing",),
        "the desktop seals a folder again that the server only left out of its list",
    ),
    Mutant(
        "GX3", "revert", "src/sezam/vault/sync_writers.py",
        "if obj_id not in in_batch and _sealing_dek_id(obj) in team.dek_index",
        "if False",
        (GX_H + "test_a_folder_that_comes_before_the_log_names_its_key_shows_by_itself[desktop]",),
        "desktop: what came before the log named its key stays hidden until everything is downloaded again",
    ),
    Mutant(
        "GX4", "revert", "mobile/lib/services/team_log_client.dart",
        " ||\n        _keyNowKnown(Map<String, dynamic>.from(obj), team))",
        ")",
        (GX_H + "test_a_folder_that_comes_before_the_log_names_its_key_shows_by_itself[phone]",),
        "phone: what came before the log named its key stays hidden until everything is downloaded again",
    ),
    Mutant(
        "GX5", "revert", "web/static/js/app.js",
        "        plan = webTeamRekeyPlan(team, revokedUserId, _sodium, true);\n",
        "",
        (GX_R + "test_an_account_the_log_never_named_stays_out[page]",),
        "page: somebody removed before the log named him is let in by another computer later",
    ),
    Mutant(
        "GX23", "open", "src/sezam/vault/revocation.py",
        "            _remove_unnamed(vault, client, team, user_id)\n",
        "            client.revoke_user(user_id)\n",
        (GX_R + "test_an_account_the_log_never_named_stays_out[desktop]",),
        "desktop: somebody removed before the log named him is let in by another computer later",
    ),
    Mutant(
        "GX6", "revert", "src/sezam/vault/sync_resync.py",
        """            for table, kept in resync_went_back.keep_of_a_writer_out(
                    self, accepted, unauthorized, server_copies).items():
""",
        "            for table, kept in ():\n",
        (GX_R + "test_what_a_removed_writer_sent_last_stays_with_whoever_took_it[desktop]",),
        "desktop: what a colleague typed just before the removal is gone for everybody",
    ),
    Mutant(
        "GX7", "revert", "web/static/js/app.js",
        "    if (await sendItemsAfterTheirKeys(_sodium, webHeldOfWritersOut(_sodium))) {\n",
        "    if (await sendItemsAfterTheirKeys(_sodium, [])) {\n",
        (GX_R + "test_what_a_removed_writer_sent_last_stays_with_whoever_took_it[page]",),
        "page: what a colleague typed just before the removal is gone for everybody",
    ),
    Mutant(
        "GX8", "revert", "server/app/team_log.py",
        '        if not step["readded"]:\n',
        "        if True:\n",
        (GX_S + "test_somebody_let_in_again_keeps_his_public_links",),
        "somebody let in again in one step loses the links he sent to customers",
    ),
    Mutant(
        "GX9", "open", "server/app/team_log.py",
        '        if not step["readded"]:\n',
        "        if False:\n",
        (GX_S + "test_somebody_let_in_again_keeps_his_public_links",),
        "the public links of somebody removed for good still open",
    ),
    Mutant(
        "GX10", "open", "src/sezam/vault/pending_states.py",
        "    outbox.replace_items(db, outbox.REVOKE, [(user_id, None) for user_id in queue])\n",
        "    outbox.replace_items(db, outbox.REVOKE, [])\n",
        (GX_B + "test_a_removal_that_was_not_finished_is_finished_after_the_loss[drops the re-key]",),
        "a removal cut before the folder's new key is forgotten: the removed person keeps the folder's key",
    ),
    Mutant(
        "GX11", "revert", "src/sezam/vault/crud.py",
        "            self.dek_mgr.rewrap_all_deks(new_kek, bump_version=key_epoch is None)\n            from ..crypto.aead",
        "            from ..crypto.aead",
        (GX_B + "test_connect_after_a_lost_change_of_keys_shuts_nobody_out",),
        "'connect' after a lost change of keys: the folder keys stay under a password key this computer no longer has",
    ),
    Mutant(
        "GX12", "revert", "src/sezam/vault/snapshots.py",
        '        staged.set_meta(RESEND_LOST_META, "1")\n',
        "",
        (GX_B + "test_a_copy_saved_after_the_loss_can_be_restored",),
        "a saved copy taken back after a loss never goes out, and the next download drops what is in it",
    ),
    Mutant(
        "GX13", "revert", "mobile/lib/services/sync_service.dart",
        "        ? const <Uint8List>[]\n        : await _accountSigningKeys();\n    final held = [",
        "        ? const <Uint8List>[]\n        : [_vault.signingPublicKey!];\n    final held = [",
        (GX_B + "test_the_phones_saved_copy_has_what_an_earlier_key_signed",),
        "the file the phone saves before it takes the server's state lacks what an earlier key signed",
    ),
)


GX_P = "tests/test_guard_server_put_back.py::"
GX_W = "tests/test_guard_an_ordinary_week.py::"

MUTANTS += (
    Mutant(
        "GX14", "revert", "src/sezam/vault/sync_push.py",
        '            body["check_token"] = anchor_token\n',
        '            del body["check_seq"]\n',
        (GX_P + "test_a_device_says_it_opens_and_keeps_what_was_typed[desktop-items]",),
        "desktop: the first change sent after a loss goes on top of the older data, and nobody notices the loss",
    ),
    Mutant(
        "GX15", "revert", "src/sezam/vault/sync_resync.py",
        "        self._db.backup(exported)\n        logger.warning(\"Full resync: this device's copy saved to %s\", exported)\n",
        "",
        (GX_P + "test_a_device_says_it_opens_and_keeps_what_was_typed[desktop-items]",),
        "desktop: 'take the server's state' saves no copy, and what was typed is gone",
    ),
    Mutant(
        "GX16", "revert", "mobile/lib/services/sync_service.dart",
        "    if (!fullResync && gate == 'head_behind') {\n",
        "    if (!fullResync && gate == 'head_ahead') {\n",
        (GX_P + "test_a_device_says_it_opens_and_keeps_what_was_typed[phone-items]",),
        "phone: it takes a server that lost data for a good one and says nothing",
    ),
    Mutant(
        "GX17", "revert", "src/sezam/vault/crud.py",
        "            self.dek_mgr.rewrap_all_deks(new_kek, bump_version=key_epoch is None)\n            from ..crypto.aead",
        "            from ..crypto.aead",
        (GX_P + "test_a_password_changed_since_the_backup_shuts_nobody_out[desktop]",),
        "desktop: once the server's older password is taken over, nothing in the vault opens",
    ),
    Mutant(
        "GX18", "revert", "web/static/js/app.js",
        "        encrypted_dirty_state: bytesToHex(packed), kdf: state.kdf || null,\n",
        "        encrypted_dirty_state: '', kdf: state.kdf || null,\n",
        (GX_P + "test_a_member_the_backup_does_not_know_keeps_what_was_typed[page]",),
        "page: what waited is not in the browser any more after it was closed",
    ),
    Mutant(
        "GX19", "revert", "src/sezam/vault/team_log_state.py",
        "        confirmed_genesis=db.get_meta(CONFIRMED_GENESIS_META),\n        user_id=user_id,\n",
        "        confirmed_genesis=None,\n        user_id=user_id,\n",
        (GX_P + "test_a_new_device_has_the_state_of_the_backup_and_goes_on[desktop]",),
        "a new computer of a member does not trust the team's log, and shows him nothing of the team",
    ),
    Mutant(
        "GX20", "revert", "server/app/routers/sync.py",
        "                    accepted.append(PushObjectResult(id=obj.id, commit_seq=None))\n\n                else:\n",
        "                    conflicts.append(PushObjectResult(id=obj.id, error=\"conflict\", server_version=existing[0],\n"
        "                                                      server_payload_hash=existing[1]))\n\n                else:\n",
        (GX_W + "test_an_ordinary_week",),
        "a change whose answer got lost is a question when it is sent again",
    ),
    Mutant(
        "GX21", "revert", "server/app/routers/sync.py",
        "                    accepted.append(PushObjectResult(id=obj.id, commit_seq=None))\n\n                else:\n",
        "                    conflicts.append(PushObjectResult(id=obj.id, error=\"conflict\", server_version=existing[0],\n"
        "                                                      server_payload_hash=existing[1]))\n\n                else:\n",
        (GX_W + "test_the_admin_role_goes_to_a_colleague_for_a_week_and_comes_back",),
        "the same in a week with a stand-in admin",
    ),
    Mutant(
        "GX22", "open", "src/sezam/vault/sync_apply.py",
        "                own_to_removed = unnamed_removal.goes_with_their_rekey(self, team, created_by, user_id, dek_id)\n",
        "                own_to_removed = False\n",
        (GX_R + "test_her_other_computer_finishes_the_removal",),
        "a removal cut short on one computer is not finished by the other: the removed person keeps the folder's key",
    ),
)


# The page after a loss of server data, and after "No" to its question.
PNT = "tests/test_page_sends_nothing_after_no.py::"

MUTANTS += (
    Mutant(
        "PN1", "revert", "web/static/js/app.js",
        "        if (state.serverWentBack) throw Object.assign(",
        "        if (false) throw Object.assign(",
        (PNT + "test_a_removal_that_waited_does_not_go_out_after_no",),
        "after 'No' the page goes on sending to the server that went back",
    ),
    Mutant(
        "PN2", "revert", "web/static/js/app.js",
        "        body = { ...body, check_seq: seen, check_token: token };\n",
        "",
        (PNT + "test_the_first_save_after_the_loss_does_not_go_out_either",),
        "the first save after a loss goes on top of the older data, and then nobody notices the loss any more",
    ),
    Mutant(
        "PN3", "open", "web/static/js/app.js",
        "    const sends = options.method === 'POST' && ['/api/sync', '/api/sync/stage', '/api/team-log'].includes(path);\n",
        "    const sends = options.method === 'POST' && ['/api/sync', '/api/sync/stage'].includes(path);\n",
        (PNT + "test_a_removal_that_waited_does_not_go_out_after_no",),
        "after 'No' the page still changes the team",
    ),
    Mutant(
        "PN4", "revert", "web/static/js/app.js",
        "    state.serverWentBack = null;  // this pull fits what the browser knew, or she took the server's state\n",
        "",
        (PNT + "test_a_server_that_has_its_data_again_gets_all_that_waited",),
        "the server is right again and what was typed never goes out",
    ),
    Mutant(
        "PN5", "revert", "web/static/js/app.js",
        "        if (err?.code === 'history_changed') {  // the pull that ends this round asks\n",
        "        if (false) {\n",
        (PNT + "test_the_first_save_after_the_loss_does_not_go_out_either",),
        "the page passes on the server's refusal and asks nothing: no way out is named",
    ),
    Mutant(
        "PN6", "open", "web/static/js/app.js",
        "        if (teamChange && state.teamLogRefusal) throw webStays(state.teamLogRefusal.message);\n",
        "",
        (PNT + "test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go",),
        "a change of the team goes into a log this browser refuses",
    ),
    Mutant(
        "PN7", "revert", "web/static/js/app.js",
        "        const teamChange = path === '/api/team-log' || body?.team_log?.length;\n",
        "        const teamChange = true;\n",
        (PNT + "test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go",),
        "a damaged log keeps every private text in the browser for good",
    ),
    Mutant(
        "PN8", "revert", "web/static/js/app.js",
        " && !err.syncUnitTooLarge && !err.webStays) throw err;",
        " && !err.syncUnitTooLarge) throw err;",
        (PNT + "test_a_removal_that_waited_does_not_go_out_after_no",),
        "a removal that waited is refused again and again although the server is right again",
    ),
    Mutant(
        "PN9", "revert", "web/static/js/app.js",
        "        if (err?.wentBack && unread) continue;  // the pull says it below\n",
        "",
        (PNT + "test_the_first_save_after_the_loss_does_not_go_out_either",),
        "the page says the same long sentence twice",
    ),
    Mutant(
        "PN10", "revert", "web/static/js/app.js",
        "        .concat(state.serverWentBack ? [t('sync.rollback_cancelled')] : [])\n",
        "",
        (PNT + "test_after_no_nothing_on_the_server_changes",),
        "the bar only says that something was not sent, not why nor what to do",
    ),
    Mutant(
        "PN11", "open", "web/static/js/app.js",
        "    if (objects.length) await exportWebDirtyObjects(objects);\n"
        "    if (queued.length || conflicts.length)",
        "    if (objects.length) await exportWebDirtyObjects(objects.filter(obj => obj.object_type !== 'entry'));\n"
        "    if (queued.length || conflicts.length)",
        ("tests/test_sync_state_machine.py::test_sync_state_machine_server_lies_to_the_web_in_a_field",),
        "the file of a 'Yes' to a server that lied lacks the items, and the random test takes them for saved",
    ),
    Mutant(
        "PN12", "revert", "web/static/js/app.js",
        "    if (state.teamLogRefusal) throw state.teamLogRefusal;\n"
        "    if (!webIsAdmin()) throw teamLogRefusedError(",
        "    if (!webIsAdmin()) throw new Error(",
        (PNT + "test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go",),
        "a removal waits for the log, and every Retry stops there: a private text typed offline never goes out",
    ),
    Mutant(
        "PN18", "revert", "web/static/js/app.js",
        "    if (!webIsAdmin()) throw teamLogRefusedError('this account is not an admin in the team log');\n"
        "    if (!state.syncObjects ||",
        "    if (!webIsAdmin() || !state.syncObjects ||",
        (PNT + "test_a_removal_she_may_not_do_any_more_keeps_no_text_back",),
        "she is no admin any more, a removal of hers still waits, and what she typed offline never goes out",
    ),
    Mutant(
        "PN13", "open", "web/static/js/app.js",
        "    const sends = options.method === 'POST' && ['/api/sync', '/api/sync/stage', '/api/team-log'].includes(path);\n",
        "    const sends = options.method === 'POST' && ['/api/sync', '/api/team-log'].includes(path);\n",
        (PNT + "test_a_change_too_big_for_one_request_sends_no_part_either",),
        "after 'No' the parts of a large change still go to the server",
    ),
    Mutant(
        "PN14", "revert", "web/static/js/app.js",
        "    if (sends && path === '/api/sync' && seen > 0 && token && !body.check_token) {\n",
        "    if (sends && path === '/api/sync' && !body.atomic_batch && seen > 0 && token && !body.check_token) {\n",
        (PNT + "test_the_first_new_folder_after_the_loss_does_not_go_out_either",),
        "a new folder is the first thing after a loss: it goes on top of the older data and nobody notices the loss",
    ),
    Mutant(
        "PN15", "open", "web/static/js/app.js",
        "    state.serverWentBack = `${detail}. ${t('sync.rollback_cancelled')}`;  // until a pull fits (apiFetch)\n"
        "    if (!window.confirm(t(messageKey, { detail }))) return false;\n",
        "    if (!window.confirm(t(messageKey, { detail }))) {\n"
        "        state.serverWentBack = `${detail}. ${t('sync.rollback_cancelled')}`;\n"
        "        return false;\n"
        "    }\n",
        (PNT + "test_yes_without_the_password_is_a_no",),
        "she says 'Yes' and closes the password dialog: nothing is taken, and the removal that waited goes out",
    ),
    Mutant(
        "PN16", "open", "web/static/js/app.js",
        "        const teamChange = path === '/api/team-log' || body?.team_log?.length;\n",
        "        const teamChange = path === '/api/team-log';\n",
        (PNT + "test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go",),
        "a removal that gives a folder a new key goes into a log this browser refuses",
    ),
    Mutant(
        "PN17", "revert", "web/static/js/app.js",
        "throw new Error([...new Set(problems)].join('\\n'));",
        "throw new Error(problems.join('\\n'));",
        (PNT + "test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go",),
        "a removal and a text wait for the same log, and the page says the same sentence twice",
    ),
    Mutant(
        "IMP1", "revert", "src/sezam/importers/into_vault.py",
        '                except NoWriteAccess:\n                    self.own =',
        '                except ZeroDivisionError:\n                    self.own =',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[reads-duplicate]",),
        'what a member lost in a folder he only reads is named and not given back',
    ),
    Mutant(
        "IMP2", "revert", "src/sezam/importers/into_vault.py",
        '            except REFUSALS as exc:\n',
        '            except ZeroDivisionError as exc:\n',
        (IMP + "test_each_entry_the_vault_refuses_is_named_with_the_reason",),
        'the import stops at the first entry the vault refuses',
    ),
    Mutant(
        "IMP3", "revert", "src/sezam/importers/into_vault.py",
        'REFUSALS = (Refused, SyncUnitTooLarge, TeamLogMismatch)\n',
        'REFUSALS = (Refused, TeamLogMismatch)\n',
        (IMP + "test_each_entry_the_vault_refuses_is_named_with_the_reason",),
        'one entry no server takes stops the import',
    ),
    Mutant(
        "IMP4", "revert", "src/sezam/importers/into_vault.py",
        'REFUSALS = (Refused, SyncUnitTooLarge, TeamLogMismatch)\n',
        'REFUSALS = (Refused, SyncUnitTooLarge)\n',
        (IMP + "test_while_the_device_cannot_tell_who_may_write_his_own_folders_take_what_they_can",),
        'a damaged list of the team stops an import into his own folders',
    ),
    Mutant(
        "IMP5", "open", "src/sezam/importers/into_vault.py",
        'REFUSALS = (Refused, SyncUnitTooLarge, TeamLogMismatch)\n',
        'REFUSALS = (Exception,)\n',
        (IMP + "test_an_unexpected_error_stops_and_the_file_can_be_taken_again",),
        'a full disk is told as an entry the vault does not take',
    ),
    Mutant(
        "IMP6", "revert", "src/sezam/importers/into_vault.py",
        '        for item in [item for item in items if not self.is_there(self.root, item)]:\n',
        '        for item in items:\n',
        (IMP + "test_two_entries_with_one_name_stay_two_and_each_finds_its_own",),
        'of two entries with one name the first in the file takes the text of the other',
    ),
    Mutant(
        "IMP7", "branch", "src/sezam/importers/into_vault.py",
        '                    self.mode != "overwrite" or self.tier_in(entry["node_id"], item) in (None, entry["tier"])):\n',
        '                    True):\n',
        (IMP + "test_only_overwrite_takes_the_tier_of_the_file_and_never_from_the_entry_beside",),
        "'overwrite' does not close an entry to an AI agent as the file says",
    ),
    Mutant(
        "IMP8", "branch", "src/sezam/importers/into_vault.py",
        'self.tier_in(entry["node_id"], item) in (None, entry["tier"])):\n',
        'item["tier"] in (None, entry["tier"])):\n',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[writes-overwrite]",),
        "each import writes a member's shared entries again although nothing changed",
    ),
    Mutant(
        "IMP9", "branch", "src/sezam/importers/into_vault.py",
        '                self.taken.add(entry["id"])\n                self.report.there += 1\n                return True\n',
        '                self.report.there += 1\n                return True\n',
        (IMP + "test_two_entries_with_one_name_stay_two_and_each_finds_its_own",),
        'of two equal entries in the file one is said to be there and is not',
    ),
    Mutant(
        "IMP10", "revert", "src/sezam/importers/into_vault.py",
        '            if self.member and (tier == 2 and',
        '            if False and (tier == 2 and',
        (IMP + "test_what_a_member_closes_to_an_ai_agent_reaches_his_other_desktop",),
        'what a member closes to an AI agent stays on one device: no server takes it there',
    ),
    Mutant(
        "IMP11", "open", "src/sezam/importers/into_vault.py",
        '            if self.mode == "skip":\n',
        '            if False:\n',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[alone-skip]",),
        "'skip' writes over what the vault has",
    ),
    Mutant(
        "IMP12", "branch", "src/sezam/importers/into_vault.py",
        '                if not self.same(entry, item):\n',
        '                if True:\n',
        (IMP + "test_a_colleagues_entry_with_the_same_text_needs_no_change",),
        "a colleague's entry that is there unchanged is copied into his own folder",
    ),
    Mutant(
        "IMP13", "branch", "src/sezam/importers/into_vault.py",
        'key=lambda entry: (not self.same(entry, item), entry["id"]))\n',
        'key=lambda entry: entry["id"])\n',
        (IMP + "test_only_overwrite_takes_the_tier_of_the_file_and_never_from_the_entry_beside",),
        'a new tier for one of two entries with one name writes its text over the other',
    ),
    Mutant(
        "IMP14", "branch", "src/sezam/importers/into_vault.py",
        'key=lambda child: (child[0] != name, self.shared(child[1])))\n',
        'key=lambda child: self.shared(child[1]))\n',
        (IMP + "test_of_folders_with_one_name_the_private_one_takes_the_entry",),
        'an entry goes into another folder than the one spelled as in the file',
    ),
    Mutant(
        "IMP15", "open", "src/sezam/importers/into_vault.py",
        'key=lambda child: (child[0] != name, self.shared(child[1])))\n',
        'key=lambda child: child[0] != name)\n',
        (IMP + "test_of_folders_with_one_name_the_private_one_takes_the_entry",),
        'an entry of his private folder goes to colleagues who have a folder of the same name',
    ),
    Mutant(
        "IMP16", "branch", "src/sezam/importers/into_vault.py",
        '.get(name.lower(), ())\n',
        '.get(name, ())\n',
        (IMP + "test_of_folders_with_one_name_the_private_one_takes_the_entry",),
        'a folder written in capitals is made a second time',
    ),
    Mutant(
        "IMP17", "revert", "src/sezam/importers/into_vault.py",
        '            self.vault._require_within_depth(top, len(path))  # said before the first of its folders is made\n',
        '',
        (IMP + "test_each_entry_the_vault_refuses_is_named_with_the_reason",),
        'a path that is too deep leaves its first folders behind',
    ),
    Mutant(
        "IMP18", "revert", "src/sezam/importers/into_vault.py",
        '        if self.why_closed(there[0]):\n',
        '        if False:\n',
        (IMP + "test_each_entry_the_vault_refuses_is_named_with_the_reason",),
        'a folder that does not open stops the import',
    ),
    Mutant(
        "IMP19", "revert", "src/sezam/importers/into_vault.py",
        '        if not (self.member and parent == self.root):\n',
        '        if True:\n',
        (IMP + "test_a_member_who_has_not_synced_yet_gets_everything",
         IMP + "test_what_a_member_closes_to_an_ai_agent_reaches_his_other_desktop"),
        "a member's new folder is one the server refuses with the first entry closed to an AI agent",
    ),
    Mutant(
        "IMP20", "branch", "src/sezam/importers/into_vault.py",
        '        elif name.startswith(_sealed_folder_name("")[:-1]):\n',
        '        elif False:\n',
        (IMP + "test_a_member_who_has_not_synced_yet_gets_everything",),
        'a shared folder he does not see any more comes back as a folder at the top with a made up name',
    ),
    Mutant(
        "IMP21", "branch", "src/sezam/importers/into_vault.py",
        '            self.team is None or not teamlog.is_admin(',
        '            self.team is not None and not teamlog.is_admin(',
        (IMP + "test_a_member_who_has_not_synced_yet_gets_everything",),
        'who joined a moment ago gets nothing back before his first sync',
    ),
    Mutant(
        "IMP22", "branch", "src/sezam/importers/into_vault.py",
        'if is_personal_root(\n            vault.db, vault.dek_mgr, folder)), None)\n',
        'if folder), None)\n',
        (IMP + "test_a_folder_called_personal_that_is_not_his_alone_takes_nothing_for_him",),
        'his copy goes into a folder that is not his alone',
    ),
    Mutant(
        "IMP23", "branch", "src/sezam/importers/into_vault.py",
        '                if self.own is None or not self.is_there(self.own, item):\n',
        '                if True:\n',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[reads-overwrite]",),
        'what an earlier import put into his own folder is named as missing',
    ),
    Mutant(
        "IMP24", "revert", "src/sezam/importers/into_vault.py",
        ' and self.text(entry["id"]) is not None]\n',
        ']\n',
        (IMP + "test_an_entry_that_does_not_open_does_not_stand_in_the_way_of_its_copy",),
        'an entry that does not open keeps its readable copy out of the vault',
    ),
    Mutant(
        "IMP25", "revert", "src/sezam/importers/into_vault.py",
        'if entry["id"] not in self.taken and',
        'if',
        (IMP + "test_two_entries_with_one_name_stay_two_and_each_finds_its_own",),
        'two entries of the file with one name become one',
    ),
    Mutant(
        "IMP26", "branch", "src/sezam/importers/into_vault.py",
        '        self.folders[made], self.entries[made] = {}, {}\n',
        '        self.folders[made] = {}\n',
        ("tests/test_import_duplicates_review_m3.py::test_csv_export_round_trip_keeps_same_name_entries_apart",),
        'the second of two entries with one name in a new folder counts as the first',
    ),
    Mutant(
        "IMP27", "branch", "src/sezam/importers/into_vault.py",
        '.lower().replace("totp_secret", "totp")',
        '.lower()',
        (IMP + "test_a_file_of_another_program_with_the_same_text_changes_nothing",),
        'an entry is not the same as its own copy in a Bitwarden file',
    ),
    Mutant(
        "IMP28", "branch", "src/sezam/importers/into_vault.py",
        ' for f in fields if f["value"])\n',
        ' for f in fields)\n',
        (IMP + "test_a_file_of_another_program_with_the_same_text_changes_nothing",),
        'an empty field makes an entry another one than its copy',
    ),
    Mutant(
        "IMP29", "branch", "src/sezam/importers/into_vault.py",
        '    return sorted((f[',
        '    return list((f[',
        (IMP + "test_a_file_of_another_program_with_the_same_text_changes_nothing",),
        'fields in another order make an entry another one than its copy',
    ),
    Mutant(
        "IMP30", "revert", "src/sezam/importers/into_vault.py",
        '            if item["not_taken"]:\n',
        '            if False:\n',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",
         IMP + "test_everything_in_a_1password_file_comes_in",
         IMP + "test_everything_in_a_keepass_file_comes_in"),
        'the files and passkeys of an entry are left out without a word',
    ),
    Mutant(
        "IMP31", "branch", "src/sezam/importers/into_vault.py",
        '                        self.report.own.append("/".join((OWN, *item["folder"], item["name"])))\n',
        '',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[reads-duplicate]",),
        'an entry goes into another folder than it had and nobody says so',
    ),
    Mutant(
        "IMP32", "revert", "src/sezam/importers/__init__.py",
        '        json.dumps(items, ensure_ascii=False).encode("utf-8")  # half a character is no text\n',
        '',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'half a character in the file stops the import in the middle',
    ),
    Mutant(
        "IMP33", "branch", "src/sezam/importers/__init__.py",
        '        take_snapshot(vault.db, "import")\n',
        '',
        (IMP + "test_nothing_is_written_without_a_snapshot",
         IMP + "test_an_unexpected_error_stops_and_the_file_can_be_taken_again[skip]"),
        'an import cannot be taken back: there is no snapshot from before it',
    ),
    Mutant(
        "IMP34", "branch", "src/sezam/importers/__init__.py",
        '    except SnapshotError as exc:\n',
        '    except ZeroDivisionError as exc:\n',
        (IMP + "test_nothing_is_written_without_a_snapshot",),
        'an import that did not begin is told as one that stopped half way',
    ),
    Mutant(
        "IMP35", "branch", "src/sezam/importers/__init__.py",
        '\\n{report}\\nThe rest of the file',
        '\\nThe rest of the file',
        (IMP + "test_an_unexpected_error_stops_and_the_file_can_be_taken_again[skip]",),
        'an import that stopped does not say what went in',
    ),
    Mutant(
        "IMP36", "branch", "src/sezam/importers/__init__.py",
        '{**item, "tier": tier if item["tier"] is None else item["tier"]}',
        '{**item, "tier": tier}',
        ("tests/test_e2e_scenarios.py::TestImportConflictModes::test_csv_embedded_tier_overrides_selected_default",),
        'an entry the file closes to an AI agent comes in as the window offers',
    ),
    Mutant(
        "IMP37", "revert", "src/sezam/vault/crud.py",
        '            raise NoWriteAccess("The team log gives this account no write access',
        '            raise RuntimeError("The team log gives this account no write access',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[reads-duplicate]",),
        'an import stops at the first entry of a folder one only reads',
    ),
    Mutant(
        "IMP38", "revert", "src/sezam/vault/crud.py",
        '        raise NoWriteAccess(\n            "Read-only: another account made this',
        '        raise RuntimeError(\n            "Read-only: another account made this',
        (IMP + "test_a_colleagues_entry_he_may_not_change_stays_and_his_copy_is_his_own",),
        'an import stops at the first entry a colleague made',
    ),
    Mutant(
        "IMP39", "revert", "src/sezam/vault/crud.py",
        '            raise Refused("The independently confirmed',
        '            raise RuntimeError("The independently confirmed',
        (IMP + "test_while_the_device_cannot_tell_who_may_write_his_own_folders_take_what_they_can",),
        'without the list of the team an import stops half way',
    ),
    Mutant(
        "IMP40", "revert", "src/sezam/vault/crud.py",
        '        raise Refused(\n            "The team log\'s founder',
        '        raise RuntimeError(\n            "The team log\'s founder',
        (IMP + "test_before_somebody_confirmed_who_founded_the_team_his_own_folders_take_what_they_can",),
        'before the founder of the team is confirmed an import stops half way',
    ),
    Mutant(
        "IMP41", "revert", "src/sezam/vault/crud.py",
        '                raise Refused(\n                    "A tier-2 entry',
        '                raise ValueError(\n                    "A tier-2 entry',
        (IMP + "test_an_entry_closed_to_an_ai_agent_never_goes_open_into_a_shared_folder",),
        'an entry closed to an AI agent stops the whole import',
    ),
    Mutant(
        "IMP42", "revert", "src/sezam/vault/crud.py",
        '            raise Refused(\n                f"Too deep',
        '            raise ValueError(\n                f"Too deep',
        (IMP + "test_each_entry_the_vault_refuses_is_named_with_the_reason",),
        'one path that is too deep stops the import',
    ),
    Mutant(
        "IMP43", "branch", "src/sezam/vault/crud.py",
        '        except (Refused, TeamLogMismatch):\n',
        '        except Refused:\n',
        (IMP + "test_while_the_device_cannot_tell_who_may_write_his_own_folders_take_what_they_can",),
        "with a damaged list of the team 'overwrite' stops at the first entry that is there",
    ),
    Mutant(
        "IMP44", "branch", "src/sezam/cli.py",
        '    if report.left_out:\n        sys.exit(1)\n',
        '',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[alone-skip]",),
        'an import that left something out ends as one that did not',
    ),
    Mutant(
        "IMP45", "branch", "src/sezam/cli.py",
        ', conflict_mode=on_conflict)\n',
        ')\n',
        (IMP + "test_what_somebody_saved_comes_back_or_is_named[alone-overwrite]",),
        'the command does not do what --on-conflict says',
    ),
    Mutant(
        "IMP46", "revert", "src/sezam/importers/csv_import.py",
        '    csv.field_size_limit(2**31 - 1)',
        '    csv.field_size_limit(131072)',
        (IMP + "test_everything_in_a_csv_file_comes_in",),
        'a long note makes the whole file unreadable',
    ),
    Mutant(
        "IMP47", "revert", "src/sezam/importers/csv_import.py",
        '        if missing:\n',
        '        if False:\n',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'a file with other columns brings nothing, or entries without text, and that is called an import',
    ),
    Mutant(
        "IMP48", "revert", "src/sezam/importers/csv_import.py",
        '            if None in row or None in row.values():\n',
        '            if False:\n',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'a password with a comma in it loses its second half',
    ),
    Mutant(
        "IMP49", "open", "src/sezam/importers/csv_import.py",
        '            if tier and tier not in _VALID_TIERS:\n',
        '            if False:\n',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'a tier nobody knows is taken from the file',
    ),
    Mutant(
        "IMP50", "branch", "src/sezam/importers/csv_import.py",
        'invalid tier, expected 0, 1 or 2.',
        'invalid tier {tier!r}, expected 0, 1 or 2.',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'a password in the wrong column stands in the message',
    ),
    Mutant(
        "IMP51", "branch", "src/sezam/importers/csv_import.py",
        '            if not has_entry_column:  # written by hand',
        '            if True:  # written by hand',
        (IMP + "test_everything_in_a_csv_file_comes_in",),
        'the blanks around a name are lost although Sezam wrote the file itself',
    ),
    Mutant(
        "IMP52", "revert", "src/sezam/importers/csv_import.py",
        '            if field_key or row["field_value"]:\n',
        '            if field_key:\n',
        (IMP + "test_everything_in_a_csv_file_comes_in",),
        'a value without a key is left out without a word',
    ),
    Mutant(
        "IMP53", "branch", "src/sezam/importers/csv_import.py",
        '            if not (row["name"] or row["field_key"] or row["field_value"]):\n                continue\n',
        '',
        (IMP + "test_everything_in_a_csv_file_comes_in",),
        'an empty line becomes an entry',
    ),
    Mutant(
        "IMP54", "revert", "src/sezam/importers/bitwarden.py",
        ' or "items" not in data or data.get("encrypted"):\n',
        ':\n',
        (IMP + "test_a_file_that_cannot_be_trusted_brings_nothing",),
        'an encrypted Bitwarden file brings nothing, and that is called an import',
    ),
    Mutant(
        "IMP55", "revert", "src/sezam/importers/bitwarden.py",
        ' for uri in login.get("uris") or []),\n',
        ' for uri in (login.get("uris") or [])[:1]),\n',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",),
        'only the first address of a login comes in',
    ),
    Mutant(
        "IMP56", "revert", "src/sezam/importers/bitwarden.py",
        'for part in entry.values() if isinstance(part, dict) and part is not login\n',
        'for part in ()\n',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",),
        'a card, an identity or an SSH key comes in empty',
    ),
    Mutant(
        "IMP57", "branch", "src/sezam/importers/bitwarden.py",
        '            [field for field in fields if field[1]] + custom,\n',
        '            [field for field in fields + custom if field[1]],\n',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",),
        'a field without a value is left out',
    ),
    Mutant(
        "IMP58", "revert", "src/sezam/importers/onepassword.py",
        'entry.get("item") or entry)\n',
        'entry.get("item") or {})\n',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'a file as 1Password publishes it brings entries without text',
    ),
    Mutant(
        "IMP59", "revert", "src/sezam/importers/onepassword.py",
        '    fields.append(("password", details.get("password"), True))\n',
        '',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'the password of an entry of the kind Password is left out',
    ),
    Mutant(
        "IMP60", "revert", "src/sezam/importers/onepassword.py",
        '                if not entry.get("trashed"):\n',
        '                if True:\n',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'what was thrown away in 1Password comes in',
    ),
    Mutant(
        "IMP61", "branch", "src/sezam/importers/onepassword.py",
        ' if len(parts) == 1 else f"{title} {part}", inner)\n',
        ', inner)\n',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'the parts of an address all have the same name',
    ),
    Mutant(
        "IMP62", "open", "src/sezam/importers/onepassword.py",
        '_SECRET = ("concealed", ',
        '_SECRET = (',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'a hidden field of 1Password is shown open',
    ),
    Mutant(
        "IMP63", "revert", "src/sezam/importers/onepassword.py",
        ' for url in overview.get("urls") or []]\n',
        ' for url in (overview.get("urls") or [])[:1]]\n',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'only the first address of an entry comes in',
    ),
    Mutant(
        "IMP64", "branch", "src/sezam/importers/onepassword.py",
        ' or (entry.get("file") or {}).get("attrs") or {})',
        ' or {})',
        (IMP + "test_everything_in_a_1password_file_comes_in",),
        'the file of an entry is left out without a word',
    ),
    Mutant(
        "IMP65", "branch", "src/sezam/importers/keepass.py",
        '    except CredentialsError as exc:\n',
        '    except ZeroDivisionError as exc:\n',
        (IMP + "test_a_wrong_keepass_password_brings_nothing",),
        'a wrong KeePass password is told by the name of an error',
    ),
    Mutant(
        "IMP66", "revert", "src/sezam/importers/keepass.py",
        '    except ValueError:\n        return None  # no seed',
        '    except ZeroDivisionError:\n        return None  # no seed',
        (IMP + "test_everything_in_a_keepass_file_comes_in",),
        'one seed that is none makes the whole KeePass file unreadable',
    ),
    Mutant(
        "IMP67", "branch", "src/sezam/importers/keepass.py",
        '    for key in native:\n        del custom[_TIMEOTP_PREFIX + key]\n',
        '',
        (IMP + "test_everything_in_a_keepass_file_comes_in",),
        'the seed of the codes comes in twice',
    ),
    Mutant(
        "IMP68", "branch", "src/sezam/importers/keepass.py",
        '        if group.parentgroup is not None or group.name',
        '        if group.name',
        (IMP + "test_everything_in_a_keepass_file_comes_in",),
        'a group called Root inside another is left out of the path',
    ),
    Mutant(
        "IMP69", "branch", "src/sezam/importers/plaintext.py",
        '        entries = [line for line in lines if not line.startswith("#")]\n',
        '        entries = list(lines)\n',
        (IMP + "test_everything_in_a_plain_text_file_comes_in",),
        'a comment becomes an entry',
    ),
    Mutant(
        "IMP70", "branch", "src/sezam/importers/plaintext.py",
        ' and entries[0].count(":") < 2:\n',
        ':\n',
        (IMP + "test_everything_in_a_plain_text_file_comes_in",),
        'a list with an entry in each line becomes one entry',
    ),
    Mutant(
        "IMP71", "revert", "src/sezam/importers/plaintext.py",
        'line.partition(":") if ":" in line else ("notes", "", line) for line in lines]\n',
        'line.partition(":") for line in lines if ":" in line]\n',
        (IMP + "test_everything_in_a_plain_text_file_comes_in",),
        'a line without a colon is left out without a word',
    ),
    Mutant(
        "IMP72", "branch", "src/sezam/importers/plaintext.py",
        're.split(r"\\n\\s*\\n", ',
        're.split(r"\\n\\n", ',
        (IMP + "test_everything_in_a_plain_text_file_comes_in",),
        'a line of blanks does not end an entry',
    ),
    Mutant(
        "IMP73", "revert", "src/sezam/importers/items.py",
        'str(name or "Untitled")',
        'str(name or "")',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",
         IMP + "test_everything_in_a_keepass_file_comes_in",
         IMP + "test_everything_in_a_csv_file_comes_in"),
        'an entry without a name stands in the vault without one',
    ),
    Mutant(
        "IMP74", "branch", "src/sezam/importers/items.py",
        'str(key or "field")',
        'str(key or "")',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",
         IMP + "test_everything_in_a_csv_file_comes_in"),
        'a value without a key stands there without one',
    ),
    Mutant(
        "IMP75", "branch", "src/sezam/importers/items.py",
        '"" if value is None else str(value)',
        'str(value)',
        (IMP + "test_everything_in_a_bitwarden_file_comes_in",),
        'an empty field says None',
    ),
    Mutant(
        "IMP76", "branch", "src/sezam/gui/import_wizard.py",
        'setText("Import Complete" if complete else "Not Everything Was Imported")\n',
        'setText("Import Complete")\n',
        (IMP + "test_the_window_says_what_did_not_go_in_and_calls_only_a_whole_import_complete",),
        'the window calls an import complete that left something out',
    ),
    Mutant(
        "IMP77", "branch", "src/sezam/gui/import_wizard.py",
        '        if self._worker is None:\n            super().reject()',
        '        if True:\n            super().reject()',
        (IMP + "test_the_window_says_what_did_not_go_in_and_calls_only_a_whole_import_complete",),
        'the window closes while the import runs, and nobody sees what it leaves out',
    ),
    Mutant(
        "IMP78", "branch", "src/sezam/gui/import_wizard.py",
        '        except ImportStopped as e:\n            self.finished.emit(None, str(e))\n',
        '        except ZeroDivisionError:\n            pass\n',
        (IMP + "test_the_window_reads_every_format_and_says_when_an_import_stopped",),
        'an import that stopped leaves the window waiting',
    ),
    Mutant(
        "IMP79", "branch", "src/sezam/gui/import_wizard.py",
        '            QMessageBox.warning(self, "Parse Error", str(e))\n',
        '',
        (IMP + "test_the_window_says_what_did_not_go_in_and_calls_only_a_whole_import_complete",),
        'the window does not say what is wrong with the file',
    ),
    Mutant(
        "IMP80", "branch", "src/sezam/gui/import_wizard.py",
        '            self._vault, self._items, self._tier_combo.currentData(), self._conflict_combo.currentData())\n',
        '            self._vault, self._items, None, "skip")\n',
        (IMP + "test_the_window_says_what_did_not_go_in_and_calls_only_a_whole_import_complete",),
        'the window does not do what was chosen in it',
    ),
    Mutant(
        "IMP81", "revert", "src/sezam/gui/main_window.py",
        '        self._run_dialog(dialog)\n        if self._vault is not None:',
        '        if self._run_dialog(dialog):',
        (IMP + "test_the_main_window_shows_what_came_in_also_when_the_import_stopped",),
        'what an import brought is not seen until the next start',
    ),
    Mutant(
        "IMP82", "branch", "src/sezam/importers/into_vault.py",
        '(tier == 2 and not self.his_alone(folder) if',
        '(not self.his_alone(folder) if',
        (IMP + "test_a_list_of_passwords_goes_to_the_top_of_the_vault[writes-skip]",
         IMP + "test_what_somebody_saved_comes_back_or_is_named[writes-skip]"),
        "a member's entry on top of his vault comes back in another place",
    ),
    Mutant(
        "IMP83", "branch", "src/sezam/importers/into_vault.py",
        ' and not self.his_alone(folder) if self.team',
        ' if self.team',
        (IMP + "test_what_a_member_closes_to_an_ai_agent_reaches_his_other_desktop",),
        'what a member closes to an AI agent does not go back into his own folder',
    ),
    Mutant(
        "IMP84", "branch", "src/sezam/importers/into_vault.py",
        ' else folder == self.root):\n',
        ' else False):\n',
        (IMP + "test_a_member_who_has_not_synced_yet_gets_everything",),
        'who joined a moment ago does not get back what lay on top',
    ),
)


def _apply(work: Path, mutant: Mutant) -> bytes:
    """The file's bytes before the mutant (b'' when it no longer fits). Its
    line endings are kept: a checkout with CRLF matches the mutant on LF and
    gets back exactly what it held."""
    path = work / mutant.path
    data = path.read_bytes()
    crlf = b"\r\n" in data
    text = data.decode("utf-8").replace("\r\n", "\n")
    if text.count(mutant.old) != 1:
        return b""
    mutated = text.replace(mutant.old, mutant.new)
    path.write_bytes((mutated.replace("\n", "\r\n") if crlf else mutated).encode("utf-8"))
    return data


def _in_core(path: str) -> bool:
    return path.startswith("core/")


def _run_tests(work: Path, tests, rust: bool, timeout=None, first_failure=True, binding=None):
    """pytest on ``tests``, or cargo test on the core's test targets ``tests``;
    ``binding``: a directory holding a core binding to use instead of the installed one."""
    if rust:
        command = ["cargo", "test", "-q", "--manifest-path", str(work / "core" / "Cargo.toml")]
        command += [arg for name in tests for arg in ("--test", name)]
    else:
        command = [sys.executable, "-m", "pytest", "-q", *(["-x"] if first_failure else []),
                   "-p", "no:cacheprovider", *tests]
    # The tree's own code first; then the caller's path (a core binding built
    # outside site-packages).
    paths = [*filter(None, [binding]), str(work / "src"), str(work), *filter(None, [os.environ.get("PYTHONPATH")])]
    # No stored bytecode: Python takes it for a file of the same size and second,
    # so a mutant could be judged by the code of the one before it.
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths), PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, timeout=timeout)


def _killed(done, rust: bool) -> bool:
    """A test failed (not a build error or a crash)."""
    if rust:
        return done.returncode == 101 and "test result: FAILED" in done.stdout + done.stderr
    return done.returncode == 1


WEB_BUILT = ("web/static/js/vendor/sezam-sync-core.js", "web/templates/index.html")


def _why_alive(done, tests, rust: bool, side: str) -> str:
    """'' when ``done`` is a test failure, else why the mutant is not killed."""
    if _killed(done, rust):
        return ""
    tail = "\n".join((done.stdout + done.stderr).strip().splitlines()[-3:])
    if done.returncode == 0:
        return f"survived{side}: {' '.join(tests)} passed\n{tail}"
    return f"{'cargo' if rust else 'pytest'}{side} exit {done.returncode} (no test failure)\n{tail}"


def _sides(work: Path, mutant: Mutant, timeout: int) -> str:
    """The mutated core's Python binding and web module, each under its tests."""
    if mutant.py:
        with tempfile.TemporaryDirectory(prefix="sezam-mutant-py-") as binding:
            subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-deps", "--no-build-isolation",
                            "--target", binding, str(work / "core" / "py")], check=True, timeout=timeout)
            why = _why_alive(_run_tests(work, mutant.py, False, timeout, binding=binding), mutant.py, False,
                             " (Python binding)")
        if why:
            return why
    if mutant.web:
        built = {name: (work / name).read_bytes() for name in WEB_BUILT}
        try:
            subprocess.run([sys.executable, str(work / "core" / "build_web.py")], cwd=work, check=True,
                           timeout=timeout, capture_output=True)
            return _why_alive(_run_tests(work, mutant.web, False, timeout), mutant.web, False, " (web module)")
        finally:
            for name, data in built.items():
                (work / name).write_bytes(data)
    return ""


def check(work: Path, mutant: Mutant, timeout: int) -> str:
    """'' when the mutant is killed, else why not."""
    original = _apply(work, mutant)
    if not original:
        return f"{mutant.path}: the code to mutate does not occur exactly once (update the mutant)"
    rust = _in_core(mutant.path)
    try:
        why = _why_alive(_run_tests(work, mutant.tests, rust, timeout), mutant.tests, rust, "")
        return why or _sides(work, mutant, timeout)
    except subprocess.TimeoutExpired:
        # Slow is not red: only a failing test proves the mutant is caught.
        return f"timed out after {timeout} s, not proven killed (no test failed)"
    except subprocess.CalledProcessError as e:
        return f"building the mutated core failed: {e}"
    finally:
        (work / mutant.path).write_bytes(original)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", nargs="*", default=None)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--pr", action="store_true", help="only the pull request subset (PR)")
    parser.add_argument("--push", action="store_true", help="only the push subset (PUSH)")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--here", action="store_true", help="mutate this checkout (CI), not a scratch worktree")
    args = parser.parse_args(argv)
    names = [m.name for m in MUTANTS]
    assert len(names) == len(set(names)), f"two mutants share a name: {names}"
    for subset in (PR, PUSH):
        assert set(subset) <= set(names), f"a subset names a mutant that is not here: {set(subset) - set(names)}"
    only = PR if args.pr else PUSH if args.push else args.only
    chosen = [m for m in MUTANTS if only is None or m.name in only]
    if args.list:
        for m in chosen:
            print(f"{m.name:4} {m.kind:6} {m.path}: {m.why}")
        return 0
    if args.here:
        work, scratch = ROOT, None
    else:
        scratch = Path(tempfile.mkdtemp(prefix="sezam-mutants-"))
        work = scratch / "wt"
        subprocess.run(["git", "worktree", "add", "-q", "--detach", str(work), "HEAD"], cwd=ROOT, check=True)
    problems = []
    # Two runs in one tree restore each other's mutants as the original code.
    lock = work / ".mutants.lock"
    try:
        lock.touch(exist_ok=False)
    except FileExistsError:
        print(f"another mutation run uses {work} ({lock})", file=sys.stderr)
        return 2
    try:
        # Red without a mutant would count every mutant as killed.
        for rust in (False, True):
            tests = sorted({t for m in chosen if _in_core(m.path) == rust for t in m.tests})
            tests += sorted({t for m in chosen for t in m.py + m.web} - set(tests)) if not rust else []
            base = _run_tests(work, tests, rust, first_failure=False) if tests else None
            if base is not None and base.returncode != 0:
                print("the tests fail without a mutant:\n" + (base.stdout + base.stderr)[-3000:], file=sys.stderr)
                return 2
        for mutant in chosen:
            started = time.monotonic()
            why = check(work, mutant, args.timeout)
            took = time.monotonic() - started
            print(f"{mutant.name:4} {'killed' if not why else 'NOT KILLED'} ({took:.0f} s) {mutant.why}", flush=True)
            if why:
                problems.append(f"{mutant.name}: {why}")
    finally:
        lock.unlink()
        if scratch is not None:
            subprocess.run(["git", "worktree", "remove", "--force", str(work)], cwd=ROOT, check=False)
            shutil.rmtree(scratch, ignore_errors=True)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{len(chosen) - len(problems)} of {len(chosen)} mutants killed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
