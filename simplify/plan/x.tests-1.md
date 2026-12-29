# Package X and L1: the tests, first half (every name before `test_r13_n`)

Read on 29 December 2026 in p41a (50f5213). Where p31s, p32, p32ph or p32pg changed a test, the line says so. **I read; I ran no test.** I only let pytest list its cases, to count them. Guesses carry "(e)".

**L1** = delete marks are never cleared any more. **X** = the old recovery after a loss goes, before the new one is there.

**What the words mean**
- **SURVIVES**: the promise is about today's life, or about a server that went back and is *only told so*. The test stays. The line says what must change in it; "unchanged" means nothing.
- **LOSES**: what it tests is gone, and no person loses a promise with it.
- **OWED[n]**: a promise to a person about life *after* a loss. The test goes with X; the new start must keep the promise. The number leads to the story at the end.

`P:` is `web/static/js/app.js`, `V/` is `src/sezam/vault/`. The people are the ones of the tests: Anna is the admin; Boris (Bob), Carol, Dave and Erin are members.

**The short answer.** 71 files with 589 tests. **150 survive**, 72 lose their subject, **139 are owed** by the new start, 228 are not touched. 23 files go whole. The 139 owed tests tell 29 stories; 15 of those are not in `not_yet.json` yet (section 4).

---

## 1. File by file

### test_ai_r3_reseed.py (15 tests, 19 cases; desktop `server reseed`, the server's `/api/bootstrap` with a proof)
Everything here runs `V/reseed.py:reseed_server` or the half of `S/routers/auth.py:bootstrap` that answers it (269-352, p41a). **That half is not in X's list** (it names only `/api/auth/rejoin`): with `V/reseed.py` gone no program sends `user_id` to `/api/bootstrap`, so take it out in the same commit, or the five server tests below stay without a caller.
- LOSES `test_client_and_server_sign_the_same_reseed_bytes`: program and server sign the same bytes for "bring my account back". The message goes with both ends.
- OWED[1] `test_empty_server_bootstraps_the_proposed_account_id_and_key_epoch`: on an empty server the admin gets his old person id and his old key number back, not new ones.
- OWED[2] `test_reseed_proof_is_bound_to_key_account_epoch_and_a_server_challenge`: only the owner of the key can bring the account back; a changed field, a login signature or a challenge of another server is refused and nothing is made (5 cases).
- OWED[2] `test_reseed_challenge_is_single_use`: a proof seen on the line cannot be used a second time.
- SURVIVES `test_plain_bootstrap_cannot_set_epoch_or_carry_a_proof`: a first account always starts at key number 0. With the other half gone the four fields are unknown to the server: expect its refusal of unknown fields, and still "no account was made". (F writes this request anew and keeps it.)
- OWED[2] `test_reseed_without_proof_is_refused`: without a signature nobody gets an old person id.
- OWED[1] `test_reseed_rebuilds_a_wiped_server_with_the_same_account`: the server lost everything; one laptop brings all of it back, nothing in plain text, and a new phone signs in with today's password and reads old and new items.
- OWED[1] `test_reseed_pushes_archived_deks`: the older keys of a folder come back too, not only today's.
- OWED[3] `test_other_device_of_the_account_keeps_syncing_after_reseed`: his other device keeps its data, says that the server is another one, and is in step again after one confirmation.
- OWED[4] `test_reseed_refuses_a_server_that_is_not_empty`: on a server that lost nothing the command changes nothing, neither there nor in the queue of unsent edits.
- OWED[5] `test_reseed_resumes_after_the_bootstrap_reply_is_lost`: the reply was lost; the same command again finishes it, and a new phone reads everything.
- OWED[5] `test_reseed_resumes_after_a_failed_push`: the line broke in the middle; the same command again finishes it.
- OWED[6] `test_pending_reseed_does_not_resume_against_another_account`: somebody else was first on the empty server; my device does not send my vault into his account.
- OWED[5] `test_refused_bootstrap_clears_the_journal`: a refusal leaves no half-done state that blocks the next try.
- LOSES `test_cli_server_reseed`: the command `sezam server reseed` works, never prints the password, refuses the second time. The command goes. (The rest is in OWED[1] and [4].)

### test_ai_r4_emergency_kit.py (3 tests, 30 cases; reads `docs/EMERGENCY_KIT.md`)
- SURVIVES `test_kit_covers_the_required_topics`: the paper for the emergency names every way out. Take `sezam server reseed` out of its list **and out of the kit** in X; 4.6b puts the new way in (it is one line of the two pages of step5).
- SURVIVES `test_every_command_in_the_kit_exists_with_its_options`: no command in the kit is one the program does not have. Unchanged; it turns red if X deletes the command and leaves the kit. Good guard.
- SURVIVES `test_linked_sections_exist`: links into the technical document lead somewhere. Unchanged.

### test_auth_challenge_domain.py (6 tests, 8 cases, 1 names it)
- SURVIVES `test_server_accepts_the_domain_separated_login_signature`: a signature made for another purpose is no login. Only the example text `sezam-reseed-v1` is of the old recovery; take the text of a purpose that still exists (the key change).
- (5 others: not touched)

### test_commit_discipline.py (23 tests, 43 cases)
- (not touched: the word stands in an example of a commit message)

### test_core_differential.py (11 tests, 54 cases; every program asks the shared core)
- SURVIVES `test_each_client_function_answers_as_the_core_through_the_core`: desktop, server and page give the core's answer and really ask it. The row `reseed_message` and its import go; row `gate` loses `gone`, row `next_cursor` loses `gc_floor_seq` (L1).
- SURVIVES `test_each_phone_function_answers_as_the_core_through_the_core`: the same for the phone. Same three rows; `mobile/test/core_differential_test.dart` with them.
- SURVIVES `test_a_phone_copy_fails`, `test_a_desktop_copy_under_another_name_fails`, `test_a_server_copy_that_agrees_on_every_vector_fails`, `test_a_page_copy_under_another_name_fails` (4 tests): a copy of a rule beside the core is caught. Unchanged.
- SURVIVES `test_a_desktop_gate_that_asks_the_core_and_overrides_it_fails`: asking the core and then deciding otherwise is caught. Only the parameter `gone` goes.
- SURVIVES `test_a_desktop_cursor_that_asks_the_core_and_overrides_it_fails`: the same for the sync position. Its false copy uses the floor: let it return `head` instead, new numbers in the expected text.
- SURVIVES `test_a_page_gate_that_asks_the_core_and_overrides_it_fails`, `test_a_phone_gate_that_asks_the_core_and_overrides_it_fails` (2 tests): the same for page and phone. The page's expression loses `c.reply.gone`.
- SURVIVES `test_every_core_operation_has_a_row_or_waits_for_one`: no function of the core is forgotten. `NOT_YET` loses the seven names of `fork.rs` and `fork_follow.rs` (`team_log_fork`, `_fork_follows`, `_fork_split`, `_fork_take`, `_abandoned`, `_readmitted`, `_restore_part_end`; check the last two against L2 and the server's route) (e).

### test_crypto.py (122 tests, 2 name it, 1 more is touched)
- SURVIVES `test_delta_pull_410_never_auto_resyncs`: an ordinary pull never replaces the whole vault by itself. After L1 the answer 410 means nothing special: let the server answer any error and expect exactly **one** request (today two: from 5, then from 0).
- SURVIVES `test_web_410_requires_confirmation_export_and_explicit_flag` (reads the page's source): the page takes over an older state only after a question and after the unsent edits were stored. Rename it (no 410), drop the line with `full_resync=true` if L1 takes the word out of the page (3349, 3401). p32pg has changed two lines of it already: take that version. Ends with 4.3.
- SURVIVES `test_mobile_full_resync_exports_and_atomically_replaces_snapshot` (reads the phone's source; does not name it): the phone writes the copy first and swaps everything in one step. Unchanged: `FullResyncRequiredException` stays for the server that went back; only the throw at `M/sync_service.dart:2237` (410) goes. p32ph has changed one line. Ends with 4.3.
- (119 others: not touched)

### test_full_resync_unsent_r5v6.py (4 tests; desktop, needs cleared marks through `_gc_tombstones`)
- SURVIVES `test_full_resync_after_410_takes_the_servers_state`: "download again" takes the server's state, sends nothing by itself, and what I typed offline is in a saved copy. Set-up: leave out the clearing (one line in `_offline_work_then_gc`); nothing else depends on it. 4.3 changes the file into the list.
- SURVIVES `test_an_ordinary_pull_of_the_folder_tombstone_keeps_the_offline_entry`: a colleague deletes a folder while I add an item in it offline; my item and its folder come back everywhere. Unchanged.
- SURVIVES `test_export_dirty_is_an_encrypted_vault_copy_that_opens`: the saved copy is encrypted, opens with the password and holds every unsent text. Same one line.
- SURVIVES `test_cli_full_resync_names_the_saved_copy_and_sends_nothing`: the command names the file and offers to send nothing. Same one line.

### test_gc_revival_not_equivocation_sm8.py (1 test; `tests/legacy_gc.py`)
- LOSES `test_an_edit_sent_after_gc_reaches_the_device_that_deleted`: an edit of an item the server has cleared away reaches the device that deleted it. Without clearing the server still has the mark and refuses the edit; what happens then is an ordinary conflict "deleted there, edited here", which `test_full_resync_unsent_r5v6` (folder) and `test_numbers_server` hold. Not checked: that a **single item** (not a folder) has such a test on the desktop; look before deleting (e).

### test_handover_rekey_collected_trash_sm18.py (1 test; `tests/legacy_gc.py`)
- SURVIVES `test_handover_rekey_lands_past_a_collected_folder_in_the_trash`: Anna hands over to Bob while a deleted folder lies in the trash; Bob's new keys go out at his next sync and nothing waits for ever. Leave out the clearing (five lines); the last line then expects `[1]` alone.

### test_identity_rotation.py (6 tests)
- SURVIVES `test_patch_rotate_keys_stays_disabled`: the old request for new keys is refused (410 means "gone for good" here, not a cleared mark). L3b takes the route out: then it is 404, or the test goes with the route.
- (5 others: not touched)

### test_identity_rotation_envelopes_past_gc_floor_sm57.py (1 test; `tests/legacy_gc.py`)
- SURVIVES `test_identity_rotation_with_shared_folder_goes_out_after_the_server_compacted`: I make new keys on the phone while the laptop has shared one more folder with Bob; Bob can open **both** folders afterwards, also the one the phone had not heard of. Take out `_gc(db)`; rename. This is a live promise and has nothing to do with clearing.

### test_identity_rotation_past_gc_floor_sm54.py (1 test; `tests/legacy_gc.py`)
- SURVIVES `test_identity_rotation_goes_out_after_the_server_compacted_past_the_device`: new keys made on a phone that is behind go out in one go, and the laptop comes in with the new password. Take out `_gc(db)`; rename. (With sm57 one test would do; keep sm57 if only one stays.)

### test_integration.py (41 tests)
- (not touched: every 410 there is a used-up public link or invitation)

### test_integration_client_server.py (22 tests, 24 cases; its `_gc_tombstones` is used by eight other files)
- SURVIVES `test_new_device_and_full_resync_survive_tombstone_gc`: after a folder was deleted a new device and "download again" work and show only what is left. Take out the clearing; delete the helper `_gc_tombstones` (522-531) when its users are changed.
- (21 others: not touched)

### test_inv1_restore_admin_from_log.py (4 tests; the restore route, though it does not write the word)
- OWED[9] `test_the_cached_admin_does_not_put_back_a_lost_rotation`: the server's old table still calls Anna the admin; what the signed log says counts.
- OWED[9] `test_the_restored_logs_admin_puts_it_back`: the person the signed log names as admin gets through although the table does not know it.
- OWED[9] `test_with_a_held_log_the_cached_admin_does_not_put_back_a_lost_rotation`, `test_with_a_held_log_its_admin_puts_the_rotation_back` (2 tests): the same when the server kept part of the log.

### test_inv2_restore_within_append.py (12 tests, 23 cases, 2 of them random with 2,000 examples and 11 saved seeds; the restore route)
The route goes, so does the file. **Its idea is owed as a whole:** a random history made through the ordinary door, then a request for the new door made by somebody who signs whatever his keys allow, and a judge that asks the ordinary door record by record. `Honest`, `Keys`, `Forger` and `append` (about 330 lines) can be moved to a helper for that; the nine excuses E2 to E9 may not be moved, the new door must need none of them. `test_inv1_restore_admin_from_log` and `test_r12_inv2_revoked_author_restore` import from here.
- OWED[7] `test_restore_takes_nothing_the_normal_path_refuses`: no request after a loss gives anybody more than an ordinary request would.
- OWED[8] `test_the_admin_puts_back_the_honest_history`: whatever an honest team did, its admin gets in after a loss.
- OWED[7] `test_counterexample_the_admin_re_adds_a_member_on_keys_of_its_own`: the admin cannot use a loss to put keys of his own under a member's name.
- OWED[10] `test_counterexample_the_admin_role_to_a_rotation_the_server_lost`: nobody becomes the only admin on keys his account does not have; else the team is frozen.
- OWED[10] `test_the_member_with_the_lost_rotation_uploads_the_handover_itself`: the new admin himself, who has those keys, gets through.
- OWED[10] `test_counterexample_a_re_add_on_the_members_own_lost_rotation`: a member who made new keys after the backup is taken with the new keys, as a member (2 cases: as admin not).
- OWED[11] `test_counterexample_a_recovery_key_the_same_batch_retires`: a recovery key named in the middle of the request and dead at its end blocks nothing.
- LOSES `test_counterexample_a_rotation_on_keys_the_admin_gave_a_left_membership`: a proof that the restore and the ordinary door agree in one corner of excuse E6. No restore, no excuse.
- LOSES `test_the_oracle_still_refuses_a_rotation_on_membership_keys_the_uploader_lacks`: tests the judge itself for E6.
- OWED[7] `test_a_restore_holds_the_users_checks_on_its_history`: somebody still waiting for approval does not get in through a loss.
- OWED[7] `test_a_restore_holds_one_admin_between_two_rotations`: there is never a second admin, not even between two records of one request.
- LOSES `test_inv2_saved_counterexample`: 11 saved seeds of the restore door (they go with it; `clean-start.md`, X).

### test_inv3_replay_over_tombstone.py (1 test, 2 cases; `tests/legacy_gc.py`)
- SURVIVES `test_an_old_version_never_replaces_a_held_tombstone`: a lying server cannot bring a deleted password back by serving the old copy again. Drop the case "really collected" and the parameter `floor_lie`; the lie is then simply an old copy under a new commit number. `clean-page-core.md` says the same.

### test_inv6_every_writer_locked.py (11 tests, 33 cases, inventories of the desktop)
- SURVIVES `test_the_outbox_kinds_are_the_ones_this_test_knows`: no new kind of waiting thing appears unnoticed. The kinds `reseed` and `withdrawal` leave the list with their modules.
- SURVIVES `test_a_raw_outbox_write_of_any_kind_without_the_lock_is_refused`, `test_a_write_waits_for_another_process_holding_the_lock` (2 tests): two programs on one vault never write over each other. The first follows the list by itself; the second loses its line "a withdrawal".
- SURVIVES `test_every_lock_site_is_recorded`: no lock is taken away unnoticed. Five lines go: `log_put_back`, `reseed` (two), `team_log_forget`, `team_log_fork.follow_server`. p32 has moved one more line here; take its version.
- (7 others: not touched)

### test_inv7_forget_offer.py (6 tests; desktop and page over `tests/vectors/team_log_mismatch.json`)
"Forget the team log" is one of X's files on the desktop (`V/team_log_forget.py`), **but the page's `handleForgetTeamPin` and the phone's `forgetTeamLogPin` are not in X's list, and list 2 no. 7 of `clean-desktop.md` says `forget-pin` stays until 4.6a.** One decision is needed for all three programs (question A below). The lines here assume it goes everywhere.
- SURVIVES `test_the_vectors_are_the_builders`: the vector file is what its builder makes. The fields `forget` and `risk_marker` go; the 165 pairs "what I hold, what the server shows, followed or refused and why" stay. They are the best guard X has.
- SURVIVES `test_the_desktop_offers_to_forget_exactly_where_the_log_is_lost`, `test_the_page_offers_to_forget_exactly_where_the_log_is_lost` (2 tests): a device follows a log only if it continues its own; every other one is refused with its reason. Compare `follows` and `refused` only. The stub for the restore (`_restore_server_team_log`, `restoreWebTeamLog`) goes.
- SURVIVES `test_every_client_takes_the_one_list_from_the_core`: the reasons stand in one place. The true/false behind each reason goes, or is false everywhere.
- LOSES `test_every_confirm_before_forgetting_names_the_risk`: before forgetting, page and phone say RISK. No forgetting, no text. (What the new screen must say is in OWED[12].)
- SURVIVES `test_every_client_names_the_same_cause`: desktop and page give the same reason. Unchanged.

### test_inv7_unlock_never_blocked.py (9 tests; desktop)
- SURVIVES `test_the_vault_opens_and_only_the_team_waits`: whatever is wrong with the team's log, my vault opens and I can write. Only the text expected for "my keys name another team" changes: it may not name a command that is gone.
- SURVIVES `test_every_personal_write_goes_on_while_the_team_waits`: twelve kinds of private changes all work meanwhile. Unchanged.
- SURVIVES `test_status_names_the_refusal_and_its_way_out`, `test_a_refused_recovery_reset_names_the_refusal_first` (2 tests): `sezam status` ends well and names what to do. `WAY_OUT["anchor_conflict"]` gets the new text ("ask your admin").
- SURVIVES `test_status_on_keys_naming_another_log_before_this_device_holds_one`: the same before the first log. Unchanged.
- SURVIVES `test_server_keys_on_a_damaged_copy_are_taken_and_the_pull_repairs_it`, `test_a_damaged_copy_is_fetched_again_under_its_pins` (2 tests): a damaged copy of the log is fetched again, and only if it is the same log. Drop `offers_forget`; the stub for the restore goes.
- LOSES `test_an_unreadable_list_of_left_logs_opens_and_names_its_way_out`: a damaged list of "logs I left" keeps nothing shut. Only `forget-pin` writes that list. If `forgotten_genesis` stays (question A), so does the test.
- OWED[12] `test_conflicting_pins_are_left_together_and_the_vault_follows_the_team_again`: I can leave a team that is gone, on purpose, and follow the new one; my private things stay.

### test_inv7_web_unlock_never_blocked.py (1 test, 4 cases; the real page in node)
- SURVIVES `test_the_web_vault_opens_and_only_the_team_waits`: the page signs in, shows and takes private items, and says why the team waits. In the case "server went back" the page no longer offers its records: the patch of `prepare_restore` and the check of `/api/team-log/restore` go; expect instead that **no request with log records left the page**. The case "keys name another log" ends after "refused": its way out is OWED[12].

### test_inv8_forget_acts_only_on_lost.py (2 tests; desktop and page, all vector cases)
- OWED[12] `test_the_desktop_forgets_exactly_where_the_log_is_lost`, `test_the_page_forgets_exactly_where_the_log_is_lost` (2 tests): a device never leaves its team for a server that went back, shows a branch, half a log or a forged record, whatever the person types.

### test_key_change_past_gc_floor_sm40.py (3 tests; `tests/legacy_gc.py`)
- SURVIVES `test_password_change_goes_out_after_the_server_compacted_past_the_device`: a new password made on a phone that is behind goes out, brings the key of a folder the phone did not know, and the laptop comes in with it. Take out `_gc(db)`; rename.
- SURVIVES `test_org_recovery_takes_in_a_folder_key_made_elsewhere`: a password reset with printed shares does the same. Unchanged, no clearing in it.
- SURVIVES `test_org_recovery_goes_out_after_the_server_compacted_past_the_device`: then the same as the one above plus "locked and opened again". Take out `_gc(db)` and join the two.

### test_key_store_survives_full_resync.py (2 tests; the server loses an archive and an old key)
- SURVIVES `test_full_resync_keeps_the_history_under_a_key_held_through_an_archive`: last month's version of a password still opens after "download again", even if the server no longer has its key. Unchanged (the loss is made by hand in the test). 4.3 keeps `key_store` whole.
- SURVIVES `test_full_resync_keeps_first_what_no_pull_kept`: the same if no pull before had put the key aside. Its device is one of an older Sezam, so L4 may ask for it; it costs nothing and guards the order inside the switch. Unchanged.

### test_landed_change_of_detached_dek_sm64.py (1 test; `tests/legacy_gc.py`)
- SURVIVES `test_a_key_change_sends_a_detached_dek_under_its_folder`: I deleted a folder and downloaded again; the next password change still goes out. Take out `_gc(db)`; the line `node_id is None` may then not hold and can go (e).

### test_lost_log_put_back_over_two_rotations_sm21.py (1 test; `team_log_fork`, `log_put_back`)
- OWED[13] `test_a_device_follows_a_lost_log_put_back_with_one_link_over_its_rotations`: Anna made new keys twice, then the server lost the log; her laptop and her stale phone end in one team, on her newest keys.

### test_marks_stay.py (2 tests, 4 cases)
- SURVIVES `test_a_device_that_was_away_for_200_days_learns_of_a_delete`: after 200 days one ordinary pull brings all deletes. Unchanged. It is guard 1 of L1 without the unsent edit: add one.
- LOSES `test_an_old_setting_for_the_clean_up_stops_no_server`: a server with last year's setting starts. There is no such server.

### test_numbers_server.py (8 tests; one of them uses a database "an older server cleared")
- LOSES `test_a_collected_item_comes_back_above_the_number_it_had`: an item whose mark was cleared comes back with a higher number. No marks are cleared, no such database exists (L1).
- (7 others: not touched; they hold the limits of numbers, the server's own time, a wrong clock and a server that was put back)

### test_pending_states_blocks.py (5 tests, 16 cases; the table "what waits, and what still works")
- SURVIVES `test_every_operation_has_rules_and_every_rule_a_known_operation`, `test_each_state_refuses_exactly_what_the_table_says`, `test_every_rule_decides_some_case_and_names_the_way_out`, `test_only_the_rekeyed_items_wait` (4 tests): something that waits stops only what it must, and the refusal names the way out. Unchanged by X and L1; 3.3a and 3.4 empty the table.
- SURVIVES `test_status_names_a_way_out_of_every_state`: every waiting state names a way out. The case `server_reseed` goes with `V/reseed.py`; the case `old_change` goes later with L4.

### test_r11_p1_2_cheap_refusals_first.py (3 tests; `/api/auth/rejoin`, the refill of an empty server)
- OWED[14] `test_a_rejoin_with_keys_the_log_does_not_hold_checks_no_archive`, `test_a_refused_rejoin_spends_its_challenge_before_the_archives`, `test_a_refused_reseed_spends_its_challenge_before_the_archives` (3 tests): a stranger at a door without a sign-in is refused before the server does any dear work, and may not try the same challenge twice.

### test_r11_p2_6b_unknown_hash_keeps_held.py (2 tests, 4 cases; a value `gc_floor_seq=0`)
- SURVIVES `test_a_copy_whose_hash_is_not_known_leaves_the_held_one`, `test_known_hashes_decide_as_before` (2 tests): a copy whose fingerprint is missing never replaces mine; one with the same number and another fingerprint is reported as a lie. Take the field `gc_floor_seq` out of the call.

### test_r11_phone_gc_410.py (1 test, with `mobile/test/r11_phone_gc_410_test.dart`)
- SURVIVES `test_the_phone_sends_its_unsent_work_after_a_410_from_gc`: a phone that was away for months keeps what was typed on it, sends it, and learns of every delete. **This is guard 1 of L1 for the phone.** Take out `_gc_tombstones`. In the Dart file the deleted item now goes by the ordinary pull: drop the three lines that expect it to be kept and named (`contains('gone')`, `notServed == [gone.id]`, the delete by hand). Rename both.

### test_r11_rollback_one_reply.py (7 tests; desktop. Take p32's version: it also checks that no request is sent)
- SURVIVES `test_one_lower_head_then_honest_replies_leave_nothing`, `test_one_other_token_then_honest_replies_leave_nothing`, `test_a_consistent_reply_clears_the_flag_and_the_push_goes_out` (3 tests): one odd answer is not a server that went back; the device asks again and goes on sending. Unchanged.
- SURVIVES `test_a_server_that_went_back_gets_no_push`: a server that went back gets nothing from me. Unchanged. **This is X's most important guard on the desktop.**
- SURVIVES `test_the_copy_from_before_the_full_resync_restores_and_its_writes_go_out`: what I had typed and not sent ("x") is in the saved copy and goes out after I restore that copy. Its second half is OWED[15]: an item I *had* sent and the server lost ("lost") goes out today only through `_requeue_lost_by_restore` (`V/sync_push.py:183`, p41a), which X deletes. Keep the test with the first half.
- SURVIVES `test_a_410_from_tombstone_gc_keeps_the_unsent_work_and_sends_it`: a laptop away for months keeps its unsent edit and learns of the deletes. **Guard 1 of L1 for the desktop.** Take out the clearing and the lines about the floor; the deleted item goes by the ordinary pull.
- SURVIVES `test_the_cli_fails_on_a_rollback_and_a_full_resync_needs_the_password`: the command says it loudly and asks for the password before "download again". Unchanged.

### test_r11_web_rollback_one_reply.py (4 tests; the page)
- SURVIVES `test_one_lying_reply_asks_nothing_and_takes_nothing`, `test_an_error_mentioning_410_starts_no_full_pull` (2 tests): one odd answer, or an error with "410" somewhere in its text, asks nothing, downloads nothing and leaves the unsent item waiting. Unchanged; the second needs a new name when 410 is gone.
- SURVIVES `test_taking_a_restored_server_needs_the_password`: the page takes over a server that went back only with the password, and saves a file first. Unchanged until 4.3.
- SURVIVES `test_a_410_from_tombstone_gc_keeps_the_queue_and_sends_it`: the page keeps its queue after a long absence and sends it. Take out the clearing and the check for status 410.

### test_r12_410_pull_learns_the_server.py (1 test)
- SURVIVES `test_the_pull_from_zero_after_a_410_brings_the_other_devices_edit`: my pull brings the other device's edit, and my next edit does not throw it away. In doubt: without the clearing it is an ordinary pull, and other tests hold that. Keep it if it costs nothing.

### test_r12_cursor_never_past_the_head.py (1 test)
- LOSES `test_a_floor_past_the_head_does_not_skip_the_next_commit`: a server names a floor above its newest change, and my device would skip what the phone writes next. The field is gone (L1). What remains, "my place is never above the server's newest change", is said by `test_core_differential`.

### test_r12_former_admin_queues_no_revocation.py (2 tests)
- OWED[16] `test_a_former_admin_does_not_wait_on_a_revocation_it_cannot_run`: after a loss the computer of a former admin does not wait for something only the admin can do.
- SURVIVES `test_a_former_admin_holding_a_removed_members_envelopes_queues_nothing`: the same without any loss. Unchanged until 3.4 ends the queue.

### test_r12_full_resync_keeps_keys_the_log_names.py (1 test)
- OWED[17] `test_full_resync_keeps_the_folder_key_the_log_names`: a folder key only this device has is not thrown away because the server lost it.

### test_r12_inv2_revoked_author_restore.py (6 tests, 13 cases; the restore route)
- OWED[21] `test_a_member_with_a_revoked_admins_key_cannot_restore_itself_to_admin`: a member who got hold of the key of a removed admin cannot make himself admin through a loss (6 cases).
- LOSES `test_the_admins_restore_of_a_revoked_authors_records_ends_where_the_rows_are`: an exception (E8) of the old door. No door, no exception.
- OWED[9] `test_the_admin_puts_back_the_log_lost_from_a_handover_on`: the server lost the end of the log; Boris, who got the role in the lost part, is the admin again, and a member who brings the same records changes nothing.
- OWED[9] `test_a_stale_row_does_not_vouch_for_a_forged_end`, `test_a_stale_admin_row_does_not_let_a_revoked_admins_key_make_a_member_admin` (2 tests): the server's own table proves nothing against a signed log.
- LOSES `test_rows_naming_c_the_admin_are_run_1001_with_b_and_c_swapped`: states that the old door could not tell an honest log from a forged one here. The new design must *not* keep this; OWED[21] says the opposite.

### test_r12_known_open.py (1 test)
- SURVIVES `test_r12_known_open`: a random case nobody has mended yet is not forgotten. The list `known_open_programs.json` is empty today, so it runs nothing. Unchanged; the 90 lines of history above it are a diary and can go with the documents.

### test_r12_n1_from_zero_omits.py (2 tests; desktop)
- SURVIVES `test_a_410_and_a_list_without_held_objects_drops_nothing`: a list from the server that leaves out three of my items deletes none of them, and their old versions stay. **Guard 3 of L1.** `start_lying` makes the device ask from 0 by setting `gc_floor_seq`; after L1 nothing asks from 0 by itself, so use `full_resync` instead of `pull`. The helper is shared with the phone's test.
- SURVIVES `test_status_names_them_and_a_delete_here_settles_it`: `sezam status` counts them, and deleting one here ends it. Same change. Until 4.3, where the list takes over.

### test_r12_n1_phone_from_zero_omits.py (1 test, with `mobile/test/r12_phone_from_zero_omits_test.dart`)
- SURVIVES `test_the_phone_keeps_what_a_list_from_0_leaves_out`: the same on the phone. Same change: `fullResync` in place of `sync` for the lying answer.

### test_r12_seed120504_ai_off_after_a_reseed.py (2 tests)
- OWED[28] `test_the_rotated_device_anchors_its_off_before_the_rotation_is_sent_again`: "AI off" works also on the day of a loss, with new keys the server has not heard of yet.
- SURVIVES `test_the_retired_key_alone_anchors_nothing`: a stolen old laptop, with keys that were replaced, cannot switch anything about AI. Its set-up restores the server; an ordinary change of keys on the other computer is enough.

### test_r12_seed120504_off_waits_for_the_sibling_rotation.py (2 tests, both replay a recorded random case that contains a refill)
- OWED[28] `test_the_off_waits_for_the_sibling_and_is_anchored_once_its_rotation_is_sent`: "AI off" typed on a computer with old keys works there at once and reaches the server later.
- LOSES `test_without_a_sibling_holding_the_rotation_the_refusal_fails_the_oracle`: tests the judge of the random test, for a step that goes.

### test_r12_seed120504_rejoin_after_a_queued_removal.py (2 tests, the same kind)
- OWED[18] `test_a_rejoin_after_the_queued_removal_landed_is_refused_as_expected`: a removed person does not come back through a loss.
- LOSES `test_a_server_revocation_without_a_signed_removal_is_no_removal_for_the_oracle`: tests the judge for the same step.

### test_r12_tl2_rejoin_equivocation.py (1 test)
- OWED[15] `test_a_rejoin_reports_and_saves_the_member_copy_the_server_replaces`: Boris had sent another text of an item; after the loss the server has Anna's. His is saved first and he is told which item it is.

### test_r13_archives_of_a_former_admin.py (10 tests, 21 cases; `key_resend`, refill, rejoin)
The whole file is about "archives": small sealed notes that said which old key a new key replaced and whom it shut out. The new start does not need them for that: the signed log says it.
- OWED[24] `test_a_member_who_is_back_after_a_restore_gets_the_next_key`: Erin joined after the backup; she is back and reads, also when Dave had been the admin in between.
- OWED[19] `test_after_a_reseed_any_admin_device_can_tell_whom_the_re_keys_removed`, `test_the_archive_names_whom_the_former_admin_removed` (2 tests): it is not forgotten that Dave, as the admin of that week, removed Carol; even a new laptop knows it.
- OWED[29] `test_two_admin_devices_send_the_same_key`: Anna's two computers both try to put things right; both end in step.
- OWED[17] `test_a_reseed_before_the_re_key_the_handover_owes`: the server is lost right after the role came back, before the new keys were made; everybody still reads.
- LOSES `test_a_saved_copy_brings_them_too`: the saved copy brings the sealed notes back too. It looks at nothing but the notes; that a saved copy brings the *items* back is held elsewhere (OWED[15]).
- LOSES `test_a_former_admins_resync_takes_no_key_over`: a guard of "send lost keys again".
- OWED[16] `test_the_former_admin_goes_on_after_the_admin_sent_his_key`, `test_a_former_admin_changes_the_password_after_the_admin_sent_his_key` (2 tests): Dave, admin for a while, goes on working after the loss, and his next change of password goes through.
- SURVIVES `test_which_copy_a_full_resync_leaves_to_the_other_account`: a damaged key from the server never replaces my working one. Two of its three cases need no loss (`_restore_own_dek_wraps`, `V/sync_resync.py`); the third ("a replaced key somebody else signed") goes with X. Needs its own small set-up, the fixture `interim` goes.

### test_r13_archives_sent_again.py (10 tests, 23 cases; `key_resend`)
- OWED[24] `test_a_member_who_joined_after_the_backup_gets_the_next_key`: the same for Erin with four pairs of devices.
- LOSES `test_what_a_cut_push_did_not_bring_goes_with_the_next_resync`: a download sends the missing keys once more. After X it sends nothing. The ordinary case, a push cut in the middle goes on with the next push, needs no resync.
- OWED[19] `test_a_lowered_member_keeps_what_the_log_gives_and_nobody_is_removed`: Carol was lowered to reading after the backup; she reads and does not write, and nobody is out by mistake.
- OWED[19] `test_the_archives_name_the_removed_after_the_log_is_lost_too`: no key is made for Carol because the old log still has her.
- LOSES `test_a_replaced_key_is_nobodys_audit_key`: a key sent again without its folder was taken for the key of the audit log. Only `key_resend` sends such keys.
- SURVIVES `test_the_admin_is_told_why_no_key_went`, `test_the_admin_is_told_of_a_removal_that_is_known` (2 tests): somebody who was removed once and is in the team again gets no key by himself; Anna is told the command that gives it. That is the repair of missing envelopes, which stays until p33 (`V/sync_own_keys.py:281`). The second needs no loss at all; the first needs a set-up without one (take the note away by hand). `_removed_and_let_in_again` comes from `test_r13_removal_unnamed.py`: move it.
- LOSES `test_the_page_reads_the_archive_of_a_key_that_names_no_folder`: such keys are gone.
- OWED[16] `test_an_interim_admins_resync_sends_no_archive`: Dave's computer sends nothing the server must refuse.
- OWED[24] `test_the_way_out_where_a_new_admin_has_only_the_page`: also an admin who has only the page can let Erin in again.

### test_r13_d13_sae1_saved_copy_holds_it.py (5 tests, 7 cases; replays two recorded random cases)
- OWED[15] `test_cs_entry_is_in_its_saved_copy_and_one_restore_brings_it_back`, `test_the_pages_edit_is_in_its_takeover_download_and_its_import_takes_it_in_again` (2 tests): something I had sent, the server lost and nobody else in the team has any more, is in my saved copy and comes back in one step; on the page in its file.
- LOSES `test_m6_ends_removed_by_the_servers_log_with_no_live_envelope`: checks only that the recorded case still gets there.
- OWED[18] `test_no_member_the_log_removed_holds_the_key_of_a_live_object`: a removed person has no key of anything that lives.
- LOSES `test_the_oracle_names_a_removed_member_the_server_does_not_know_holding_a_key`: tests the judge with `lost_grant_keys` switched off.

### test_r13_d14_sa_item_below_a_resealed_folder.py (2 tests; one old row put on the server by hand)
- SURVIVES `test_the_item_below_a_folder_taken_to_seal_again_is_the_servers`: my computer never puts its older copy of an item over the newer text my other device has sent. Unchanged; what it uses (`reseal_plan`) stays until 4.2b.
- SURVIVES `test_a_copy_below_a_taken_folder_refused_on_its_own_stays_refused`: an old text of a removed person does not replace the admin's newer one on her computer. The end changes: after X "download again" sends nothing, so the admin's text stays on her computer and is *not* sent (see question B).

### test_r13_d14_sa_kept_copy_below_a_refused_folder.py (4 tests; 5 in p32)
- SURVIVES `test_the_kept_copy_below_a_refused_folder_waits_for_the_servers_copy`: my older copy waits, and gives way when the folder is good again. Unchanged.
- SURVIVES `test_the_kept_copy_below_a_refused_folder_does_not_replace_the_other_devices_edit`: my older copy never replaces the phone's edit. Drop the three lines that expect the folder to be sent again by itself; the phone's edit then shows here only when somebody mends the folder (question B).
- OWED[15] `test_an_own_newer_copy_over_an_older_one_below_a_refused_folder_still_goes_back`: the server went back behind an edit I had sent; the edit is not lost.
- SURVIVES `test_below_a_folder_taken_the_folders_the_same_pass_applies_decide`: Boris' edit in a folder that was moved is judged by where the folder is on the server. Unchanged, until 4.2b.
- *(p32 only)* `test_two_copies_of_one_number_below_a_refused_folder_are_a_question`: two texts with one number are a question, nothing is replaced before the answer. SURVIVES; the laptop's edit must be unsent in the set-up, because after X nothing sent goes out again. (Not in the counts, they are p41a's.)

### test_r13_d14_sa_r2_waits_end_synced.py (9 tests, 10 cases; `resync_went_back`)
- SURVIVES `test_an_edit_while_the_kept_copy_waits_is_a_named_conflict`, `test_a_change_below_a_folder_refused_on_its_own_supersedes_it_and_names_the_conflict` (2 tests): if I edit an item the server also has newer, I am asked; the phone's edit is never replaced unseen. Unchanged; this is `rekey_trash`, which stays until 4.2b. The second needs ordinary pulls only.
- OWED[15] `test_the_folder_the_server_went_back_on_goes_back_from_the_device_that_held_it`: the server lost a change of a folder that my computer still has; it comes back.
- SURVIVES `test_the_folder_above_copies_that_wait_goes_back_whatever_its_version`: a lying server holds a folder that a removed person signed, with a number above everybody's; the phone's edit of an item in it must still reach the laptop. **Its end changes:** today "download again" sends the good folder by itself; after X only an edit of the folder does (`test_a_change_below_a_folder_refused_on_its_own_supersedes_it_and_names_the_conflict` shows that way). Nothing is lost, but the laptop does not see the phone's edit until then, so 4.2a must name the folder with its way out (question B).
- SURVIVES `test_a_copy_refused_on_its_own_above_the_own_copy_still_makes_it_go_back`: a text a removed person signed does not replace mine. Only "mine stays here" survives, "mine is sent again" goes (question B).
- SURVIVES `test_the_own_copy_the_server_holds_below_a_refused_folder_is_not_sent_again`: nothing is sent twice. Drop the line that expects the folder to be sent.
- SURVIVES `test_a_newer_folder_copy_the_log_does_not_take_yet_is_not_sent_over`: the server keeps back the end of the log; my old name of a folder does not go over the new one, and the new one comes with the log. Unchanged.
- SURVIVES `test_a_member_who_may_not_write_the_folder_does_not_send_it_again`: a person who may only read sends nothing the server refuses. Trivial after X (nothing goes again); keep it as a guard.
- SURVIVES `test_a_folder_with_unsent_work_here_is_not_sent_again`: "download again" does not send my unsent new name; it is in the saved copy. Unchanged.

### test_r13_d15_sa_lost_rekey_record.py (9 tests; `lost_rekey_record`)
- OWED[19] `test_the_admin_puts_back_its_re_key_the_lost_log_took_and_every_device_syncs`, `test_a_device_of_the_admin_puts_back_the_re_key_and_the_removal_a_lost_log_took` (2 tests): Anna removed Carol on one computer; the server lost that; her other computer does not know it. Carol stays out all the same, and nobody else loses the folder.
- LOSES `test_only_this_accounts_own_re_key_of_the_current_key_goes_back`: the guards of the function that goes, one after the other.
- OWED[18] `test_a_revoke_after_the_loss_keeps_the_lost_key_from_becoming_current`: a key a removed person may have seen never becomes the current one.
- OWED[20] `test_a_member_holding_the_new_key_cannot_make_the_admin_remove_anyone`, `test_a_forged_archive_that_opens_removes_nobody`, `test_a_reseed_and_a_new_admin_device_never_remove_the_member_a_forged_tag_names` (3 tests): Boris, a member, cannot forge something that makes Anna's computer throw out Dave.
- LOSES `test_a_removal_tag_counts_only_for_the_member_this_accounts_own_record_names`, `test_the_removal_counts_only_from_the_first_own_signed_record_after_the_key_was_made` (2 tests): details of the same function.

### test_r13_d15_sa_web_lost_rekey.py (8 tests; the page). Its helpers `_state` and `_sync` are used by 29 other files: move them first.
- OWED[19] `test_the_pages_lost_removal_is_put_back_and_the_new_admin_syncs`: the same when the removal was made on the page and Boris is the admin afterwards.
- LOSES `test_an_unlabelled_audit_key_still_gives_the_record_and_the_item_survives_the_handover`: a server from before a label existed.
- OWED[17] `test_a_new_tab_revoking_again_keeps_what_the_lost_re_key_sealed`: no item is left behind under a key the log lost.
- SURVIVES `test_the_handover_seals_the_key_the_new_admin_lost`: **live, no loss needed:** whoever becomes the admin gets the key of every folder, also of one he had none for. Set-up without a loss: take his envelope away by hand. Until 3.4.
- SURVIVES `test_a_re_key_the_admin_cannot_make_names_the_way_out_and_blocks_nothing`: **live:** one folder Anna cannot give a new key stops nothing else, and she is told who can. Same set-up. Until 3.4.
- LOSES `test_the_re_key_seals_again_only_this_accounts_copies_under_its_own_lost_successor`, `test_the_lost_successor_is_followed_down_the_chain_and_proven_by_the_old_key` (2 tests): units of `webLostSuccessors` (`P:4882`, p41a). **Careful:** `webGrantsWithoutKey` (`P:4508`), which stays until p33, calls it too (`P:4524`).
- SURVIVES `test_the_pages_re_key_record_is_sealed_with_a_key_of_its_own_account`: what the page writes into the audit log about a removal can be read by the admin alone. Unchanged until p33 3.3a decides whether the record stays.

### test_r13_d26_sa_reseed_behind_the_log.py (2 tests, 6 cases; p32 has one line more)
- OWED[17] `test_a_reseed_behind_the_log_puts_back_the_folder`: Anna's laptop knows from the log that a folder has a newer key, but has not got it. After the loss the folder is back all the same, **and so is its trash**.
- OWED[15] `test_an_item_the_laptop_never_saw_is_named_and_comes_back_under_the_new_key`: an item only the other computer has is named there and comes back.

### test_r13_f1114_rejoin_resumes.py (1 test, a recorded random case)
- OWED[5] `test_a_rejoin_that_waits_for_a_lost_record_resumes_and_ends`: coming back that was interrupted goes on at the next sync and ends.

### test_r13_folder_key_lost_with_a_former_admin.py (3 tests, 4 cases; `lost_log_key`)
- OWED[17] `test_the_admin_re_keys_a_folder_whose_current_key_the_restore_took`: only Boris' computer has the newest key of a folder, because he was the admin that week; after the loss everybody reads and writes there again.
- SURVIVES `test_a_key_the_server_holds_is_not_lost`: **live, no loss in it:** the role went to Boris and back, Anna has not pulled yet; her computer waits for the key instead of making another, then makes the one the handover owes. Drop the one line with `lost_log_keys`. Until 3.4.
- SURVIVES `test_a_refused_key_the_log_still_names_current_is_kept`: a computer that alone has a folder key does not throw it away because the server refused it. In doubt: this is the function X must look at first (`forget_superseded_own_keys`, `V/sync_collect.py:110`). The set-up here is a loss; I found no test that gets there without one. If the function stays until 3.3b, this test needs such a set-up.

### test_r13_fork_given_up_follow_server.py (4 tests; `team_log_fork`)
- OWED[22] `test_the_third_member_takes_the_named_way_out_and_follows`, `test_a_fingerprint_that_is_not_the_head_admins_gives_nothing_up`, `test_only_the_records_given_up_are_followed_without` (3 tests): the role went to Boris after the loss. Carol's computer never follows by itself, is told whom to ask, takes the right fingerprint only, and one yes is a yes to one start.
- LOSES `test_the_core_follows_only_with_the_records_named`: a unit of the core function that goes (`fork_refusal`).

### test_r13_fork_over_passed_rotations.py (10 tests, 19 cases; desktop, page and phone)
- OWED[13] `test_every_desktop_follows_the_log_with_the_rotations_in_between`, `test_the_page_follows_either_log`, `test_the_phone_follows_the_log_with_the_rotations_in_between`, `test_the_rotation_made_since_the_backup_is_linked_again`, `test_the_rotations_the_backup_has_none_of`, `test_a_member_follows_the_log_that_goes_on_from_the_keys_it_saw`, `test_a_members_page_too`, `test_and_a_members_phone` (8 tests): Anna made new keys two or three times, the server lost some of it, and her computers know different parts. All of them, and Boris', end in one team, and each reads what the others write.
- OWED[19] `test_what_the_laptop_changed_on_its_own_log_is_made_again`: Boris was lowered to reading in the lost part; he stays lowered.
- OWED[10] `test_and_when_the_desktop_behind_reseeds_the_server`: the computer that puts the server right still has Anna's older keys; the newest ones count at the end all the same.

### test_r13_fork_role_handed_after_restore.py (3 tests; `team_log_fork`)
- OWED[22] `test_the_member_the_admin_handed_the_role_to_follows_the_restored_log`, `test_the_role_handed_on_reaches_the_member_too` (2 tests): Boris got the role on a server that had lost something his own computer knows; he is not shut out of the team he leads.
- OWED[12] `test_a_device_the_role_is_not_with_still_waits`: everybody else's computer follows only after a yes.

### test_r13_grant_key.py (19 tests, 47 cases; restore, log lost, and seven tests without either)
**Not one file but two.** Seven tests hold the repair of missing envelopes, "somebody has a right but no key", which happens without a loss and stays until p33.
- OWED[23] `test_a_grant_the_server_lost_whole_brings_its_key`, `test_a_folder_shared_first_after_the_backup`, `test_whichever_device_makes_the_grant_again`, `test_the_command_the_resync_prints_succeeds`, `test_the_key_a_removal_made_meanwhile_reaches_him`, `test_the_others_get_the_new_key_of_a_folder_the_log_lost_with_the_removed` (6 tests): what Dave was given after the backup (a share, a higher right, a new folder) he has again after the loss, on his computer and on a new one, and what he writes reaches the others.
- SURVIVES `test_the_page_seals_each_key_once`: a server that hides an envelope does not make the page send a new one each time. Until 3.3b.
- OWED[24] `test_an_account_the_restored_server_lacks_holds_nobodys_key_back`: one person the server does not know holds up nobody else.
- SURVIVES `test_nor_does_it_a_rotated_members`: one envelope the server refuses stops nobody else's. The missing account is made by hand, no module of X takes part. Until 3.3b.
- SURVIVES `test_the_page_seals_a_raise_made_again_in_the_same_session`, `test_a_key_another_admin_gave_him_comes_back_too`, `test_the_admin_seals_none_to_itself` (3 tests): somebody with a right and no key gets it from the admin's computer or page; the admin gives none to herself. The envelopes are taken away by hand. Unchanged until 3.3b.
- OWED[19] `test_a_readmission_made_again_past_a_removal_brings_no_key`, `test_nor_does_one_whose_removal_re_keyed_nothing`, `test_a_removal_behind_lost_lowerings_brings_no_key_either`, `test_a_lowered_member_gets_the_new_key_at_the_lower_level` (4 tests): of two pieces of news about a person after the backup, the removal or the lower right is not overrun by the older friendlier one; Anna is asked.
- LOSES `test_a_removal_the_log_does_not_name_brings_no_key`: an older server that took the new key and not the record.
- SURVIVES `test_one_removed_before_whose_key_is_gone_or_does_not_open`: a person who was removed once gets a missing key only by a command of the admin. No loss in it. Until 3.3b.
- SURVIVES `test_the_page_seals_nothing_while_a_removal_of_its_own_waits`: while the page has not yet got Dave's removal through, it gives him no key. No loss in it. Until 3.3a.

### test_r13_grant_key_rules.py (9 tests, 46 cases; the rules on their own)
- SURVIVES `test_a_member_with_no_key_at_the_logs_level_gets_one`, `test_nobody_gets_one_where` (2 tests): to whom the page gives a missing key, and the eight reasons why not. Unchanged until 3.3b; the cases with K4 (a key the log does not know) have no honest origin after X but do no harm.
- LOSES `test_a_key_the_server_lost_and_the_next_passed_over_holds_nobodys_key_back`, `test_a_key_passed_over_counts_as_no_hidden_removal_on_the_desktop` (2 tests): a key the server lost and the next one skipped.
- SURVIVES `test_a_former_admins_archive_counts_when_this_account_sent_it_again`: what Dan did as the admin counts for the page. Keep the first, third and fourth case (no loss in them); the others go.
- SURVIVES `test_only_the_admin_seals_and_never_to_itself`, `test_nothing_is_sealed_while_the_folder_waits_for_a_re_key_or_to_one_the_log_removed_once` (2 tests): unchanged until 3.3b.
- LOSES `test_only_a_readmit_the_server_halves_is_left_behind`, `test_only_a_readmit_cut_at_the_fork_is_a_removal_made_there` (2 tests): `unnamed_removal`, for the pair "remove and add" cut in two by a loss.

### test_r13_i10_reseed_without_the_founder.py (19 tests, 26 cases, 2 of them random with 400 examples; refill, restore route). Its class `Story` is used by `test_r13_i13_...`, which stays: move it first.
- OWED[25] `test_the_only_admin_brings_the_whole_team_back`, `test_a_founder_who_is_a_member_now_comes_back_as_one`, `test_the_role_changed_hands_and_the_re_key_it_owes_was_not_made_yet`, `test_they_move_into_no_personal_folder` (4 tests): the founder gave the role to Dave and is gone. Dave alone brings the whole team back, also the folders that hung in the founder's tree; he can rename them; nobody sees his private ones; the founder may come back as an ordinary member.
- OWED[18] `test_a_removed_founder_stays_out`: a removed founder gets no special door.
- OWED[5] `test_the_log_goes_whole_when_it_is_longer_than_one_upload`, `test_a_backup_from_the_middle_of_the_reseed_gets_the_log_from_dave` (2 tests): a long log, or a cut in the middle, leaves no half team.
- OWED[9] `test_daves_other_desktop_brings_what_the_reseeding_laptop_never_saw`: a laptop from before the handover does not make its owner's old state the truth.
- OWED[26] `test_a_backup_older_than_daves_account_names_the_way_out`: the server put back does not even know the admin; he can start all the same.
- LOSES `test_only_team_folders_the_admin_answers_for_move`, `test_an_admin_who_only_rejoins_moves_nothing`, `test_a_folder_whose_name_opens_keeps_it` (3 tests): units of `bring_team_folders_home` (`V/team_folders_home.py:54`, p41a), which only `reseed.py:676` calls. **The other half of that file stays**, see i13.
- OWED[9] `test_the_admin_the_log_ends_with_puts_it_back`, `test_nobody_else_and_nothing_else_does`, `test_a_former_admins_older_log_gives_way_to_the_rest_of_it` (3 tests): the person the newest signed log names is the admin, on his present keys, and nobody else; an older log of a former admin gives way.
- OWED[7] `test_property_no_restore_takes_more_than_the_main_path`: nobody gets more through a loss than by an ordinary request.
- OWED[10] `test_a_rotation_the_account_lacks_comes_with_the_log`: the admin's newer keys come with his log.
- LOSES `test_how_long_an_upload_may_be`: the limits of the old door. (4.4 has its own: 20,000 records.)
- OWED[8] `test_property_the_admin_puts_back_any_history`: whatever happened before, the present admin gets in.

### test_r13_i13_folder_in_a_removed_members_tree.py (24 tests, 32 cases; p32 has the same with `sync_send` for `sync_push`)
**The most dangerous file for a rough hand.** It names `rejoin_server` in two lines and stands on `Story` of i10, but its subject has *nothing* to do with a loss: a shared folder lay inside a private folder of somebody who was then removed. The admin's next push brings it home (`bring_removed_members_folders_home`, `V/team_folders_home.py:142`, called at `V/sync_push.py:128`; page `bringWebFoldersOfRemovedHome`, `P:9815`). Without it the admin's new computer does not show the folder at all.
- SURVIVES `test_the_removal_brings_the_folder_home`: the shared folder stays with the team. Drop the two lines with `rejoin_server`.
- SURVIVES `test_a_new_device_does_it_when_the_old_desktop_is_lost`, `test_the_page_says_which_folder_to_rename`, `test_removed_on_the_page`, `test_an_admin_who_only_ever_had_a_page`, `test_a_founder_who_stays_keeps_his_tree`, `test_whoever_led_in_between_and_leaves`, `test_a_member_device_moves_nothing_and_sees_it_once_the_admin_did`, `test_a_folder_the_founder_deleted_does_not_come_back`, `test_the_page_was_first`, `test_the_second_of_two_desktops_is_refused_and_follows`, `test_carol_writes_in_it_meanwhile`, `test_no_answer_from_the_server_costs_only_time`, `test_what_counts_as_left_with_its_owner`, `test_a_name_that_opens_stays`, `test_a_folder_named_by_who_may_not_is_kept_for_nobody`, `test_a_folder_deeper_in_the_tree_comes_too`, `test_a_move_made_up_by_who_may_not_moves_nothing`, `test_one_at_the_last_version_stays_and_the_other_comes`, `test_only_a_confirmed_admin_asks_the_server`, `test_what_the_page_counts_as_left_with_its_owner`, `test_the_page_brings_no_more_than_one_refresh_may` (21 tests): the same from every side: old and new computer, page, two devices, a line cut, a forged move. Unchanged; only the import of `Story`. 3.4 moves shared folders already at the handover and may then end the whole thing; not before.
- OWED[25] `test_a_backup_from_before_it_came_home`: the server is put back to before the folder came home; it comes home again.
- LOSES `test_a_lost_key_that_names_no_folder_is_looked_for_in_every_folder`: `webLostKeysReplaced` (`P:9458`), for keys the log lost.

### test_r13_i18_member_the_backup_does_not_know.py (12 tests, 22 cases)
- OWED[24] `test_her_desktop_rejoins_and_the_grant_arrives`, `test_a_member_with_only_the_phone_rejoins_there`, `test_a_member_with_only_the_page_is_removed_and_invited_again` (3 tests): Mia joined after the backup. Everybody else works on; Anna is told whom something waits for; Mia comes back from her computer, her phone or her browser and reads old and new.
- OWED[18] `test_her_old_desktop_does_not_come_back_after_the_removal`: if Anna removes her instead, her old computer does not get in.
- LOSES `test_the_settle_walks_the_rejoin_and_the_member_has_the_folder`, `test_a_folder_shared_before_that_did_not_wait_is_shared_again`, `test_any_other_wait_still_does_not_settle`, `test_a_wait_for_an_account_the_server_has_is_not_walked`, `test_a_server_without_its_log_is_no_reason_to_rejoin`, `test_a_wait_the_user_is_not_told_of_is_reported`, `test_a_way_out_that_does_not_heal_is_reported`, `test_a_folder_taken_back_meanwhile_is_not_asked_for` (8 tests): a step of the random test and its judge. The waiting state and `rejoin` go.

### test_r13_i19_held_delete_the_server_collected.py (6 tests, 12 cases; refill **and** `tests/legacy_gc.py`)
- LOSES `test_a_member_does_not_wait_for_deletes_the_server_collected`, `test_a_folder_collected_after_its_last_item_is_not_waited_for`, `test_a_delete_that_waits_on_is_asked_for_once_per_floor`, `test_a_delete_of_what_the_member_holds_waits_on`, `test_only_a_collected_delete_ends` (5 tests): nobody waits for ever for a delete the server has cleared away. Marks are never cleared, so a held delete can always come.
- OWED[27] `test_deletes_the_server_still_holds_come_in`: a delete made before the loss arrives also at a computer that at first does not trust its signer.

### test_r13_i21_queued_removal.py (14 tests, 40 cases; half of it has no loss)
- SURVIVES `test_the_removal_goes_with_the_next_push`, `test_a_key_the_pull_does_not_bring_holds_up_no_removal`, `test_nothing_is_pulled_without_need`, `test_who_was_never_the_admin_is_out_at_once` (4 tests): a removal the line cut off goes out with the next push, and Carol is told that she is out and how to take her own things. Until 3.3a (then a removal goes at once or not at all). Drop the imports of refill and rejoin.
- SURVIVES `test_the_keys_she_made_as_the_admin_are_read_before_she_goes`: **live, and it loses data without its code:** Carol was the admin for a while and made new folder keys; the removal waits until Anna's computer has read them. Otherwise nobody opens those folders again. Until 3.4.
- SURVIVES `test_a_server_that_went_back_is_settled_before_the_removal_goes`: nothing about the team is sent to a server that went back. A guard of X. Unchanged.
- OWED[18] `test_a_reseed_sends_the_removal_that_waited`: Anna had ordered Carol's removal and it had not gone out when the server died; Carol is out after the start, is told so, and can take her own things.
- OWED[17] `test_a_reseed_without_the_keys_she_made_ends_too`: a folder whose newest key nobody has any more stops nothing else.
- LOSES `test_the_machine_takes_the_removal_and_settles`, `test_any_other_refused_rejoin_is_still_reported`, `test_a_removed_member_who_is_not_told_is_reported`, `test_a_refused_rejoin_that_changes_the_vault_is_reported` (4 tests): the judge of a step that goes.
- SURVIVES `test_a_removal_that_waited_before_is_not_judged_again`, `test_an_admin_who_is_not_told_that_it_waits_is_reported` (2 tests): the judge checks that Anna is told her removal waits. No loss in them. Until 3.3a. The fixture's `reseed` goes.

### test_r13_i22_envelope_of_a_replaced_key.py (10 tests, 12 cases; the fixture refills the server)
- OWED[17] `test_the_envelopes_of_the_lost_key_do_not_wait_for_ever`: after a loss nothing waits for ever for a key nobody has.
- OWED[23] `test_a_reader_who_lacks_the_new_key_gets_it`: Dave, whose copy of the folder's new key got lost too, can read the folder.
- OWED[10] `test_an_identity_rotation_made_in_between_goes_out`: right after the loss I can make new keys.
- SURVIVES `test_a_grant_that_waited_goes_onto_the_new_key`, `test_it_waits_until_the_new_key_is_here`, `test_a_later_removal_withholds_a_waiting_grant`, `test_the_current_key_is_not_replaced`, `test_a_new_key_that_does_not_open_decides_nothing`, `test_a_pulled_envelope_is_sealed_again_only_for_a_grant_made_here` (6 tests): **live:** Anna shares a folder on one computer without a line, and makes a new key for it on the other. The share goes out on the new key, unless the person was removed or lowered since. The code (`_folder_key_now`, `_grant_again_on_successors`) stays until 3.4 looks at it. The set-up must be made without a loss: two ordinary changes of the key give the same generations.
- LOSES `test_a_new_key_the_server_lost_again_decides_nothing`: a second loss.

### test_r13_i25_member_holds_a_collected_delete.py (12 tests, 18 cases; refill and clearing)
- LOSES `test_the_user_is_told_the_way_out_and_it_works`, `test_drop_held_ends_the_wait_and_keeps_the_folder`, `test_what_still_comes_in_is_told_apart`, `test_the_settle_takes_the_named_way_out`, `test_any_other_wait_is_reported`, `test_a_copy_no_retired_key_signed_is_not_one`, `test_a_held_change_the_list_lacks_is_not_called_a_delete`, `test_a_user_not_told_the_way_out_is_reported`, `test_a_way_out_that_leaves_the_folder_is_reported`, `test_another_fault_of_the_desktop_is_not_ended_with_it`, `test_an_item_of_theirs_the_desktop_lost_is_not_brought_back_unseen` (11 tests): the way out of a wait that needs both a refill and cleared marks, and the judge for it. `p44.design.md` 10.1 still lists this file under "change what they expect": strike it.
- OWED[27] `test_a_delete_the_server_still_has_comes_in`: as in i19, for a folder the member still shows.

### test_r13_i9_reseed_leaves_a_folder_out.py (15 tests, 18 cases; refill, rejoin, saved copies). Its class `Story` is used by `test_r13_fork_over_passed_rotations.py`, which goes too.
- OWED[15] `test_the_desktops_resync_puts_back_the_folder_with_every_item`, `test_the_desktops_saved_copy_brings_back_a_folder_on_another_accounts_key`, `test_the_restore_sends_what_another_device_wrote_in_a_folder_not_shared`, `test_the_member_who_alone_still_holds_the_folder_brings_it_back_as_the_admin`, `test_a_member_lowered_since_sends_no_ones_copy_again`, `test_the_command_names_what_the_server_never_had_and_the_way_back`, `test_the_admins_page_alone_brings_back_the_folder_with_every_item`, `test_the_page_saves_no_colleagues_copy_the_server_holds_newer`, `test_a_members_page_saves_a_colleagues_copy_only_where_it_writes`, `test_the_admins_phone_alone_brings_back_the_folder_with_every_item` (10 tests): Anna's laptop, which knew least, filled the server. What another computer, the page, the phone or a colleague still has is named there and comes back with every item, also a *colleague's* item, and only where the person may write today.
- SURVIVES `test_a_restore_leaves_an_item_changed_since_alone`: putting my saved copy back does not overwrite what somebody wrote since. Set-up without a loss: an ordinary "download again", then `sezam restore` of its copy. (The same promise stands in OWED[15] for the list after a start.)
- OWED[16] `test_a_folder_a_member_made_as_the_admin_comes_back_when_it_rejoins`, `test_a_rejoin_shows_no_one_a_private_folder_and_does_not_fail_on_one` (2 tests): a private folder Boris made while he was the admin is not lost, and never becomes readable for others.
- LOSES `test_what_a_restored_copy_sends_of_what_others_wrote`, `test_the_first_resync_after_a_rejoin_marks_the_saved_copy_and_no_later_one` (2 tests): a unit of `resync_went_back`, and a mark only a rejoin sets.

### test_r13_lost_grant_key_rekeyed.py (5 tests; `lost_grant_keys`)
- OWED[18] `test_the_full_resync_notes_the_key_of_an_envelope_the_restore_took`, `test_a_member_the_followed_log_removed_is_queued_by_the_full_resync` (2 tests): Boris had opened a folder's key through a share the server then lost. When he is removed the folder gets a new key all the same.
- SURVIVES `test_a_grant_the_full_resync_sends_again_notes_no_key`: **live, no loss:** a share whose request failed is still there after "download again", and the person has the folder. Drop the two lines about noted keys. Until 3.3b.
- LOSES `test_who_the_full_resync_queues_for_the_rekey`, `test_the_full_resync_notes_no_key_of_an_envelope_another_account_sealed` (2 tests): details of the module.

### Helper files (no test functions of their own)
- `tests/legacy_gc.py` (58 lines): clears marks as an older server did. Goes with L1. 19 files import it; 11 of them are in the second half.
- `_gc_tombstones` in `test_integration_client_server.py:522`: the same inside another file. 8 other files import it (5 here, 3 in the second half: `test_r13_saved_copy_restores_in_one_step`, `test_reseed_stale_device_review_m6`, `test_sibling_rekey_collected_folder_r16z`).
- `tests/team_log_fork_vectors.py` (380), `team_log_fork_follow_vectors.py` (161), `team_log_passed_rotation_vectors.py` (161), with their three JSON files in `tests/vectors/`: go with `fork.rs` and `fork_follow.rs`.
- `tests/team_log_mismatch_vectors.py` (200, 165 cases): **stays**. It says what a device tells the person when the server's log is not its own. Only the columns `forget` and `risk_marker` go, if question A is answered so.

---

## 2. What a builder of X and L1 must know

### 2.1 Move these helpers before a file is deleted
Surviving tests import them from files that go. Deleting first turns living tests red by import, not by a fault.

| helper | stands in | needed by |
|---|---|---|
| `Story` | `test_r13_i10_...` | `test_r13_i13_...` (22 living tests) |
| `_state`, `_sync` | `test_r13_d15_sa_web_lost_rekey` | 29 files, among them `lost_grant.py`, i18, i21, i22 |
| `_wipe` | `test_ai_r3_reseed` | 24 files |
| `Honest`, `Keys`, `Forger`, `append` | `test_inv2_restore_within_append` | `test_r15_append_own_records` (second half) and OWED[7], OWED[8] |
| `_member`, `_serve`, `_row`, `_value` | `test_r13_d14_sa_kept_copy_...` | the r2, r3 and r4 files beside it |
| `start_lying` | `test_r12_n1_from_zero_omits` | the phone's test beside it |
| `_seals` | `test_r13_grant_key_rules` | `test_r13_archives_sent_again` |
| `_removed_and_let_in_again` | `test_r13_removal_unnamed` (second half) | `test_r13_archives_sent_again` |

### 2.2 Living behaviour that looks like recovery
1. **A shared folder inside the private folder of a removed person** (`V/team_folders_home.py:142`, called at `V/sync_push.py:128`; page `P:9815`). The file holds two functions. `bring_team_folders_home` (line 54) goes, only `V/reseed.py:676` calls it. `bring_removed_members_folders_home` must stay until 3.4. 22 tests hold it.
2. **The page's repair of missing envelopes** (`webGrantsWithoutKey`, `P:4508`) stays until 3.3b but calls three functions of the old recovery: `webLostSuccessors` (`P:4882`), `webKeysPassedOver` (`P:4555`), `webRemovedAndBack` (`P:4923`). `webLostSuccessors` is also called at `P:4450`, `P:5054` and `P:9474`. Cut inside; do not drop the repair.
3. **The removal that waits** (i21) and **the share that waits for a newer key** (i22) happen without any loss. Their set-ups use a loss only because it was at hand.
4. **`forget_superseded_own_keys`** (`V/sync_collect.py:110`): one test holds it, and its set-up is a loss.
5. **`fold_personal_tree_keys`** (`V/personal_root.py:106`) has two callers: `V/reseed.py:635` and every unlock (`V/crud.py:766`). X ends the first. The clean-desktop list gives the second to 3.2, but p32 still has it (`V/crud.py:767`). Whoever comes last deletes the function; its parameter `team` goes with X.

### 2.3 Tests with "gc" or "collected" in the name that are alive
`sm57`, `sm54`, `sm40`, `sm18` and `sm64` hold changes of keys and moves next to deleted rows. The clearing is only their weather. Do not throw them away with `legacy_gc.py`.

### 2.4 Questions
- **A. "Forget this team".** X deletes `V/team_log_forget.py`. The page (`handleForgetTeamPin`, `P:10875`) and the phone (`forgetTeamLogPin`) are not in X's list, and the clean-desktop list keeps the command until 4.6a. One answer is needed for all three programs. If it goes, the texts that name it go too: `V/team_log_state.py:76`, `src/sezam/cli_team_log.py:165` and `:199`. Recommended: all three together with X, because without the old recovery nobody can put a team back and forgetting it is the wrong advice. The price: between X and 4.6a nobody can leave a team that is really gone (OWED[12]). Nothing is released in that time.
- **B. Does "download again" still send my own confirmed copy when it refuses the server's?** (`kept_sent`, rule R16-N8, `V/sync_resync.py:836-966`.) It is in no deleted file, but X says that "download again" sends nothing any more. It changes the end of five tests in the `d14_sa` files. No text is lost either way; if it goes, 4.2a must name such a row with its way out.
- **C. p44 point 13.16** forbids its builder to delete anything of the old recovery beyond 5.6 and 6.4. With X going first that sentence, and p44 10.1's mention of `test_r13_i25_...`, are out of date.

### 2.5 Places nobody has on a list yet
- The refill half of `/api/bootstrap` (`server/app/routers/auth.py`, about 269-352): nobody calls it after X.
- `docs/EMERGENCY_KIT.md` tells people to use `sezam server reseed`.
- `test_only_a_pull_ends_an_unsent_edit` (new in p32): the case "reseed" of `test_no_pull_during_a_re_seed_or_after_the_server_went_back` goes with X; "went_back" stays.

- p31s and p32 got new commits while I wrote (da86ebf, 47c8b52). They change no file described here.

### 2.6 Files the rule of this task did not catch
These 37 files of the first half put a server back without naming a deleted module. I did not read them for a verdict; X may turn some red. Somebody must run them right after X:
`test_ai_r2_snapshot_cli`, `test_concurrent_pull_n8`, `test_e2e_scenarios`, `test_g11_second_admin_scripted_r16z`, `test_inv7_personal_push_while_refused`, `test_key_bound_after_restore_sm18`, `test_key_change_after_restore_sm9`, `test_key_change_after_rollback_sm19`, `test_key_change_lost_by_restore_sm12`, `test_lost_key_change_goes_out_again`, `test_lost_rotation_sent_again_sm23b`, `test_org_recovery_after_restore_sm65`, `test_org_recovery_in_one_request`, `test_org_recovery_lost_by_restore_told_sm69`, `test_projected_state_s3`, `test_r11_p2_1c_server_rules_in_core`, `test_r11_phone_export_keys`, `test_r11_phone_rollback_one_reply`, `test_r11_web_folder_key_atomic`, `test_r11_web_restore_export`, `test_r12_core_missing_inputs`, `test_r12_n3_other_content_same_version`, `test_r12_n4_web_import_after_password_change`, `test_r12_n7_phone_resync_crash`, `test_r12_n8_restore_sends_each_body_once`, `test_r12_one_409_no_rollback_flag`, `test_r12_restore_loses_a_grant_shared_again`, `test_r12_seed120504_grant_after_the_server_went_back`, `test_r12_unknown_core_verdict_refuses`, `test_r12_web_import_unsigned_base`, `test_r12_web_lock_during_password_dialog`, `test_r12_web_low_max_seq_one_reply`, `test_r13_d14_sa_r4_lost_downgrade`, `test_r13_handover_after_a_lost_folder`, `test_r13_i16_imported_conflict_is_the_users`, `test_r13_i23_grant_changed_before_it_went_out`, `test_r13_lost_grants_listed`.

Three more only borrow helpers from files above and are safe once 2.1 is done: `test_key_vouchers_server`, `test_r12_seed120504_invite_after_a_rotation`, `test_r12_seed120504_resync_exports_a_move_back`. `test_r13_grant_key_readmit` (8 tests) belongs to the pair "remove and add" of `unnamed_removal` and most likely goes (e).

---

## 3. Counts

A script counted this from the lines above and checked every test name against the file.

| | tests |
|---|---|
| survive | 150 |
| lose their subject | 72 |
| owed by the new start | 139 |
| in the same files, not touched by X or L1 | 228 |
| **together, in 71 files** | **589** |

**23 files go whole:** `test_gc_revival_not_equivocation_sm8`, `test_inv1_restore_admin_from_log`, `test_inv2_restore_within_append`, `test_inv8_forget_acts_only_on_lost`, `test_lost_log_put_back_over_two_rotations_sm21`, `test_r11_p1_2_cheap_refusals_first`, `test_r12_cursor_never_past_the_head`, `test_r12_full_resync_keeps_keys_the_log_names`, `test_r12_inv2_revoked_author_restore`, `test_r12_seed120504_off_waits_for_the_sibling_rotation`, `test_r12_seed120504_rejoin_after_a_queued_removal`, `test_r12_tl2_rejoin_equivocation`, `test_r13_d13_sae1_saved_copy_holds_it`, `test_r13_d15_sa_lost_rekey_record`, `test_r13_d26_sa_reseed_behind_the_log`, `test_r13_f1114_rejoin_resumes`, `test_r13_fork_given_up_follow_server`, `test_r13_fork_over_passed_rotations`, `test_r13_fork_role_handed_after_restore`, `test_r13_i10_reseed_without_the_founder`, `test_r13_i18_member_the_backup_does_not_know`, `test_r13_i19_held_delete_the_server_collected`, `test_r13_i25_member_holds_a_collected_delete`.

| file | survive | lose | owed | not touched |
|---|---|---|---|---|
| test_ai_r3_reseed | 1 | 2 | 12 |  |
| test_ai_r4_emergency_kit | 3 |  |  |  |
| test_auth_challenge_domain | 1 |  |  | 5 |
| test_commit_discipline |  |  |  | 23 |
| test_core_differential | 11 |  |  |  |
| test_crypto | 3 |  |  | 119 |
| test_full_resync_unsent_r5v6 | 4 |  |  |  |
| test_gc_revival_not_equivocation_sm8 |  | 1 |  |  |
| test_handover_rekey_collected_trash_sm18 | 1 |  |  |  |
| test_identity_rotation | 1 |  |  | 5 |
| test_identity_rotation_envelopes_past_gc_floor_sm57 | 1 |  |  |  |
| test_identity_rotation_past_gc_floor_sm54 | 1 |  |  |  |
| test_integration |  |  |  | 41 |
| test_integration_client_server | 1 |  |  | 21 |
| test_inv1_restore_admin_from_log |  |  | 4 |  |
| test_inv2_restore_within_append |  | 3 | 9 |  |
| test_inv3_replay_over_tombstone | 1 |  |  |  |
| test_inv6_every_writer_locked | 4 |  |  | 7 |
| test_inv7_forget_offer | 5 | 1 |  |  |
| test_inv7_unlock_never_blocked | 7 | 1 | 1 |  |
| test_inv7_web_unlock_never_blocked | 1 |  |  |  |
| test_inv8_forget_acts_only_on_lost |  |  | 2 |  |
| test_key_change_past_gc_floor_sm40 | 3 |  |  |  |
| test_key_store_survives_full_resync | 2 |  |  |  |
| test_landed_change_of_detached_dek_sm64 | 1 |  |  |  |
| test_lost_log_put_back_over_two_rotations_sm21 |  |  | 1 |  |
| test_marks_stay | 1 | 1 |  |  |
| test_numbers_server |  | 1 |  | 7 |
| test_pending_states_blocks | 5 |  |  |  |
| test_r11_p1_2_cheap_refusals_first |  |  | 3 |  |
| test_r11_p2_6b_unknown_hash_keeps_held | 2 |  |  |  |
| test_r11_phone_gc_410 | 1 |  |  |  |
| test_r11_rollback_one_reply | 7 |  |  |  |
| test_r11_web_rollback_one_reply | 4 |  |  |  |
| test_r12_410_pull_learns_the_server | 1 |  |  |  |
| test_r12_cursor_never_past_the_head |  | 1 |  |  |
| test_r12_former_admin_queues_no_revocation | 1 |  | 1 |  |
| test_r12_full_resync_keeps_keys_the_log_names |  |  | 1 |  |
| test_r12_inv2_revoked_author_restore |  | 2 | 4 |  |
| test_r12_known_open | 1 |  |  |  |
| test_r12_n1_from_zero_omits | 2 |  |  |  |
| test_r12_n1_phone_from_zero_omits | 1 |  |  |  |
| test_r12_seed120504_ai_off_after_a_reseed | 1 |  | 1 |  |
| test_r12_seed120504_off_waits_for_the_sibling_rotation |  | 1 | 1 |  |
| test_r12_seed120504_rejoin_after_a_queued_removal |  | 1 | 1 |  |
| test_r12_tl2_rejoin_equivocation |  |  | 1 |  |
| test_r13_archives_of_a_former_admin | 1 | 2 | 7 |  |
| test_r13_archives_sent_again | 2 | 3 | 5 |  |
| test_r13_d13_sae1_saved_copy_holds_it |  | 2 | 3 |  |
| test_r13_d14_sa_item_below_a_resealed_folder | 2 |  |  |  |
| test_r13_d14_sa_kept_copy_below_a_refused_folder | 3 |  | 1 |  |
| test_r13_d14_sa_r2_waits_end_synced | 8 |  | 1 |  |
| test_r13_d15_sa_lost_rekey_record |  | 3 | 6 |  |
| test_r13_d15_sa_web_lost_rekey | 3 | 3 | 2 |  |
| test_r13_d26_sa_reseed_behind_the_log |  |  | 2 |  |
| test_r13_f1114_rejoin_resumes |  |  | 1 |  |
| test_r13_folder_key_lost_with_a_former_admin | 2 |  | 1 |  |
| test_r13_fork_given_up_follow_server |  | 1 | 3 |  |
| test_r13_fork_over_passed_rotations |  |  | 10 |  |
| test_r13_fork_role_handed_after_restore |  |  | 3 |  |
| test_r13_grant_key | 7 | 1 | 11 |  |
| test_r13_grant_key_rules | 5 | 4 |  |  |
| test_r13_i10_reseed_without_the_founder |  | 4 | 15 |  |
| test_r13_i13_folder_in_a_removed_members_tree | 22 | 1 | 1 |  |
| test_r13_i18_member_the_backup_does_not_know |  | 8 | 4 |  |
| test_r13_i19_held_delete_the_server_collected |  | 5 | 1 |  |
| test_r13_i21_queued_removal | 8 | 4 | 2 |  |
| test_r13_i22_envelope_of_a_replaced_key | 6 | 1 | 3 |  |
| test_r13_i25_member_holds_a_collected_delete |  | 11 | 1 |  |
| test_r13_i9_reseed_leaves_a_folder_out | 1 | 2 | 12 |  |
| test_r13_lost_grant_key_rekeyed | 1 | 2 | 2 |  |

---

## 4. OWED: what the new start must keep

29 stories stand behind 139 tests. `tests/model/not_yet.json` already holds 6 of them (3, 10, 17, 19, 20, 23), 8 in part or something near (1, 9, 12, 13, 15, 18, 21, 25), and **15 not at all (2, 4, 5, 6, 7, 8, 11, 14, 16, 22, 24, 26, 27, 28, 29)**. By the rule of the clean start, 4.7 may not begin while this list has a line.

**1. The whole server is gone, and Anna's laptop brings the team back.** *(owed by 4.6b)*
The server and its information file are lost. Anna types the code from the console on her laptop. She has the same person id as before, every item, every older key of a folder and her audit log; the server holds nothing in plain text. A new computer then signs in with today's password and reads old and new items.
In `not_yet.json`: Partly: "tiny; mistake=no file" and "new folder, two losses" need a start, not an empty server. Held today by 3 tests in 1 file.

**2. Only the owner of a key can open a waiting server.** *(owed by 4.4)*
The server waits. Somebody has the code, but not Anna's key: he is refused. So is a signature over another server's challenge, one with a changed person id or key, a login signature, and the same signature a second time. After each refusal the server has no new account and still waits.
In `not_yet.json`: No (p44 test 8 in part). Held today by 3 tests in 1 file.

**3. My other device keeps what it has and is in step after one click.** *(owed by 4.5)*
Anna makes the start on her laptop. Her desktop has two items the server has never seen. It says that a new start was made, deletes nothing, and after one click it shows the team's items and its own two in the list.
In `not_yet.json`: Yes: "private edits; pretick=own", "edits; save=before download". Held today by 1 test in 1 file.

**4. A healthy server lets nobody make a start.** *(owed by 4.4)*
Nothing was lost. Anna opens the start screen, or a stranger with an old code sends the request. The server refuses, no row of it changes, and Anna's unsent edits still wait to be sent.
In `not_yet.json`: No. Held today by 1 test in 1 file.

**5. Cut anywhere, the same action again finishes it.** *(owed by 4.4 and 4.5)*
The answer of the opening, of one part, of the finish, or of an accept is lost, or the program is killed. Anna does the same thing again and it ends well: one account, one start, all rows, nobody half in. The same with a log longer than one ordinary request, and with a second loss in the middle.
In `not_yet.json`: No for the cut itself (p44 tests 5 and 18). Held today by 6 tests in 3 files.

**6. Somebody else was first on the empty server.** *(owed by 4.6b)*
The server was set up anew and a stranger made his account on it. Anna's laptop is still set to that address. It sends nothing of her vault and takes nothing from him. And without the code from the console nobody can be the first at all.
In `not_yet.json`: No ("tiny; mistake=no operator code" is near). Held today by 1 test in 1 file.

**7. A start gives nobody more than an ordinary request would.** *(owed by 4.4)*
Take a random honest history, cut the server's part of it anywhere, and let one person, honest or not, build a start with forged records in front. If the server takes it, the ordinary check of the log (`append`) must take every record too, in the same order. There are no exceptions to this rule; the old door had eight. Keep `Honest`, `Keys` and `Forger` for it.
In `not_yet.json`: No. It needs a random test, not a story. Held today by 5 tests in 2 files.

**8. Whatever an honest team did before, its admin gets in after a loss.** *(owed by 4.4)*
Random history of invitations, removals, handovers, new keys and recovery keys, all honest. The server is put back to any earlier point or is empty. The person who is admin at the end of his own log makes a start and it is taken. A refusal here is a lockout.
In `not_yet.json`: No. Random test, the other side of 7. Held today by 2 tests in 2 files.

**9. The signed log says who is the admin, never the server's table.** *(owed by 4.4)*
On Friday Anna handed the role to Boris, then the server went back to Thursday and its table says Anna. Boris hands in his log. From then on Anna's start is not one click for anybody, Boris' is. An old laptop of Anna's from before the handover changes nothing in that, and neither does a member who hands in the same log.
In `not_yet.json`: Partly: "a member seizes the role; ask_whom=the maker". Held today by 11 tests in 3 files.

**10. New keys made after the backup are the ones that count.** *(owed by 4.4 and 4.5)*
Carol made new keys on Friday; the server knows Thursday's. After the start she is in the team with Friday's keys on every device. Also when Anna makes the start on a computer that has *her own* older keys: she is asked for the password, and nobody becomes the only admin on keys his account does not have. Right after the start Anna can make new keys again.
In `not_yet.json`: Yes: "keys; mistake=changed keys are not ticked", "keys and password; mistake=the request stays". The part with the older computer: p44 tests 8, 13 and 22. Held today by 6 tests in 4 files.

**11. A recovery key cannot block the start, and a planted one is refused.** *(owed by 4.4)*
Anna's log names a recovery key and ends it again a few records later. The start goes through. A recovery key that somebody put into the log without its sealed part is refused.
In `not_yet.json`: No (p44 test 14). Held today by 1 test in 1 file.

**12. No device leaves its team unless its owner says so, and then it can.** *(owed by 4.5 and 4.6a)*
A server goes back, shows a branch of the log, half a log or a forged record. No device of Boris' leaves the team for it, whatever he types at the wrong place. When Anna is gone for good and a new team stands on the server, Boris can leave the old one on purpose, and his private things stay.
In `not_yet.json`: Partly: "a member seizes the role". Held today by 4 tests in 3 files.

**13. Anna made new keys twice and the server lost both.** *(owed by 4.4 and 4.5)*
Her desktop made both changes, her laptop knows one, her phone none, Boris' devices saw something in between. After the start all of them, and an open page, are in one team on her newest keys. She types her password at most once on each device, and everybody reads what the others write afterwards.
In `not_yet.json`: One change only: "keys; mistake=old own key deleted" (p44 tests 8 and 22). Held today by 9 tests in 2 files.

**14. A stranger cannot make the server work hard.** *(owed by 4.4 and 4.5b)*
The doors that need no sign-in (opening a start, joining, asking to be admitted) refuse a wrong key before any dear check. A refused challenge cannot be tried again. While one such request is being checked, other people's requests are answered.
In `not_yet.json`: No. Held today by 3 tests in 1 file.

**15. What I had sent and the server lost comes back, by name.** *(owed by 4.3, used by 4.5)*
Anna's desktop sent an item on Friday; the server went back to Thursday. The list names it, also when it lay in a folder she never shared, in the trash, or was *Boris'* item that only her desktop still has. One click puts it back under the folder's present key. It never goes over a newer text, and not where she may no longer write. The same on the page (in its file) and on the phone, and when only a member's computer still has the folder.
In `not_yet.json`: Partly: "edits; list_rows=unsent only", "private edits; pretick=lacking", "two losses, edits; old_copies=one". Held today by 16 tests in 6 files.

**16. A former admin's computer goes on working.** *(owed by 4.5)*
Dave was the admin for a week and is a member again. After the loss and the start his computer waits for nothing that only the admin can do, his edits go out and he can change his password. The private folder he made in that week is still there, and still nobody else can read it.
In `not_yet.json`: No. Held today by 6 tests in 4 files.

**17. Every folder opens after the start, whatever became of its key.** *(owed by 4.4)*
The newest key of a folder is on one device only, or the log names a key Anna's laptop never got, or nobody has it any more. After the start every folder has a new key, and everything somebody still has, **also in the trash**, opens and can be edited. A folder that is lost for good is named and stops nothing else.
In `not_yet.json`: Yes for live folders: "new folder, admin", "new folder, two devices, one lost", "new folder, two losses", "new folder, two backups". **Not for the trash**, and not for a key that is lost for good. Held today by 7 tests in 7 files.

**18. Who was removed is out, and is told so.** *(owed by 4.4, told in 4.5)*
Carol was removed before the backup, after it, or her removal was still waiting on Anna's desktop. After the start no key she ever had opens anything that lives, also where she had the key only through a share the server lost. Her old computer does not get in. It says that she is not in the team (not "wrong password") and lets her take her own things.
In `not_yet.json`: Partly: "removal; mistake=no R8", "removal; download_older=yes" (p44 test 21). Held today by 8 tests in 7 files.

**19. A removal or a lower right made after the backup is not forgotten.** *(owed by 4.4 and 4.5)*
Anna removed Carol, and lowered Boris to reading, on her desktop, on the page, or Dave did it while he was the admin. The server lost it, and Anna makes the start on her laptop, which never heard of it. If the other device handed in its log, Carol is not ticked and Boris has reading only. If not, that device asks Anna when it accepts.
In `not_yet.json`: Yes: "removal; mistake=newer information ignored", "lower right; team_change_on=server's rows". The page and the week with another admin: no. Held today by 12 tests in 6 files.

**20. A member cannot make somebody look removed.** *(owed by 4.4)*
Boris has the folder's key and a server that lies for him. He forges what says "Dave was removed". In Anna's start Dave is still ticked, on every computer of hers, also on a new one.
In `not_yet.json`: Yes: "removal; loss_proof=any record". Held today by 3 tests in 1 file.

**21. The stolen key of a former admin makes nobody admin.** *(owed by 4.4 (who may sign), 4.5 (one click))*
Dave was the admin once and was removed. Boris gets hold of Dave's old key, has the code and makes a start with it. No device gives him one click, nobody's team changes, and the screen does not show his fingerprint as something to agree with.
In `not_yet.json`: Near: "former admin starts; base=own only" (waits for 3.4). p44 tests 3 and 17. Held today by 1 test in 1 file.

**22. The role went to Boris on the server that was put back.** *(owed by 4.5)*
Carol's computer saw things of Anna's that the server lost. Meanwhile Anna's other computer handed the role to Boris, and Boris makes the start. If his log brings the handover, Carol needs one click. If it does not, she is told whom to ask and types the fingerprint; a wrong one changes nothing. Her yes counts for this start only. And Boris himself is never shut out of the team he leads.
In `not_yet.json`: No (p44 5.2, test 17). Held today by 5 tests in 2 files.

**23. What was given after the backup is still given.** *(owed by 4.4)*
After the backup Anna gave Dave a folder to read, raised him to writing in another, and shared a new one, from her desktop or from the page. After the start he reads all of them on his old computer and on a new one, and what he writes reaches the others. Also when Carol was removed in between and the folder got a new key.
In `not_yet.json`: Yes: "new folder, admin", "taken out, then shared; start_rows=server". A raised right: no. Held today by 7 tests in 2 files.

**24. Erin joined after the backup.** *(owed by 4.4 (ticked) and 4.5b (asks))*
The server that was put back does not know Erin. Everybody else works on at once, and Anna sees Erin's name. If Anna ticks her, or later says yes to her asking, Erin signs in with her own password and reads and writes, on her desktop, on her phone, or if she only ever had a browser. She never reads "wrong password". It also works when Anna has only the page.
In `not_yet.json`: No; not_yet only has the cut request `join` (p44 tests 13, 21, 23, 24). Held today by 7 tests in 4 files.

**25. The founder gave the role away and is gone.** *(owed by 4.4)*
The founder handed the role to Dave and left, or was removed. The server is lost. Dave makes the start alone. Every shared folder comes back, also one that lay inside the founder's private folder, and Dave can rename it. The founder comes back as a member if he is ticked, else not at all. Nobody sees his private folders, nor Dave's.
In `not_yet.json`: Near: "handover, private folder" (3.4), without a loss. Held today by 5 tests in 2 files.

**26. The backup does not even know the admin.** *(owed by 4.4)*
Dave joined and became the admin after the backup. The server has no account of his. With the code he opens it, the account is made but blocked, and his start makes him the admin. If he stops before the start, the blocked account can do nothing.
In `not_yet.json`: No (p44 2.4, step 4). Held today by 1 test in 1 file.

**27. What was deleted stays deleted.** *(owed by 4.5)*
Anna deleted three items, then made new keys, then the server was lost. After the start they are gone on every device that accepts it, also on Boris' laptop that had not heard of the deletes. No device goes on waiting for a delete it was told about.
In `not_yet.json`: No. Held today by 2 tests in 2 files.

**28. "AI off" works on the bad day too.** *(owed by 4.4 and 4.5)*
Anna switches AI off on any computer, before the loss, while the server waits, or before she has accepted. It is off there at once, and off everywhere after the next sync. The start never switches it on again. A computer whose keys were replaced can only switch off for itself.
In `not_yet.json`: No. Held today by 2 tests in 2 files.

**29. Both of Anna's computers put things right at the same moment.** *(owed by 4.4 and 4.5)*
She opens the start on the laptop and on the desktop. One start wins. The other computer says so and goes on with one click. No question and no waiting change is left on either.
In `not_yet.json`: No (p44 3.4, test 20). Held today by 1 test in 1 file.

