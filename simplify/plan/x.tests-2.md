# Package X and L1: the tests, second half (every name from `test_r13_n` on)

Read on 29 December 2026 in p41a (50f5213). Where p31s, p32, p32ph or p32pg changed a test, the block says so. **I read; I ran no test of the suite**, only one small probe of my own (2.2 no. 1). Guesses carry "(e)".

**L1** = delete marks are never cleared any more. **X** = the old recovery after a loss goes, before the new one is there. The first half is `x.tests-1.md`; the words mean the same here:

- **SURVIVES**: the promise is about today's life, or about a server that went back and is *only told so*. The test stays. "Unchanged" means nothing to do; "Change" says what.
- **LOSES**: what it tests is gone, and no person loses a promise with it.
- **OWED[A]**: a promise to a person about life *after* a loss. The test goes with X; the new start must keep the promise. The letter leads to the story in section 5. (In brackets, L and X are stories, not the packages L1 and X.)
- **NOT TOUCHED**: other tests in the same file that neither X nor L1 reaches.
- *(random test)* = a test of the random test's own judge. *(unit)* = a test of one small function.

The number in brackets is the line of the function, in the tree named beside the file. The people: Anna is the admin; Boris (Bob), Carol, Dave, Erin are members; Peter runs the server.

**The short answer.** 108 files with 855 tests. **195 survive** (164 of them need another set-up), **88 lose their subject**, **193 are owed** by the new start, 379 are not touched. 35 files go whole. The owed tests tell 27 stories; 13 of them are not in `not_yet.json`.
Beside that I found **54 files that hold the old recovery without naming it** (section 3): 35 more owed tests, 10 that lose their subject, 14 that need another set-up.

**Look at these first:** 2.3 no. 1 (an admin who can be locked out by the new design), 2.2 no. 1 (a text that can fall out of the vault after X, without any loss).

---

## 1. File by file

### test_r13_one_way_handover_after_restore.py (2 tests; p41a)
A member saw a right or a hand-over which the server then lost. Runs on the random test's machine (`TeamLogMachine`).
- OWED[A] `test_the_third_member_follows_once_the_role_stays_with_the_new_admin` (127): A member whose right was lost with the server gets back in once the admin has handed his role on for good. `fork_wait` and `follow_server` go.
- OWED[A] `test_the_third_member_follows_once_the_author_discarded_what_it_lost` (134): The same when the new admin was dropped again and the role came back.

### test_r13_passed_rotations_rule.py (8 tests; p41a)
"May a device believe a log in which keys were changed twice while it was away?" The rule is only asked for a branch of the log, so only after a loss.
- LOSES `test_the_builder_still_gives_the_file` (33): The file of examples is what its builder makes. Falls with the examples.
- LOSES `test_what_the_desktop_asks_and_what_the_core_answers` (48): The desktop asks the core, the core gives the expected answers. `rotated.rs` itself stays (the page uses it, `teamlog.js:341`): keep one plain vector for it if no other test has one (e).
- LOSES `test_the_page_asks_the_same` (60): The page gives the same answers. As above.
- LOSES `test_a_desktops_pull_follows_or_refuses` (100): The desktop's pull follows the rule.
- LOSES `test_the_pages_pull_follows_or_refuses` (165): The page's pull follows the rule.
- OWED[B] `test_nobody_without_the_last_keys_puts_a_step_in` (199): Somebody with a stolen, already replaced key of the admin cannot put a step of his own into the log a device takes over. p44 test 3 and 22 are close.
- OWED[C] `test_a_removal_is_made_again_on_the_older_log_and_nothing_is_given_back` (219): A removal only the laptop knows is not lost: it is made again, and what the removal took away does not come back.
- LOSES `test_the_phone_asks_the_same_and_its_pull_goes_by_it` (236): The phone gives the same answers.

### test_r13_phone_edit_of_a_collected_item.py (5 tests; p41a)
L1 only. The phone changed an item another device had deleted; the server had thrown the mark away. After L1 the mark is still there and the same story is an ordinary conflict.
*Other trees:* p32ph changed L92 and L148 (a change with an open question is not sent; the texts are still shown after the removal): build on its version.
- SURVIVES `test_the_phones_change_goes_out_and_the_user_keeps_or_drops_it` (68): A change typed on the phone in an item deleted elsewhere is not lost: the user is asked and keeps or drops it. *Change:* Leave out `_collect`; expect the ordinary conflict instead of the 410 text.
- SURVIVES `test_a_conflict_the_phone_shows_stays_the_users_choice` (92): A conflict the phone shows stays the user's choice, also after the next pull. *Change:* Leave out `_collect`.
- LOSES `test_a_lied_answer_holds_nothing_else_back` (114): An answer of the server that names a false version for one item holds nothing else back. Only thrown-away rows were rebuilt on the version the server named (`buildOnNamedCopy` goes).
- SURVIVES `test_a_change_of_a_removed_members_item_goes_out_too` (148): What the phone changed in an item of a removed member is not lost either. *Change:* Leave out `_collect`; the user answers a conflict.
- SURVIVES `test_a_rebuild_that_fails_stops_no_sync` (180): An answer that names an item the phone does not know stops no sync. *Change:* Use an ordinary conflict in place of the thrown-away row.

### test_r13_phone_key_store.py (5 tests; p41a)
The phone keeps each team key it once opened. The word "reseed" stands only in the text.
- SURVIVES `test_the_phone_keeps_a_team_key_through_a_full_resync_and_a_password_change` (33): The phone still opens a shared folder after the server lost its key, a full resync and a new password. *Unchanged.* The test deletes the row by hand.
- SURVIVES `test_the_phone_key_store_rules` (73): Keys once kept are only added, never overwritten, and move to a new password. *Unchanged.*
- SURVIVES `test_the_phone_key_store_guards` (80): A kept key is used only where the log allows it; a contested one, or any while the log is refused, opens nothing. *Unchanged.*
- SURVIVES `test_the_phone_takes_over_a_password_changed_elsewhere_with_its_kept_keys` (164): A password changed on another device is taken over together with the kept keys. *Unchanged.*
- SURVIVES `test_the_phone_moves_its_kept_keys_with_every_kek_move` (216): Every way of changing the password moves the kept keys along. *Unchanged.*

### test_r13_phone_sign_in_waits_for_a_rotation.py (9 tests; p41a)
A new phone signs in while the log says "keys changed" and the server, set up again from an older device, has the old ones.
- OWED[D] `test_the_phone_is_told_what_ends_the_wait_and_signs_in_right_after_it` (88): A new phone is told what ends the wait and signs in right after it. The state cannot come up any more: `reseed` goes.
- OWED[D] `test_the_phone_signs_in_after_the_rotated_device_was_lost_for_good` (107): It signs in too when the device with the new keys is lost for good.
- LOSES `test_the_wait_is_judged_at_each_sign_in` (129): (random test) Each sign-in is judged anew: after the end of the wait a refused phone is reported. Judges the action `reseed_behind_a_key_change`, which goes.
- LOSES `test_a_refusal_no_desktop_ends_is_reported` (141): (random test) A refusal no computer can end is reported. As above.
- LOSES `test_a_refusal_while_the_servers_log_retired_nothing_is_reported` (149): (random test) A refusal although the server's log replaced no keys is reported. As above.
- LOSES `test_another_failure_during_the_wait_is_reported` (166): (random test) Another failure during the wait is reported. As above.
- LOSES `test_a_phone_that_holds_the_vault_does_not_wait` (173): (random test) A phone that already holds the vault gets no excuse. As above.
- LOSES `test_a_refused_sign_in_that_leaves_something_is_reported` (182): (random test) A refused sign-in that leaves something behind is reported. As above.
- LOSES `test_a_user_not_told_what_to_wait_for_is_reported` (190): (random test) A user who is not told what to wait for is reported. As above.

### test_r13_phone_sign_in_waits_for_the_log.py (9 tests; p41a)
The server's log is gone; a new phone signs in.
- SURVIVES `test_the_phone_is_told_what_to_wait_for_and_signs_in_once_the_log_is_back` (113): The new phone is told what it waits for and signs in once the log is there again. *Change:* The test puts the rows back by hand (a server that withholds its log once). The sentence on the screen must change: today it says that it is enough if the admin runs `sezam pull` on his desktop, which is false after X. After a real loss: O-D.
- OWED[D] `test_a_phone_that_tried_signs_in_after_the_team_founded_a_new_log` (132): A phone that tried once signs in after the team has a new log. A first try that fails must leave nothing behind that makes the right password look wrong later.
- SURVIVES `test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was` (166): A sign-in that ends without the account leaves what the phone trusted before as it was. *Change:* The helper `log_back` must put the rows back by hand, not through a desktop.
- LOSES `test_the_wait_is_judged_at_each_sign_in` (208): (random test) Each sign-in is judged anew: once the log is back, a refused phone is reported. Judges `operator_loses_the_log`, which goes.
- LOSES `test_a_wait_no_desktop_can_end_is_reported` (221): (random test) A wait no desktop can end is reported. As above.
- LOSES `test_another_failure_while_the_log_is_lost_is_reported` (230): (random test) Another failure while the log is lost is reported. As above.
- LOSES `test_a_phone_that_holds_the_vault_does_not_wait` (237): (random test) A phone that already holds the vault gets no excuse. As above.
- LOSES `test_a_refused_sign_in_that_leaves_something_is_reported` (245): (random test) A refused sign-in that leaves something behind is reported. As above.
- LOSES `test_a_user_not_told_what_to_wait_for_is_reported` (255): (random test) A refusal that does not tell the user the way out is reported. As above.

### test_r13_push_answer_is_no_rollback.py (9 tests; p41a)
A wrong number in the answer to a push must not look like "the server went back"; a real step back must. Guards of X.
- NOT TOUCHED, 9 others: A wrong number in an answer to a push is no "server went back"; a real step back is one.<br>`test_one_wrong_push_answer_then_an_honest_pull_is_no_rollback` (119), `test_one_wrong_push_answer_then_a_push_sends_after_one_sync_again` (145), `test_a_wrong_answer_to_the_very_first_push_is_no_rollback` (170), `test_a_server_that_lost_the_push_is_a_rollback` (194), `test_a_server_that_lost_one_of_two_pushes_is_a_rollback` (218), `test_a_server_that_went_back_behind_the_last_pull_is_a_rollback_whatever_it_serves` (240), `test_a_wrong_answer_to_a_push_with_log_records_still_asks_for_the_full_resync` (278), `test_a_wrong_answer_to_a_key_change_moves_no_checkpoint` (298), `test_a_device_that_saw_the_server_go_back_invites_nobody_until_its_full_resync` (317)

### test_r13_r2_launder.py (20 tests; p41a)
Carol moved a shared entry into her own folder with a forged signature. Two tests go through a loss, one of them (L532) without naming it.
*Other trees:* p32 and p32pg changed the end of three tests ("keep mine" gives the text to no new reader; it waits, named, until the user moves the item). The promise is the same or stronger.
- OWED[E] `test_a_reseed_after_the_signed_move_gives_ops_nothing` (500): A server set up again from a device that took the forged move gives the readers of the other folder nothing.
- OWED[E][G] `test_a_put_back_removal_after_the_signed_move_gives_ops_nothing` (532): A removal put back after the forged move gives them nothing either. Uses `_lose_the_log`. **Hidden:** none of the searched words stands in it.
- NOT TOUCHED, 18 others: The forged move is refused, shown and never sealed for others, on all three programs. No loss in them.<br>`test_the_removal_by_a_new_device_keeps_the_items_of_fin` (154), `test_the_laptop_does_not_seal_its_item_for_ops` (171), `test_two_laptops_put_the_item_back_without_a_conflict` (188), `test_an_unsent_edit_stays_with_the_readers_of_fin` (213), `test_what_carol_alone_signed_never_goes_into_fin` (235), `test_an_item_of_a_member_stays_with_the_readers_of_fin` (248), `test_an_item_of_a_member_stops_no_removal` (282), `test_a_subfolder_goes_back_with_what_it_holds` (304), `test_the_removal_takes_a_subfolder_back_with_what_it_holds` (324), `test_an_open_page_seals_its_item_for_other_readers_only_on_a_move` (341), `test_keep_my_changes_says_who_will_read_them` (364), `test_a_name_put_before_foreign_fields_opens_nothing` (388), `test_a_name_put_before_foreign_fields_stops_no_removal` (412), `test_the_admins_own_folder_moved_by_a_member_goes_back` (421), `test_the_admins_own_items_stay_his_after_his_new_device_signed_the_move` (440), `test_no_other_step_seals_the_item_for_ops` (471), `test_an_item_the_new_device_never_saw_is_judged_again_after_the_move_back` (557), `test_what_a_new_device_cannot_tell_has_a_way_back` (574)

### test_r13_refused_envelope_waits_for_the_log.py (2 tests; p41a)
A member received a folder key before the record that allows it.
- SURVIVES `test_a_member_opens_the_folder_once_the_lost_grant_is_back` (76): A member opens a shared folder as soon as the missing record arrives; until then nothing is lost. *Change:* Let the server withhold the last log record for one pull, instead of a shorter log put back by a device. The loss half: O-F.
- SURVIVES `test_what_waits_is_not_used_and_a_withdrawal_ends_the_wait` (120): What waits is not used, and a withdrawal ends the wait. *Change:* The same set-up. Both until 3.3 (`LOG_REFUSED_ENVELOPES_META`).

### test_r13_rekey_net.py (32 tests; p32)
Which item may stop a re-key. Two tests name a deleted module; six more go through its helper `_carol_is_back` without a searched word.
- OWED[G] `test_the_page_seals_nothing_to_a_member_its_lost_removal_named` (418): The page gives no key to somebody a lost removal had named.
- OWED[G] `test_the_desktop_seals_nothing_to_a_member_its_lost_removal_named` (434): The desktop does not either.
- OWED[G] `test_the_desktop_goes_on_past_a_member_let_in_again_by_this_admin` (453): It goes on past somebody let in again on purpose.
- OWED[G] `test_the_desktop_minds_no_member_the_log_has_out` (469): It minds nobody the log has out.
- OWED[G] `test_the_desktop_follows_two_lost_re_keys_in_a_row` (492): It follows two lost re-keys.
- OWED[G] `test_a_re_key_nobody_was_removed_for_waits_too` (513): A re-key without a removal waits as well.
- LOSES `test_the_pages_rule_for_a_removed_member_who_is_back` (585): (unit) The page's rule for somebody who is back. The rule goes.
- NOT TOUCHED, 25 others: An item that does not open or that nobody may touch stops no removal; a lost race is made again; a re-key and its items stay together. No loss in them.<br>`test_no_item_stops_a_removal_on_the_desktop` (157), `test_a_shared_folder_whose_name_does_not_open_is_renamed` (181), `test_a_folder_whose_name_does_not_open_can_be_named_before_any_removal` (200), `test_an_item_its_writer_took_home_stops_no_removal` (213), `test_no_item_stops_a_removal_on_the_page` (239), `test_an_own_item_the_re_key_left_fails_no_pull_of_the_page` (268), `test_the_pages_sweep_leaves_what_lies_below_a_refused_folder` (285), `test_an_item_the_server_refuses_follows_once_it_can` (321), `test_the_page_neither_shows_nor_seals_an_item_sealed_with_two_keys` (352), `test_an_item_sealed_with_two_keys_names_none` (392), `test_a_lost_race_is_rebased_and_nothing_of_it_is_lost` (638), `test_an_unsent_rename_meets_the_lost_race_as_a_conflict` (661), `test_an_unsent_edit_meets_the_lost_race_as_a_conflict` (686), `test_a_refused_key_or_envelope_still_stops_the_re_key` (704), `test_a_server_that_goes_on_naming_items_is_not_asked_without_end` (727), `test_an_item_that_goes_bad_while_the_re_key_waits_stops_nothing` (748), `test_a_title_that_goes_bad_while_the_re_key_waits_stops_nothing` (767), `test_an_item_that_reaches_the_last_version_while_the_re_key_waits_stays` (786), `test_the_trash_of_a_folder_held_by_an_envelope_goes_along` (802), `test_a_rolled_back_server_gets_no_keys_without_the_items` (815), `test_a_delete_made_while_the_items_wait_still_goes` (837), `test_the_audit_keeps_whose_copy_was_refused` (861), `test_items_that_went_alone_still_go_when_the_reply_is_lost` (876), `test_an_edit_at_the_last_version_holds_back_no_other_change` (904), `test_the_page_sends_the_keys_without_the_items_only_when_an_item_is_refused` (924)

### test_r13_rekey_without_absent_members.py (3 tests; p41a)
- OWED[H] `test_a_removal_completes_while_a_member_has_not_rejoined` (52): A removal is completed although Dave has not come back to the new server.
- OWED[H] `test_an_identity_rotation_after_the_reseed_does_not_wait_either` (103): A change of the admin's keys does not wait for him either.
- LOSES `test_only_the_accounts_the_server_named_leave_the_batch` (119): (unit) An account the server does not have is left out of a re-key. `rekey_absent_accounts.py` (44 lines) is only reached when the server lacks an account the log names: only after a loss. **It is not in X's list of files; add it.**

### test_r13_remade_grant_waits_in_the_queue.py (1 test; p41a)
- OWED[F] `test_the_grant_made_again_waits_in_the_queue_of_the_device_that_made_it` (64): A right given again after a loss waits for the folder key and then goes out.

### test_r13_removal_unnamed.py (41 tests; p32)
Dave joined and got the folder in the part of the log the server lost; Anna's second computer never knew him and removes him. Today that is a pair "add and remove" in one step (`unnamed_removal.py`), which goes. Thirteen tests need no loss and stay, two of them only by half.
- OWED[G] `test_a_member_the_log_does_not_name_reads_nothing_after_the_removal` (178): An admin removes somebody the restored server's log does not know; he reads nothing that is written later (desktop and page).
- SURVIVES `test_the_removal_is_made_when_its_second_pull_fails` (192): A removal is complete although the line breaks right after it. *Change:* Name the member in the log first; no loss is needed. Until 3.3a (look for a twin (e)).
- SURVIVES `test_a_grant_the_log_lost_is_kept_for_a_member_nobody_removed` (211): Removing Carol does not throw away Dave's folder key, whose record has not arrived yet. *Change:* Let the server hide the end of its log. Until 3.3.
- OWED[G] `test_another_admins_lost_grant_goes_with_the_removal` (239): Erik, let in by another admin in the lost part, is removed with one new key and reads nothing later, also when his old key arrives only now.
- OWED[G] `test_another_admins_grant_on_the_folders_own_key_goes_too` (269): The same when the other admin had given Dave the folder's own key.
- OWED[G] `test_the_page_removes_another_admins_lost_grant` (295): The page removes such a person too.
- SURVIVES `test_the_page_removes_a_member_whose_folder_it_cannot_rekey` (309): The page removes a member although the server withholds the folder key. *Change:* Name him in the log first. Until 3.3c.
- SURVIVES `test_a_removal_the_network_cut_off_is_made_by_the_next_push` (340): A removal cut off in the middle is finished by the next push. *Change:* Name the member in the log first. Until 3.3a (look for a twin (e)).
- SURVIVES `test_a_waiting_removal_is_not_refused_when_another_device_made_it` (356): Two computers remove the same member: the waiting removal is not refused. *Change:* As above.
- OWED[G] `test_a_named_members_lost_grant_on_a_lost_key` (370): The log knows Dave but not a right he got in the lost part: after his removal he reads nothing new there either.
- SURVIVES `test_a_rekey_that_waited_is_made_when_the_laptop_was_first` (390): The new folder key that was cut off is made although the other computer came first. *Change:* As L339.
- LOSES `test_a_removal_the_log_does_not_take_is_said_and_rekeyed` (417): When the server does not take the pair, Anna is told that he may come back and what to do; the folder has a new key already. The pair goes, and in a start nobody stands outside the log. Keep the rule for 3.3: a removal that did not get through is said, never kept quiet.
- OWED[Q] `test_half_of_the_removal_gives_nobody_a_key` (460): The server shows only the first half of a removal: nobody gets a key, and no key of the server's own gets into the team.
- OWED[G][I] `test_a_wrong_answer_about_the_keys_reaches_no_record` (489): The server lies about Dave's keys while he is removed: he is out, his known keys are not overwritten, and Erik, who joined in the lost part too, keeps his place and reads.
- SURVIVES `test_an_account_that_holds_a_key_is_no_invitation` (525): The server calls a member "waiting" or leaves him out of its list although he holds a key: the removal goes into the log and the folder gets a new key all the same. *Change:* A lying server, no loss. Name the member in the log first.
- LOSES `test_wherever_the_device_keeps_their_envelope` (547): (unit) The computer knows that he holds a key, wherever it keeps that key. `_remove_unnamed` goes.
- OWED[C][G] `test_a_removal_made_again_when_the_log_names_them` (565): The server lost the removal too and another computer brings Dave back: the computer that knows the removal makes it again. In the start it asks first.
- SURVIVES `test_an_invitation_nobody_approved_leaves_no_record` (586): An invitation that is withdrawn before it was approved leaves no record in the log. *Change:* Nothing but the helpers.
- SURVIVES `test_an_account_nobody_knows_leaves_no_record` (603): Removing an account nobody knows leaves no record in the log. *Change:* Nothing but the helpers.
- LOSES `test_an_envelope_on_a_key_this_device_does_not_open_is_left_alone` (616): (unit) An old key this computer cannot open is left alone. A rule of `unnamed_removal`, which goes.
- OWED[C][G] `test_the_laptop_does_not_let_them_in_again` (652): The computer with the longer log does not let the removed person in again, and later new keys do not go to him.
- OWED[G] `test_no_device_lets_them_in_again` (672): No laptop, page or phone that knew him brings him back, also when the server hides the removal.
- OWED[G] `test_a_grant_queued_before_the_removal_goes_with_it` (684): A right that was waiting to be given again goes away with his removal.
- OWED[R][G] `test_a_folder_the_log_lost_with_them_is_not_frozen` (703): A folder made and shared in the lost part takes writes after the removal, under a key he does not have, and can be shared again.
- OWED[G] `test_a_readmission_the_log_lost_is_not_made_again` (741): Somebody let in again in the lost part and then removed is not brought back by any device.
- OWED[G] `test_a_member_removed_and_let_in_again_in_the_lost_part` (755): He opens nothing afterwards, and there is one new key, not one at every sync.
- OWED[A] `test_another_member_who_saw_the_lost_part_follows` (777): Boris' device had seen Dave join; after Dave's removal it goes on.
- OWED[A][S] `test_another_member_who_saw_the_hand_over_follows` (806): It goes on too when it had seen the role go to Dave.
- OWED[S] `test_another_member_waits_for_what_the_new_admin_signed` (819): A former admin cannot undo a hand-over with the server's help once the new admin did something.
- SURVIVES and OWED[S] `test_half_a_hand_over_to_a_member_still_there_is_waited_for` (838): The server drops half of a hand-over: Boris' device refuses that log. *Change:* Expect the plain refusal; no loss is needed.
- OWED[A][F] `test_another_member_still_waits_for_the_other_lost_changes` (860): A lost right of somebody else is not passed over in silence; Boris' device goes on once it is given again.
- OWED[I] `test_somebody_elses_removal_keeps_nobody_out` (877): Removing Carol keeps Dave, who joined after the backup, in the team with his right.
- OWED[A][S] `test_an_account_that_is_no_admin_any_more_still_follows` (885): A computer whose owner is no longer admin goes on with the log.
- SURVIVES `test_the_servers_revoked_alone_removes_nobody` (892): The server's word "revoked" alone removes nobody. *Change:* A lying server. Name Dave in the log first.
- SURVIVES and OWED[G] `test_a_member_the_log_removed_once_is_removed_again` (927): Removing somebody who is already removed signs nothing new. *Change:* Keep the second half. The first half (the log holds him removed, the server calls him active after a loss) is owed.
- OWED[G] `test_a_readmission_lost_right_after_one_the_pair_repeats` (955): Two re-admissions were lost: after the removal no device brings him back.
- OWED[G] `test_a_member_the_log_knows_is_added_again_as_before` (981): Somebody removed and let in again before the loss is a member again. The other side of story G.
- OWED[G] `test_a_readmission_past_a_removal_the_log_names_is_made_again_as_before` (995): The same although another computer removed him meanwhile. Today letting in wins, because nobody can tell which removal is meant; in the start Anna sees the news and decides.
- OWED[S][F] `test_a_hand_over_to_the_removed_member_goes_whole` (1008): The role had gone to Dave, who is removed: Anna stays admin, Carol's lost right comes back, nothing waits.
- OWED[G] `test_a_member_without_a_folder_stays_removed` (1055): Somebody who held no folder stays removed too.
- SURVIVES `test_letting_them_in_again_gives_them_the_keys` (1062): Somebody removed and let in again later reads old and new texts. *Change:* Name him in the log first, drop the two questions to `unnamed_removal.unnamed`.

### test_r13_removal_unnamed_server.py (4 tests; p41a)
- LOSES `test_the_removal_is_taken_whatever_the_users_table_says` (52): The server takes the signed removal of somebody its log does not name, whatever its own user list says. The pair "add and remove" goes with X and L2; after a start everybody who is not ticked is out.
- LOSES `test_a_member_removed_before_is_removed_again_on_the_logs_own_keys` (66): It takes it again for somebody removed before. As above.
- SURVIVES `test_nothing_else_is_taken_on_keys_the_account_does_not_hold` (78): The server refuses a member added with keys the account does not have. *Change:* Keep the append half, drop the calls of `_restore`; the pair's keys are refused then too.
- LOSES `test_a_restore_in_parts_brings_it_back` (97): The route that puts back a log takes the pair in pieces too. The route goes.

### test_r13_restore_lost_key.py (20 tests; p41a)
The page removed Carol, so the folder went from its first key to a second one; the backup is older, and the server lost the second key. `lost_log_key.py` goes.
- OWED[J] `test_the_folder_takes_writes_again_whoever_comes_first` (127): Whichever device comes first, the folder takes writes again, everybody reads everything, and the next removal goes through.
- OWED[J] `test_one_admin_device_is_enough` (154): One device of the admin is enough; a new browser shows the texts again.
- OWED[L] `test_what_the_removed_member_wrote_after_the_restore_is_not_taken` (189): What a removed member writes on the restored server does not get in.
- OWED[J] `test_an_admin_with_the_page_only` (229): It works for an admin who only uses the page. In p44 he must borrow a computer: say so on the page.
- OWED[M][J] `test_a_device_that_holds_the_lost_key_comes_back_later` (250): The computer that held the lost key comes later: what it had written, sent or not, is in the saved copy, and there is no fight about the key.
- OWED[J] `test_the_device_with_the_lost_key_comes_first` (282): It comes first: no needless further keys.
- OWED[J][G] `test_a_removal_right_after_the_log_was_put_back` (297): A second removal right afterwards goes through at once.
- OWED[X] `test_a_waiting_re_key_names_the_way_out` (314): A folder key of mine that had not gone out before the loss waits, says why, and has a way out.
- LOSES `test_no_key_is_made_by_a_log_not_trusted` (334): (unit) No key is made on a log the device does not trust. `finish_lost_key_rekeys` goes; the guards of X hold "nothing goes out on a refused log" (e).
- OWED[C][G] `test_a_queued_removal_goes_over_the_lost_key` (350): A removal decided while the server took nothing stands beside the removal the server lost: both are out.
- SURVIVES `test_which_refused_copy_a_desktop_takes` (369): (unit) Which refused copies the admin's computer takes to seal them again. *Change:* No restore in it. The case "y" is the branch for a lost key; the test stays as long as `_writes_to_reseal_on_retired_keys` has that branch (until 4.2b or 4.3) (e).
- OWED[K] `test_what_an_admin_device_held_of_the_removed_member_comes_back` (431): What Carol wrote before her removal comes back for everybody from any admin device that holds it, in all folders and subfolders.
- OWED[K] `test_what_an_admin_device_held_of_a_lowered_member_comes_back` (446): The same when she was only lowered.
- OWED[K][M] `test_an_unsent_change_of_a_removed_members_item` (462): An unsent change of her item is in the saved copy; the item itself comes back from the other computer.
- OWED[O] `test_one_item_that_cannot_be_sealed_again_stops_nothing` (486): One item that does not open or is too large stops nothing.
- OWED[T][K] `test_two_devices_that_bring_the_same_item_back` (508): Two devices bring the same item back: nobody is asked.
- SURVIVES `test_what_a_member_deleted_before_the_removal_stays_deleted` (529): What a member deleted before he was removed stays deleted. *Unchanged.* Nothing is restored in it: a good guard.
- OWED[L] `test_what_the_removed_member_deleted_after_the_restore_comes_back` (553): What the removed member deletes on the restored server comes back.
- OWED[K] `test_an_item_comes_back_after_the_lost_key_did` (571): Her item comes back also when the lost key returned first.
- SURVIVES `test_what_goes_back_over_a_refused_copy` (602): (unit) Which copy the admin's computer keeps over a refused copy of a writer who is out. *Change:* `keep_of_a_writer_out`, see 2.2 no. 1: it is reached **without** a loss too, and that case must keep working (a plain removal on another device, then `sezam pull --full-resync`).

### test_r13_restore_meets_grant_key.py (4 tests; p41a)
- OWED[H] `test_with_only_the_page_the_member_gets_the_key_after_he_rejoins` (38): The admin has only the page. She removes Carol before Dave has come back; when he does, he gets the new key once, with the right he had.
- OWED[I] `test_a_member_who_joined_after_the_backup_gets_the_key_made_over_the_lost_one` (69): Erin joined after the backup. When she is back she gets the folder's new key, reads and writes; Carol gets none.
- OWED[I] `test_and_for_an_identity_she_rotated` (106): The same when Erin made new keys meanwhile.
- OWED[N] `test_the_trash_of_a_deleted_folder_comes_back_under_the_key_made_over_the_lost_one` (149): A folder that lay in the trash at the backup is taken out afterwards and opens on every device.

### test_r13_restore_page.py (13 tests; p41a)
- OWED[H] `test_a_removal_on_the_page_completes_while_a_member_has_not_rejoined` (42): The page's admin removes Carol although Dave has not come back; when he comes, he reads everything.
- OWED[G] `test_who_only_the_page_removed_does_not_keep_the_key` (70): Eve got the folder after the backup and only the page removed her: after the loss the folder gets a new key, once, and she reads nothing written later.
- OWED[P] `test_a_browser_that_took_the_restored_server_shows_its_copy` (129): A browser that took the restored server shows the server's text and reports no "two different texts under one number".
- OWED[P] `test_a_server_that_equivocates_afterwards_is_still_reported` (136): A server that later really shows two texts under one number is still reported.
- SURVIVES `test_a_refused_copy_without_a_restore_excuses_no_equivocation` (160): Without any loss: a copy the page had refused is no excuse for two texts under one number; the page reports them. *Change:* Only the fixture `story` and the helpers must move.
- SURVIVES `test_when_the_page_makes_the_next_key` (255): (unit) When the page makes the next key of a folder, and when not. *Change:* Half of it is live: the cases "waits after a lowering" and "after a removal" stay until 3.3c, the cases about a key the server lost go. See 2.2 no. 2.
- LOSES `test_whose_envelopes_leave_the_batch` (272): (unit) Accounts the server lacks are left out of a new folder key. `webAccountsTheServerLacks` goes: after a start the server has an account for everybody the log names.
- OWED[J][E] `test_what_the_page_seals_over_a_lost_key` (285): (unit) What lay under the lost key comes along under the next one; a copy brought in by a forged move does not. `webLostKeyRekey` goes.
- SURVIVES and OWED[K] `test_what_the_page_brings_back_of_writers_who_are_out` (331): (unit) Which copies of a writer who is out the page sends again. *Change:* `webHeldOfWritersOut`, see 2.2 no. 1: it is reached without a loss too. The two "deleted there" cases that need a lost key go.
- SURVIVES `test_a_copy_that_waits_in_the_queue_too_goes_once` (365): (unit) A copy that is kept and also waits in the queue goes out once. *Change:* Nothing as long as `webHeldOfWritersOut` stays; it is the only one that hands `sendItemsAfterTheirKeys` such copies.
- LOSES `test_the_pin_kept_from_before_a_takeover_ends_with_the_session_or_the_pin` (376): (unit) What the page trusted before it took over a restored server is forgotten with the session. `pinBeforeTakeover` goes.
- OWED[C][T] `test_a_lost_request_undoes_no_removal` (401): The page makes a lost removal again and the answer is lost, before or after the server took it: the removed person is out and the texts are all there. On the page "Remove again" does this.
- LOSES `test_whose_lost_re_keys_the_page_notes` (439): (unit) The page notes who had got a folder whose new key the server lost. `noteWebLostRekeys` goes.

### test_r13_restore_requeued_rekey.py (18 tests; p41a)
The laptop removed Carol, which gave the folder a new key; the server lost both, and the second computer goes on with the team. `lost_rekey_record.py` and `webRekeysTheServerLost` go. The helpers of this file are used by others (2.1).
- OWED[C][G] `test_a_removal_the_restore_lost_is_made_again_with_a_new_key` (142): A removal the server lost counts again, with a new key, whatever the second computer did meanwhile; everybody else reads and writes.
- OWED[T] `test_a_second_full_resync_before_the_push_changes_nothing` (172): Loading everything twice before sending changes nothing.
- OWED[T] `test_the_resync_stopped_after_the_log_was_followed_is_repeated` (184): The program is closed in the middle of taking over the server's state: doing it again ends well.
- OWED[G] `test_a_lowered_members_re_key_is_made_again` (205): A lowered right the server lost is lowered again, with a new key.
- OWED[R][G] `test_a_folder_shared_first_after_the_backup_does_not_hold_back_the_removal` (223): A folder made and shared after the backup does not stop the lost removal.
- OWED[J] `test_a_re_key_the_server_still_holds_is_named_again` (265): The server lost only the end of its log and still has the folder's newest key: the folder goes on under it, nothing is orphaned.
- OWED[J] `test_two_re_keys_of_a_folder_the_server_still_holds_are_named_again` (278): The same after two new keys in a row.
- OWED[G][K] `test_an_item_kept_under_the_lost_key_names_it_no_more` (291): One or two lost removals and a third one on the other computer: all of them are out, and everybody else reads an item that lay under the lost key.
- LOSES `test_a_lost_re_key_stays_with_those_before_it` (335): (unit) Which waiting records of lost folder keys are dropped. `_drop_rekeys_the_server_lost` goes.
- OWED[G][J] `test_the_page_and_the_phone_name_no_key_the_server_lost` (405): Only the page, or only the phone, makes the lost removal again: Carol is out, and the log names no key the server does not have.
- OWED[J] `test_the_page_and_the_phone_name_a_key_the_server_holds` (438): As L265, from the page or the phone.
- OWED[A] `test_a_member_who_synced_two_lost_re_keys_follows` (450): Dave had seen two removals the server lost; after both are made again his computer, page or phone goes on.
- OWED[A] `test_a_member_follows_when_the_lost_re_keys_reason_is_gone` (490): Eve's lost right was settled in another way: Dave's device does not wait for ever for a key nobody will make.
- OWED[G] `test_who_took_the_replaced_key_after_the_backup_does_not_keep_it` (559): Eve and Frank got the folder after the backup, took its key and were removed or lowered (or let in again): nothing new opens with that key, and they do not get the folder back.
- OWED[G] `test_a_level_a_lost_removal_took_does_not_come_back` (643): Eve, removed on both computers and let in again as a reader, stays a reader.
- LOSES `test_only_who_was_let_into_a_re_keyed_folder_is_noted` (679): (unit) Who is noted as holding a replaced key. `_note_who_held_the_replaced_keys` goes; the promise is L551.
- OWED[X] `test_a_member_does_not_wait_for_what_nobody_makes_again` (692): Dave does not wait for a record nobody will make again.
- LOSES `test_the_page_asks_for_no_more_keys_at_once_than_the_server_answers` (723): (unit) The page asks for at most 200 keys at once. `webRekeysTheServerLost` goes; the limit of 200 has a server test.

### test_r13_review_zz11_programs.py (2 tests; p41a)
Two saved programs of the random test.
- SURVIVES `test_a_device_behind_the_password_change_refuses_to_sync_and_reads_after_taking_it_over` (56): A device behind a change of the password refuses to sync and reads everything after it took the change over. *Change:* Record the program again without the steps that go.
- SURVIVES `test_a_folder_deleted_on_the_server_is_left_out_of_the_withheld_archive_check` (87): (random test) A saved program still deletes a folder on the server, so the check for withheld old keys leaves that folder out. *Change:* Drop the line with `collected_objects`; record again without `gc_tombstones`.

### test_r13_rotated_and_back.py (6 tests; p41a)
Carol was removed, the server lost the removal, a device put back a log with her in it. "Rule P" of `lost_rekey_record` asked before each new key.
- OWED[G] `test_a_removed_member_gets_no_key_for_a_new_identity` (155): A removed member gets no key by changing his own keys.
- OWED[G] `test_nor_when_the_server_hides_that_her_envelope_was_withdrawn` (162): Not even when the server hides that his envelope was taken back.
- OWED[G] `test_nor_when_the_admin_rotates` (179): Not when the admin changes his keys either.
- OWED[G] `test_a_member_let_in_again_before_the_loss_gets_the_key` (191): Somebody removed and then let in again *before* the loss is a member: he keeps the folder. The other side of the story; the newest news about a person wins (p44 test 12).
- OWED[G] `test_and_keeps_it_when_the_admin_rotates` (203): He keeps it also after the admin changed his keys.
- OWED[G] `test_so_does_one_the_admin_gives_the_folder_after_it` (217): The admin can share with her again on purpose, and she reads.

### test_r13_rotation_meets_a_key_the_log_lost.py (4 tests; p41a)
Its helpers `_join`, `_lose_the_log`, `_rotate`, `_reads` are used by ten other files.
- LOSES `test_a_rotation_keeps_out_an_envelope_on_a_folder_the_put_back_log_lacks` (139): The admin can change his keys although the server holds an envelope of a folder its log lost. With an unbroken log no such envelope exists; a start makes every key anew.
- LOSES `test_a_rotation_keeps_out_an_envelope_on_a_rekey_the_put_back_log_lacks` (175): The same for a re-key the log lost. As above.
- LOSES `test_this_accounts_own_envelope_on_such_a_key_stays_out_too` (224): The same for an envelope to himself. As above.
- SURVIVES `test_a_grant_sealed_before_a_sibling_rotation_opens_for_the_member` (264): A folder shared on one computer while another one changed the admin's keys opens for the member. *Unchanged.* No loss in it.

### test_r13_sa3_rejoin_drops_lost_servers_holds.py (4 tests; p41a)
What a device had put aside from the old server ("signed with a key I have not confirmed yet") must not be waited for on the new one.
- OWED[X] `test_a_rejoin_does_not_wait_for_what_the_lost_server_served` (86): A member who had not yet confirmed the admin's new keys when the server was lost does not wait for ever afterwards.
- OWED[X] `test_the_reseeding_device_finishes_behind_a_members_key_change` (151): The same for the computer that sets the server up again.
- OWED[X] `test_a_full_resync_holds_only_what_the_server_still_serves` (173): The same for the admin's second computer after a full resync. Until 4.3 a small guard is possible: full resync against a server put back to an old backup with the same log.
- OWED[M][X] `test_a_restored_copy_does_not_judge_again_what_the_server_served_before_it_went_back` (206): A saved copy that is opened again does not judge such things a second time. Until 4.3 the copy opens but sends nothing by itself.

### test_r13_saved_copy_restores_in_one_step.py (2 tests; p41a)
- OWED[M] `test_the_copy_of_a_full_resync_without_a_pull_first_restores_in_one_step` (59): What the server lost is in the saved copy, and one step brings it back. `_requeue_lost_by_restore` goes. Until 4.3 the copy opens and the user reads his text there; nobody sends it for him.
- SURVIVES `test_a_copy_saved_against_a_server_that_did_not_go_back_undeletes_nothing` (90): A saved copy brings nothing back that somebody else deleted meanwhile. *Change:* Drop `_gc_tombstones`. Good guard for X and L1.

### test_r13_sign_in_waits_for_a_rotation.py (8 tests; p41a)
- OWED[D] `test_the_page_is_told_what_ends_the_wait_and_signs_in_right_after_it` (60): The page is told what ends the wait, signs in right after it, and what was not sent before is still there and goes out.
- OWED[D][J] `test_the_only_admin_without_the_rotated_device_gets_everything_back` (94): When the device with the new keys is lost for good, the only admin still gets everything back.
- OWED[D] `test_a_member_is_told_of_the_admins_key_reset` (141): A member whose device with the new keys is lost is told to ask the admin. The helper `_lost_rotated_device` (from `test_review10_readmit`) needs a server that went back; the text must name the new way.
- LOSES `test_the_settle_is_not_quiet_while_the_page_waits_to_sign_in` (154): (random test) The settling is not quiet while the page waits. Judges `reseed_behind_a_key_change`, which goes.
- LOSES `test_a_refused_sign_in_without_a_device_that_ends_it_fails_the_oracle` (162): (random test) A refusal nobody can end is reported. As above.
- LOSES `test_only_the_refusal_itself_is_excused_during_the_wait` (180): (random test) Only the refusal itself is excused. As above.
- LOSES `test_a_page_still_refused_after_the_rotation_landed_fails_the_settle` (198): (random test) A page still refused afterwards is reported. As above.
- SURVIVES `test_a_signed_in_page_that_cannot_load_its_queue_is_reported` (214): (random test) A signed-in page that cannot load its unsent work is reported. *Unchanged.* Needs no loss.

### test_r13_stale_reseeder_keeps_removals.py (4 tests; p41a)
The computer that sets the server up again did not know of a removal the other computer had made.
- OWED[C] `test_a_refused_full_resync_puts_back_the_removals_before_members_rejoin` (93): A removal known only to the second computer is not undone; the removed people do not come back.
- OWED[C] `test_once_the_server_log_forks_the_full_resync_and_push_make_the_removal_again` (120): When it happened all the same, the second computer's removal is made again and the next text is out of reach for them.
- OWED[C] `test_back_after_the_recovery_its_refused_cli_full_resync_ends_the_rejoined_members` (187): The refused full resync already puts the removal back.
- LOSES `test_the_cli_refusal_puts_back_the_log_under_the_sync_lock` (227): The log is put back under the lock of the vault. `log_put_back` goes.

### test_r13_token_from_before_the_account.py (3 tests; p41a)
A session that was ended before the loss must not live again after it. `issued_before_account` on the server stays.
- OWED[Y] `test_a_token_revoked_by_a_key_change_stays_dead_after_a_reseed` (56): A session ended by a change of the password stays dead after the server was set up again.
- OWED[Y] `test_a_logged_out_token_stays_dead_after_a_reseed` (84): So does one ended by "sign out".
- OWED[Y] `test_a_token_logged_out_before_the_restore_stays_dead_after_the_rejoin` (101): So does the session of somebody whose account the new server had to make again. After 4.5b the account is made again when he is admitted.

### test_r13_token_issue_time.py (2 tests; p41a)
- NOT TOUCHED, 2 others: A session older than the account it names is refused; each session carries its time in milliseconds. Keep: this is the check O-Y needs.<br>`test_the_check_compares_milliseconds_and_spares_the_rows_own_second` (10), `test_every_token_carries_its_issue_time_in_milliseconds` (24)

### test_r13_web_after_reseed_stale_folder.py (1 test; p41a)
- SURVIVES `test_a_removal_whose_rekey_the_device_lost_is_rekeyed_and_the_web_writes` (25): A removal whose new key never reached the server is finished by the next push, and the page can write again. *Unchanged.* No loss in it, only the text says so. Until 3.3c.

### test_r13_web_follow_server_only_for_lost_changes.py (2 tests; p41a)
- LOSES `test_a_fork_refused_for_its_own_record_offers_no_follow_server` (62): The page offers "follow the server" only where it helps: not for a log with keys nobody holds. The button goes; that such a log is refused is held by `test_r16_fork_following` L524.
- OWED[A] `test_a_fork_refused_for_a_lost_change_of_another_account_offers_it` (71): It offers it for a lost change somebody else must make again.

### test_r13_web_key_store.py (6 tests; p41a)
The page keeps the keys it once opened. The test deletes rows of the server by hand.
*Other trees:* p32pg: the restore of a set-aside change seals nothing, only the sender does. Same promise.
- NOT TOUCHED, 6 others: A key the server no longer serves still opens its texts; a change of the password elsewhere asks once for the old one and loses nothing.<br>`test_a_key_the_server_no_longer_serves_still_opens_after_a_reload` (76), `test_a_change_set_aside_under_a_replaced_key_is_sealed_again_by_its_restore` (108), `test_after_a_password_change_elsewhere_a_declined_old_password_drops_the_kept_keys` (197), `test_after_a_password_change_elsewhere_the_old_password_seals_the_kept_keys_again` (217), `test_the_old_password_seals_its_keys_again_and_an_even_older_kek_goes` (260), `test_a_lock_while_the_old_password_is_asked_declines_nothing` (298)

### test_r13_web_set_aside_held_not_lost.py (11 tests; p41a)
A change typed on the page before the password was changed elsewhere is kept under the old password and comes back with it. All eleven run saved programs of the random test in which a device sets the server up again.
*Other trees:* p32pg rewrote L281 and the saboteurs of four others for its own way of keeping unsent changes: record on its version.
- SURVIVES `test_the_edit_set_aside_at_the_accept_is_posted_by_the_restore` (89): The change is in the set-aside record when the user accepts the restored server, and giving the old password sends it. *Change:* Record the three programs again with "the server goes back to a backup that has the same team log" (until 4.3 the page can accept only that). Afterwards 4.3/4.5 must keep it: O-M.
- SURVIVES `test_a_record_that_does_not_give_the_edit_back_still_needs_the_download` (141): (random test) A page that loses it is caught. *Change:* The same programs.
- SURVIVES `test_an_edit_held_set_aside_that_the_restore_drops_is_caught` (169): (random test) A restore that drops it is caught. *Change:* The same programs.
- SURVIVES `test_an_edit_the_restore_drops_at_a_step_is_caught_at_that_step` (204): (random test) It is caught at the step where it happens. *Change:* The same programs.
- SURVIVES `test_an_honest_restore_at_a_step_passes_and_discharges_at_that_step` (219): (random test) An honest page raises no false alarm. *Change:* The same programs.
- SURVIVES `test_the_settle_restores_what_the_user_left_set_aside` (231): A user who leaves the banner alone loses nothing; the change waits. *Change:* The same programs.
- SURVIVES `test_sadk2_the_restore_reseals_the_rename_and_the_choice_for_it_discards_it` (281): A rename put aside meets a newer one: the user chooses. *Change:* The third program.
- SURVIVES `test_sadk2_a_restore_that_drops_the_rename_is_still_caught` (340): (random test) A page that drops the rename is caught. *Change:* The third program.
- SURVIVES `test_sadk2_a_choice_for_another_object_does_not_excuse_the_dropped_rename` (364): (random test) A choice for another item is no excuse. *Change:* The third program.
- SURVIVES `test_sadk2_a_conflict_for_the_same_object_without_the_rename_is_still_caught` (400): (random test) A conflict that does not show the rename is no excuse. *Change:* The third program.
- SURVIVES `test_sadk2_a_rename_shown_but_not_in_conflict_is_still_caught` (426): (random test) A rename that is only shown is no excuse. *Change:* The third program.

### test_r13_web_stale_key_epoch.py (3 tests; p41a)
- NOT TOUCHED, 3 others: When the keys were changed elsewhere, the page ends the session with a clear sentence, and the typed text goes out after the next sign-in. The server's answer is put in by the test.<br>`test_a_save_refused_for_a_stale_key_epoch_ends_the_session_and_lands_after_the_sign_in` (45), `test_a_retry_refused_for_a_stale_key_epoch_ends_the_session_instead_of_repeating` (70), `test_a_member_removal_refused_for_a_stale_key_epoch_ends_the_session_and_its_rekey_lands_later` (94)

### test_r13_x1_rejoin_replaced_copy_saved.py (1 test; p41a)
*Other trees:* p32 patches one more function, so that the old story still comes up.
- OWED[M] `test_a_copy_the_rejoin_held_back_is_saved_and_reported_when_replaced` (41): A copy the new server's text replaces is saved first and named.

### test_r15_restore_within_append.py (11 tests; p41a)
What the route `/api/team-log/restore` refuses. The route goes; a start is again one upload of a whole team, so the same attacks come back.
- OWED[U] `test_a_second_admin_on_the_way` (52): A log put back never leaves two admins.
- OWED[U][V] `test_another_admins_superseded_org_recovery` (66): A thief with the admin's key cannot bring in other recovery shares.
- OWED[V] `test_the_uploaders_own_org_recovery_after_a_backup_stands` (79): The admin's newer recovery shares stand after a backup.
- OWED[V] `test_the_uploaders_own_org_recovery_does_not_void_a_setup_the_log_never_heard_of` (95): Shares made on the page, which the log never heard of, are not made worthless.
- OWED[U] `test_a_revoked_account_without_key_material_re_added` (113): An account without keys is not named as a member.
- OWED[U] `test_a_waiting_account_added_and_removed_again` (127): Somebody who only waits for admission is not named either.
- OWED[U] `test_a_genesis_under_a_made_up_founder` (140): A log with a made-up founder is taken from nobody but the admin.
- LOSES `test_rules_1_records_today_take_back_a_retired_key` (166): A log of the old kind does not take back a replaced key. Rules 1 go with L2; that no log takes back a replaced key is tested with the core's vectors.
- OWED[U] `test_the_admin_puts_back_a_log_with_a_re_added_member` (187): The honest log of a team that let somebody in again is taken.
- OWED[U] `test_an_uploader_without_an_account_is_not_the_team_admin` (203): Only an account the server knows as admin may do it.
- OWED[U] `test_a_former_admin_membership_still_needs_its_keys` (221): A log with keys the account does not sign in with is refused.

### test_r16_ai_anchor_marker.py (8 tests; p41a)
- OWED[W] `test_a_reseed_seals_the_home_with_the_server_it_names` (107): A vault that fills an empty server seals its AI switch to that server at once. `reseed` goes; `connect` is covered by L59 and L81.
- NOT TOUCHED, 7 others: Nobody can switch AI access on again by deleting rows.<br>`test_dropping_every_anchor_row_does_not_skip_the_check` (47), `test_an_on_copied_before_the_home_existed_does_not_come_back` (59), `test_an_on_copied_before_the_first_connect_does_not_come_back` (86), `test_an_on_sealed_before_the_fix_counts_only_next_to_its_home` (125), `test_a_kek_change_carries_an_on_sealed_before_the_fix_over` (147), `test_ai_on_without_a_server_drops_the_anchor` (161), `test_the_unverified_anchor_message_says_the_way_out` (177)

### test_r16_fork_following.py (26 tests; p41a)
A server shows another log than the device knows. Today the device sometimes follows; after X it never does. So "refused" survives, "follows" goes.
- LOSES `test_the_vectors_are_the_builders` (62): The file of examples is what its builder makes. `tests/vectors/team_log_fork.json` goes, except the part "remade" (see L101).
- LOSES `test_the_python_core_gives_every_answer` (66): The core gives each expected answer about a branch. `fork.rs` goes.
- LOSES `test_the_python_core_withdraws_what_a_followed_fork_left_behind` (80): What a followed branch leaves behind is known to the core.
- LOSES `test_the_page_core_withdraws_what_a_followed_fork_left_behind` (87): The same on the page.
- SURVIVES `test_the_python_core_makes_every_lost_change_again` (101): A change that waited is made again correctly on the newest log. *Change:* `resolve.rs` stays for the queue until 3.4: keep the examples "remade", without branches.
- LOSES `test_the_page_core_makes_every_lost_change_again` (116): The same on the page. The page's `resolveChange` has no other caller (e).
- LOSES `test_the_page_core_gives_every_answer` (134): The page's core gives each expected answer about a branch.
- OWED[A] `test_a_members_desktop_goes_on_without_what_is_settled_there` (153): A member's desktop goes on when what it saw is settled.
- OWED[A] `test_a_members_page_goes_on_without_what_is_settled_there` (172): The same on the page.
- OWED[A] `test_a_members_phone_goes_on_without_what_is_settled_there` (194): The same on the phone.
- OWED[G] `test_the_desktop_makes_nothing_again_that_its_lost_removal_took` (206): What a removal took away is not given again.
- OWED[G] `test_the_page_makes_nothing_again_that_its_lost_removal_took` (226): The same on the page.
- OWED[G] `test_the_phone_makes_nothing_again_that_its_lost_removal_took` (241): The same on the phone.
- LOSES `test_the_page_never_takes_a_record_the_server_refused` (285): The page never takes a record the server refused and shows later. `team_log_withdrawn` and its ledger go. **A known limit** (p33 section 11): a lying server can show a refused hand-over later. Written into the technical document in X.
- LOSES `test_the_page_keeps_what_it_withdrew_across_a_new_kek` (299): It remembers this across a new password. As above.
- LOSES `test_a_ledger_that_does_not_open_refuses_the_team_log` (309): A ledger that does not open refuses the log. As above.
- OWED[F] `test_the_page_makes_the_changes_it_lost_again` (387): The page makes its own lost changes again. After X: they are named, and made again by one click.
- OWED[F] `test_the_page_sets_aside_what_the_log_or_the_server_no_longer_takes` (397): What cannot be made again is put aside and shown.
- LOSES `test_the_page_keeps_what_the_server_did_not_refuse_by_the_log` (410): A busy server is no refusal. For lost changes only; the same promise for ordinary ones has its own tests (e).
- LOSES `test_the_page_never_follows_back_to_records_it_left_behind` (423): The page never goes back to what it left behind. It never leaves its own log.
- OWED[A] `test_a_members_device_follows_once_the_admin_made_the_lost_changes_again` (481): A member's device follows once the admin made the lost changes again.
- SURVIVES `test_a_members_device_waits_while_a_change_it_saw_is_missing` (495): A member's device refuses a log in which something it saw is missing, and keeps its own. *Change:* Expect the plain refusal ("the server's team log differs").
- SURVIVES `test_the_desktop_never_follows_back_to_records_it_left_behind` (506): The desktop does not follow back to records it left behind. *Change:* It follows nothing any more: keep the first half as "a shorter log with another record is refused, the own one stays".
- SURVIVES `test_the_admin_never_follows_a_fork_with_keys_nobody_holds` (524): The admin never takes a log that names keys nobody holds for him. *Change:* Expect the plain refusal.
- SURVIVES `test_the_server_serves_a_handover_it_refused_in_place_of_the_removal` (581): A hand-over the server refused, shown in place of a removal, is not taken: the admin stays admin. *Change:* Expect the plain refusal; `_refuse_and_keep`, `_serve` stay.
- LOSES `test_the_server_serves_a_handover_it_refused_on_top_of_the_log` (593): The same hand-over shown on top of the log. The known limit of L284. **Look at it once more in 3.4** (hand-over in one request).

### test_r16_sm6_withdrawn_taken_again.py (2 tests; p41a)
- SURVIVES `test_a_record_taken_on_the_second_try_is_not_withdrawn` (62): A team change that was refused once and then taken is an ordinary part of the log, also when the answer to the next one is lost. *Change:* Drop the line that asks `team_log_withdrawn`.
- SURVIVES `test_the_page_takes_back_a_withdrawn_record_the_server_took` (98): The same on the page. *Change:* Drop `withdrawn` from the script; the rest (the page follows the record) stays.

### test_r16_sm_id_padding.py (4 tests; p41a)
- SURVIVES `test_the_desktop_refuses_an_id_longer_than_its_signature` (47): The desktop refuses an id that is longer than what was signed. *Unchanged.*
- SURVIVES `test_every_desktop_id_field_takes_one_id_or_refuses` (57): Every place on the desktop that takes an id takes exactly one id or refuses. *Change:* Drop the line with `reseed_message`; add the text a start signs in 4.4.
- SURVIVES `test_the_web_refuses_an_id_longer_than_its_signature` (74): The page refuses an id that is longer than what was signed. *Unchanged.*
- SURVIVES `test_every_web_id_field_takes_one_id_or_refuses` (102): Every place on the page takes exactly one id or refuses. *Unchanged.*

### test_r17_l_restore_parts.py (3 tests; p41a)
A lost log was sent back in pieces; no piece may end between "remove" and "add again".
- LOSES `test_the_python_core_ends_every_part_where_the_vectors_say` (35): The core cuts where the examples say. Nothing is sent back in pieces. A start is one request.
- LOSES `test_the_page_core_ends_every_part_where_the_vectors_say` (41): The page cuts at the same places. As above.
- LOSES `test_the_desktop_never_splits_a_readmit` (82): The desktop never cuts there. That somebody let in again keeps his share links has its own test (e).

### test_r17_n8_fork_removal.py (2 tests; p41a)
- LOSES `test_a_removal_in_a_followed_fork_takes_the_access_waiting_and_lost` (38): A removal takes the rights that still wait for the member, also when it comes by a branch of the log. The plain case (no branch) has its own test (e); the queue ends in 3.4.
- LOSES `test_access_queued_after_a_queued_removal_stays_in_a_fork` (54): What was queued after the removal stays. As above.

### test_r17_r9c_desktop_e3.py (4 tests; p41a)
Two Sezam programs work on one vault.
- LOSES `test_forget_pin_checks_and_drops_under_the_sync_lock` (32): The log is given up only under the lock of the vault. `team_log_forget` goes.
- SURVIVES `test_a_member_confirmed_meanwhile_elsewhere_is_kept` (59): Fingerprints confirmed in two programs at the same time are both kept. *Change:* Its fixture is a team without a log, which goes. Ask through an ordinary share (`grant_member`) instead of `found_team_log`.
- SURVIVES `test_the_unlock_pins_and_folds_under_the_sync_lock` (80): Unlocking writes only under the lock. *Unchanged.*
- SURVIVES `test_an_unlock_while_another_program_syncs_still_opens` (101): A vault opens although another program is syncing. *Unchanged.*

### test_r17_r9c_web_key_wipe.py (1 test; p41a)
- SURVIVES `test_a_full_pull_wipes_the_keys_it_opened_again` (19): Keys the page no longer needs are wiped from memory. *Unchanged.* "410" stands only in the text.

### test_r17_r9s_forget.py (1 test; p41a)
- SURVIVES `test_a_device_that_left_a_log_grants_nothing_the_pre_log_way` (33): A computer whose team log is gone shares nothing without a log; its private items are not held up for ever. *Change:* Drop the "forget" step and the founding of a new log; keep: the server shows no log, a share is refused, no envelope goes out. Also a guard of X. The later half (the team has a new log): O-A.

### test_r18_deep_reseed_after_rotation.py (2 tests; p41a)
- OWED[D] `test_a_device_behind_a_rotation_takes_the_new_key_over_after_a_reseed` (32): The phone that was away while the admin changed his keys takes the new keys over after the loss, with the password. p44 test 22.
- OWED[Z] `test_a_member_reads_the_audit_chain_after_a_reseed_behind_a_rotation` (54): A member reads the record of events although the keys that signed it were replaced.

### test_r18_deep_reseed_pending_rotation.py (2 tests; p41a)
- OWED[D] `test_a_reseed_puts_the_log_back_with_the_change_of_the_keys` (33): The changed keys are the ones the team knows afterwards, and a member who comes back later gets his folder.
- OWED[H] `test_an_envelope_that_waits_goes_out_under_the_newest_keys` (64): The admin changes his keys while a member is still away: the member opens the folder when he comes.

### test_r18_h1_sibling_fork.py (3 tests; p41a)
The backup lacks a right the first computer gave; the second computer already works on the restored log.
- OWED[F] `test_the_admin_follows_the_restored_log_and_the_member_gets_the_grant` (68): The admin's first computer is not shut out, and the member gets his right after it was given once more.
- OWED[F] `test_after_a_restore_nobody_wrote_on_the_admin_makes_the_lost_grant_again` (80): The same when nobody wrote on the restored server.
- LOSES `test_a_member_added_that_this_device_withdrew_is_still_refused` (95): A record this device had taken back is refused. `team_log_withdrawn` goes: known limit (see `test_r16_fork_following` L284).

### test_r18_h2_prejoin.py (3 tests; p41a)
- SURVIVES `test_status_says_what_the_server_refuses` (40): The status screen promises no push the server refuses. *Unchanged.*
- SURVIVES `test_data_made_before_joining_reaches_the_server` (55): What a member had in his vault before he joined reaches the server and stays his. *Unchanged.*
- LOSES `test_member_of_an_old_organisation_keeps_its_folder_after_the_upgrade` (89): The same for a team made by an old server without a log. Teams without a log go in X; L55 holds the promise.

### test_r18_l6_withdrawn_per_device.py (1 test; p41a)
- LOSES `test_the_accounts_devices_judge_a_withdrawn_record_alike` (26): (expected failure) All devices of one person judge a record that was taken back alike. `team_log_withdrawn` goes. The limit is written into the technical document.

### test_r18_l9_web_invite_after_lost_log.py (2 tests; p41a)
- LOSES `test_the_admin_browser_puts_the_lost_log_back_and_invites` (64): The page puts the lost log back and then invites. It puts nothing back any more. After X the page says that the server went back.
- SURVIVES `test_a_log_the_browser_refuses_is_the_answer_not_admin_required` (73): When the page refuses the server's log, "Invite" says so instead of "only for admins". *Unchanged.* Good guard of X on the page.

### test_r18_m7_reseed_unknown_target.py (2 tests; p41a)
- OWED[X] `test_a_removed_members_envelope_does_not_refuse_every_push_after_a_reseed` (37): A key once sealed for a removed member does not get every later push refused.
- OWED[H] `test_a_current_members_envelope_waits_for_the_rejoin_and_says_so` (56): A key for a member who has not come back waits, is named, and holds nothing else back.

### test_r18_m9_resync_retired_key_envelope.py (1 test; p41a)
- OWED[X] `test_a_pulled_grant_under_a_retired_key_is_not_sent_again_after_a_reseed` (43): A second computer sends no old right again that the server refuses for ever.

### test_r18_reseed_identity_archives.py (2 tests; p41a)
- OWED[U] `test_the_server_refuses_a_certificate_that_does_not_verify` (47): The server takes a replaced key only with a valid chain to the new one. Only if a start carries replaced keys.
- LOSES `test_the_reseed_leaves_out_a_certificate_it_cannot_verify` (66): A device leaves out a certificate it cannot check itself. `reseed` goes; the general rule "a row that does not open stops no start" is O-O.

### test_r19_audit_signer_not_rejoined.py (2 tests; p41a)
- OWED[Z] `test_browser_signs_in_on_a_reseeded_server_before_the_former_admin_rejoins` (65): The page signs in although somebody who signed old events has not come back.
- OWED[Z] `test_phone_signs_in_on_a_reseeded_server_before_the_former_admin_rejoins` (78): The phone does too.

### test_reattached_folder_moves_back_sm51.py (1 test; p41a)
- SURVIVES `test_folder_shown_below_the_root_goes_out_below_its_own_folder` (30): A folder that was deleted together with its parent never shows up below the root, and is never sent as a move there. *Change:* Drop `_gc`. The restore half works only for a backup with the same log (until 4.3).

### test_removed_member_device_refuses_fork.py (4 tests; p41a)
A removed member's own computer. Two saved programs of the random test; the promise itself needs no loss.
- SURVIVES `test_the_removed_members_desktop_keeps_its_older_copy` (92): The computer of a removed member keeps his copy, tells him first "you were removed" and how to save his own items, and offers no way back in. *Change:* Write it as a small test without a loss (remove him while he is away). Drop the words about `rejoin`.
- SURVIVES `test_a_removed_members_desktop_takes_a_log_whole_or_not_at_all` (141): Even if the server lets him in once more, his computer takes the log whole or not at all. *Change:* The same small set-up; he then learns of his removal.
- SURVIVES `test_the_message_of_a_refused_sign_in_names_the_removal_first` (156): The sentence he reads names the removal first and the export. *Change:* The half sentence with "sezam server rejoin" goes out of the text.
- OWED[AA] `test_after_a_reseed_the_removed_members_desktop_keeps_its_older_copy` (162): The same after the server was set up again.

### test_reseed_sends_every_named_key.py (1 test; p41a)
*Other trees:* p32: the unsent deletes stay under their old key here and go out with the server's last copy.
- OWED[J][N] `test_a_reseed_sends_the_key_of_every_copy_it_sends` (107): After the loss every text the server holds, the trash too, opens on a new device of the account. A key somebody else made while he was admin counts as well.

### test_reseed_stale_device_review_m6.py (2 tests; p41a)
- SURVIVES `test_full_resync_takes_the_reseeded_state_and_saves_the_newer_copy` (57): A full resync takes the server's state and first saves the newer copy to a file. *Change:* Put the server back to a backup in place of `reseed_server`. A guard of X. The user's way from that file to the server: O-M.
- SURVIVES `test_full_resync_against_a_server_ahead_still_follows_the_server` (78): An item that was deleted elsewhere is not brought back by a full resync. *Change:* Drop `_gc_tombstones`.

### test_restore_over_rewritten_tombstone_sm56.py (1 test; p41a)
- SURVIVES `test_restore_over_a_rewritten_tombstone_conflicts` (25): A folder taken out of the trash on one device and renamed on another ends as a question to the user, not as a change that never goes out. *Change:* Drop `_gc`.

### test_restore_resends_lost_keys.py (2 tests; p41a)
- OWED[F][M] `test_a_restored_copy_sends_again_the_envelope_of_a_grant_the_server_lost` (56): A right the server lost comes back with its key from the saved copy. Until 4.3 nothing is sent again.
- OWED[G] `test_a_restored_copy_sends_again_the_archive_of_its_re_key_and_no_envelope_for_a_removed_member` (93): From the saved copy the removed member gets nothing.

### test_restore_resends_no_envelope_to_a_removed_member.py (1 test; p41a)
- OWED[G] `test_no_envelope_goes_again_for_a_member_the_log_removed` (30): A key still lying on the device for a removed member is never sent again.

### test_review10_phone.py (5 tests; p41a)
- NOT TOUCHED, 5 others: The phone takes a new password over; one item that has to wait stops no other; the fingerprint opens only the right account; a used invitation can be followed by a new one. "410" is here "invitation used up", which stays.<br>`test_phone_without_team_log_takes_over_anchor_password` (9), `test_phone_with_the_anchor_takes_over_a_change_made_without_it` (47), `test_phone_team_row_held_back_does_not_block_push` (121), `test_phone_biometric_unlock_compares_account` (148), `test_phone_refused_invitation_registration_can_be_retried` (166)

### test_review10_readmit.py (2 tests; p41a)
Bob changed his keys, lost that device, and the server went back to the old keys.
- OWED[D] `test_a_member_who_lost_the_rotated_device_is_readmitted` (87): A member whose device with the newest keys is gone gets in with his password and reads and writes again.
- OWED[B] `test_the_retired_key_alone_still_cannot_rotate` (119): The old keys alone, perhaps in a thief's hand, never get in by themselves.

### test_review10_rejoin_phone.py (1 test; p41a)
- OWED[I] `test_a_member_with_only_a_phone_rejoins_after_the_restore` (26): A member who has only a phone and joined after the backup comes back with his password; what he typed meanwhile reaches the server.

### test_review10_restore_before_member.py (5 tests; p41a)
The backup is older than Bob's joining. The fixture `restored` is used by `test_review11_rejoin_name_taken` too.
- OWED[I] `test_the_admin_device_puts_the_log_back_and_keeps_pulling` (70): The admin can go on working.
- OWED[I] `test_the_member_comes_back_under_the_id_the_log_names` (80): Bob is Bob again: same person in the list, his items are his, and he can be given a folder.
- OWED[I][B] `test_nobody_else_can_take_the_named_id` (118): Nobody else can take his place.
- OWED[I] `test_an_existing_account_is_not_rejoined` (144): Somebody who has an account is not made a second time.
- OWED[T] `test_a_rejoin_whose_answer_was_lost_finishes_on_the_next_run` (156): The answer is lost: the next try finishes.

### test_review11_phone_registration.py (1 test; p41a)
- SURVIVES `test_phone_resumes_a_registration_whose_answer_was_lost` (12): A registration on the phone whose answer was lost is resumed, not doubled. *Unchanged.* "410" is "invitation used up".

### test_review11_rejoin_name_taken.py (3 tests; p41a)
- OWED[I] `test_a_member_whose_name_was_taken_rejoins_under_another` (39): A member whose name somebody else took meanwhile comes back under another one.
- OWED[I] `test_the_cli_names_the_way_out` (59): The program tells him how.
- OWED[I] `test_a_phone_member_whose_name_was_taken_rejoins_under_another` (80): The same on the phone.

### test_review13_forget_pin.py (5 tests; p41a)
- OWED[A] `test_a_device_leaves_a_lost_log_and_follows_the_new_one` (43): A member's device leaves the lost team log and follows the new one after the user confirmed it. Now he types 16 characters; later it is one click.
- LOSES `test_forget_pin_drops_the_anchor_of_the_local_keys_and_ignores_the_bundle` (78): Giving up the log also gives up what the account's keys say about it. `team_log_forget` goes.
- LOSES `test_confirming_the_genesis_again_ends_the_forgetting` (101): Confirming the old log again ends the giving up. As above.
- SURVIVES `test_after_forgetting_a_server_without_log_is_a_mismatch_until_the_admin_founds_one` (117): A server that shows no team log at all is refused; the device does not fall back to rules without a log. *Change:* Drop the "forget" steps and the second log. A guard of X.
- LOSES `test_forget_pin_waits_for_unsent_team_changes` (147): Unsent team changes must be settled first. As above; the queue ends in 3.4.

### test_review13_handover_rekey.py (3 tests; p41a)
- NOT TOUCHED, 3 others: A new admin gets every folder, the former one keeps only what he was given. "reseed" stands only in the text.<br>`test_the_new_admin_rekeys_what_the_former_admin_held` (30), `test_a_former_admin_still_pushes` (86), `test_a_former_admin_with_write_access_gets_the_new_key` (106)

### test_review13_phone_forget_pin.py (1 test; p41a)
- OWED[A] `test_a_phone_leaves_a_lost_team_log` (13): The phone leaves the lost log and follows the new one, also after a change of the password.

### test_review13_server_perf.py (5 tests; p41a)
- OWED[U] `test_a_rejoin_with_keys_the_log_does_not_hold_takes_no_lock` (160): A request to come back, with keys the team does not know, makes the server no work and takes no lock. The route `/api/auth/rejoin` goes; the new doors (`start`, "please let me in") owe the same.
- NOT TOUCHED, 4 others: Requests without a sign-in read no log, a cold server reads the log once, the log has its index.<br>`test_recovery_status_reads_no_log_records_once_replayed` (87), `test_the_last_logged_recovery_seq_still_ranks_against_the_stored_blob` (101), `test_a_cold_worker_replays_the_log_once_for_parallel_requests` (117), `test_the_team_log_is_indexed_by_author` (137)

### test_review13_team_log_restore_admin_only.py (1 test; p41a)
- SURVIVES and OWED[U] `test_a_stolen_member_key_cannot_take_the_member_over_through_restore` (48): A thief with a member's signing key cannot take his place in the team. *Change:* Keep the second half (the ordinary append refuses it); drop the call of the route. The half about a whole log: O-U.

### test_review14_forget_pin_login_web.py (4 tests; p41a)
- SURVIVES `test_only_a_missing_or_new_log_offers_to_forget_it` (24): The page refuses a server without a log, with a shorter one, with another branch, or with a head that does not fit its records. *Change:* Keep the six cases, drop "offers to forget". A guard of X.
- SURVIVES `test_after_forgetting_a_server_without_log_is_a_mismatch` (52): A page that once knew a team log never accepts a server without one. *Change:* Leave out the "forget" step.
- OWED[M] `test_forgetting_at_sign_in_checks_the_queue_no_pull_loaded_yet` (70): Changes the page has not sent are offered as a file before the old log is given up, and never dropped without a yes. Must hold when somebody accepts a start.
- OWED[A] `test_the_sign_in_screen_offers_the_way_out` (103): Somebody who has only a browser finds the way out on the sign-in screen, because he never gets past it. p44 test 23.

### test_review14_team_log_restore_forged_genesis.py (4 tests; p41a)
- OWED[U] `test_a_member_cannot_take_a_server_without_log_over_through_restore` (54): A member cannot take over a server without a log by sending a team he made up.
- OWED[U] `test_a_forged_genesis_cannot_be_hidden_by_re_adding_the_admin_on_its_real_keys` (70): Nor by letting the real admin in again at the end.
- OWED[U] `test_a_refused_restore_never_takes_the_push_lock` (110): A refused upload never makes the others wait.
- SURVIVES `test_a_member_cannot_make_every_push_wait_on_a_long_append` (119): A member cannot make every push wait by sending a long list. *Unchanged.* Ordinary append.

### test_review14_web_queue_m7.py (4 tests; p41a)
*Other trees:* p32pg: the same promises through its new sender.
- NOT TOUCHED, 4 others: A second edit goes out after a lost answer; the page never takes an older version; two saves at once lose nothing. "410" stands only in the text.<br>`test_an_edit_after_a_landed_push_whose_reply_was_lost_goes_out` (57), `test_a_full_pull_keeps_a_newer_version_than_the_server_serves` (79), `test_a_sign_in_keeps_a_newer_version_than_the_server_serves` (110), `test_a_change_queued_while_the_tab_writes_its_queue_stays_queued` (144)

### test_review6_sync_client_split.py (4 tests; p41a)
- SURVIVES `test_names_callers_import_still_come_from_sync_client` (43): The names other files import from `sync_client` are there. *Change:* Drop `RESEED_ARCHIVES_META` from the list.
- NOT TOUCHED, 3 others: No sync file grows too long, no method exists twice. Update the list of files if one goes.<br>`test_no_sync_module_grows_back_past_the_limit` (20), `test_sync_client_is_composed_of_the_split_modules` (28), `test_every_method_is_defined_once` (33)

### test_review7_full_resync_keeps_dek_wrap_h1.py (1 test; p41a)
- SURVIVES `test_full_resync_never_takes_an_older_wrap_of_an_own_dek` (37): After a full resync the vault still opens with today's password, whatever old copies of its keys the server serves. *Change:* The last part ("the server gets the new copies back") hangs on `key_resend` for the case "left out": keep it only if an ordinary push still sends them (e). Otherwise O-J.

### test_review8_full_snapshot_below_gc_floor.py (2 tests; p41a)
L1. The list a device gets may end below the newest number the server has given out.
- SURVIVES `test_pulls_after_a_full_resync_below_the_gc_floor` (42): After a full resync the next pull is not told that the server went back. *Change:* Without a floor: let the server give out a few numbers no row carries.
- SURVIVES `test_pulls_of_a_new_device_whose_first_pull_ends_below_the_gc_floor` (52): The same for the first pull of a new device. *Change:* As above.

### test_review8_phone_snapshot_below_gc_floor.py (1 test; p41a)
- SURVIVES `test_phone_pulls_after_a_snapshot_below_the_gc_floor` (28): The same on the phone. *Change:* As above.

### test_review8_reseed_after_rollback.py (1 test; p41a)
- OWED[J] `test_reseed_after_a_detected_rollback_completes` (23): A computer that already says "the server went back" can set the team up again.

### test_review9_member_rotation_envelope.py (7 tests; p41a)
- NOT TOUCHED, 7 others: A member who changes his keys goes on reading, on all three programs, also when an answer is lost. "restore" is only the file a helper comes from: `_pull_confirming` must move out of `test_review9_team_log_restore.py`.<br>`test_member_rotation_keeps_the_member_reading` (42), `test_the_rotated_member_reads_in_the_browser` (61), `test_a_browser_admin_after_the_rotation_takes_nothing_away` (79), `test_two_rotations_seal_to_the_last_key` (118), `test_a_browser_seal_whose_push_fails_is_sent_once` (162), `test_a_seal_lost_before_the_push_is_sent_once` (197), `test_a_failed_seal_is_retried_on_the_next_pull` (214)

### test_review9_retired_key_after_restore.py (7 tests; p41a)
A stolen device holds the old keys; the server is put back to before the change of the keys. After X an honest restored server has both, log and account, old: only the devices know better.
- SURVIVES and OWED[B] `test_the_server_takes_nothing_but_reads_from_a_retired_key` (96): The server takes nothing from the old keys as soon as its log knows newer ones. *Change:* Put only the account's row back by hand, not the log.
- SURVIVES and OWED[B] `test_a_retired_key_is_told_why_where_it_may_not_go` (121): It says why. *Change:* As above.
- SURVIVES and OWED[B] `test_a_retired_key_reads_nothing_written_after_the_restore` (134): The old keys read nothing that was written later. *Change:* As above.
- LOSES `test_the_rotated_device_puts_back_the_records_after_its_rotation` (160): The device with the new keys puts the log back in pieces. The route goes.
- SURVIVES `test_the_desktop_refuses_a_retired_key_the_server_calls_current` (206): The desktop takes nothing signed with a replaced key, even if the server calls that key the current one. *Change:* As above; no loss needed.
- SURVIVES `test_the_phone_holds_back_a_retired_key_the_server_calls_current` (223): The phone does not either. *Change:* As above.
- SURVIVES `test_the_browser_holds_back_a_retired_key_the_server_calls_current` (248): The page does not either, shows it, and the rest of the pull comes in. *Change:* As above.

### test_review9_team_log_restore.py (7 tests; p41a)
Its helper `_pull_confirming` is used by many other files.
- OWED[F] `test_a_restored_server_gets_the_lost_records_back` (33): What the team log lost comes back from any device that holds it. After X nothing comes back by itself.
- SURVIVES `test_a_forked_server_log_is_still_refused` (63): A log with another record in the same place is refused and nothing is written over it. *Unchanged.* A guard of X.
- SURVIVES `test_a_server_log_with_another_genesis_is_still_refused` (82): A log of another team is refused. *Unchanged.* A guard of X.
- SURVIVES `test_a_restore_the_server_refuses_stays_a_mismatch` (98): A log that went back is refused and the own one is kept. *Change:* Drop the patch of the route.
- OWED[U] `test_a_member_cannot_found_an_organisation_through_restore` (117): A member cannot found the team by sending a log. Teams without a log go.
- OWED[D] `test_a_restore_from_before_an_identity_rotation_brings_the_rotation_back` (136): After a restore from before a change of keys the new keys are the ones that count, and the person writes on.
- OWED[U] `test_restore_never_gives_a_member_keys_the_account_does_not_hold` (226): An uploaded log cannot give somebody keys he does not have. The append half: `test_r13_removal_unnamed_server` L76.

### test_review9_team_log_restore_web.py (5 tests; p41a)
- OWED[F] `test_the_browser_puts_back_what_a_restored_server_lost` (48): The page brings back what the restored server lost. After X it brings nothing back.
- OWED[F] `test_a_server_without_any_log_gets_the_whole_log_back` (56): A server without any log gets the whole log back from the page. As above.
- SURVIVES `test_a_forked_or_other_genesis_server_log_is_never_built_on` (62): A server log with another record, or of another team, is never built on. *Unchanged.* A guard of X on the page. The page sends nothing.
- OWED[A] `test_a_fork_of_this_accounts_own_records_is_followed_once_nothing_is_lost` (71): The page follows another branch once nothing it saw is missing. Its first line ("went back" is refused) lives on in L62.
- SURVIVES `test_a_refused_upload_stays_a_mismatch` (96): A log that went back is refused and stays refused. *Change:* Expect no upload at all. A guard of X.

### test_review_server_medium.py (13 tests; p41a)
- NOT TOUCHED, 13 others: Small server promises: keys made once, long lists cut, formulas in the CSV made harmless, one cleaner at a time. "410" is "provisioning code used up".<br>`test_jwt_key_race_loser_adopts_winner_key` (32), `test_pull_loads_only_payloads_that_fit` (50), `test_org_recovery_challenge_is_rate_limited` (83), `test_provisioning_token_round_trip` (100), `test_scoped_jwt_cannot_mint_provisioning_token` (124), `test_malformed_hex_is_rejected_as_validation_error` (135), `test_csv_safe_neutralizes_formulas` (160), `test_audit_csv_export_escapes_usernames` (170), `test_meta_case_alias_looks_like_unknown_user` (219), `test_verify_rejects_case_alias` (233), `test_periodic_cleanup_skips_without_maintenance_lock` (249), `test_maintenance_lock_is_held_on_a_dedicated_connection` (326), `test_share_blob_wiped_after_last_view` (348)

### test_revive_above_own_sent_version_sm18.py (1 test; p41a)
- SURVIVES `test_revived_folder_goes_above_the_version_whose_reply_was_lost` (49): A folder brought back after a lost answer goes out; no entry in it is lost. *Change:* p32 has rebuilt it without the cleaning (`test_revived_folder_goes_above_every_version_sent`): take that version, then nothing is left to do.

### test_revoked_envelope_resent_r5s5.py (2 tests; p41a)
- SURVIVES `test_server_refuses_a_revoked_members_envelope_after_its_tombstone_is_gone` (30): The server takes no key for a removed member, even when its mark is gone. *Unchanged.* The row is deleted by hand.
- LOSES `test_gc_keeps_envelope_tombstones` (62): The cleaning keeps the marks of taken-back keys. L1: nothing is cleaned any more.

### test_rollback_gate_vectors.py (4 tests; p41a)
- SURVIVES `test_each_case` (25): "Did the server go back?" gets the right answer in every case. *Change:* L1: take the cases of the cleared marks (`gc_floor_seq`, `recheck` from zero) out of the examples; the rest are guards of X.
- SURVIVES `test_the_page_gives_each_case` (30): The same on the page. *Change:* As above.
- SURVIVES `test_each_cursor_case` (52): The place from which a device asks next is right. *Change:* L1: the examples lose `gc_floor_seq`.
- SURVIVES `test_the_page_gives_each_cursor_case` (57): The same on the page. *Change:* As above.

### test_rotation_reply_lost_then_log_lost_sm19.py (1 test; p41a)
- OWED[D] `test_the_admin_puts_back_a_lost_log_after_its_rotation_reply_was_lost` (32): The answer to a change of keys was lost and then the server too: the admin still gets in and the newest keys count.

### test_s1_upgrade.py (10 tests; p41a)
An old database is brought up to date. Neither X nor L1 takes the promise away; L1 only drops a column. The four "old database" tests lose their subject later, with the package that refuses databases of the trial time (clean-start, 2.5); the engine's tests then move to one made-up step.
- SURVIVES `test_the_database_of_every_public_sezam_is_upgraded_and_keeps_its_data` (71): The database of every published Sezam is brought up to date and keeps its data. *Change:* Take `gc_floor_seq` out of `_old`, or let the step drop it.
- SURVIVES `test_the_backup_comes_before_the_first_step_and_only_for_an_upgrade` (99): A backup is made before the first step. *Change:* As above.
- SURVIVES `test_no_step_runs_without_a_good_backup` (116): No step runs without a good backup. *Change:* As above.
- SURVIVES `test_a_server_killed_anywhere_in_a_step_finishes_it_at_its_next_start` (130): A server killed in the middle finishes at the next start. *Change:* As above.
- SURVIVES `test_an_old_database_that_lost_a_table_is_refused_before_anything_changes` (171): An old database that lost a table is refused before anything changes. *Change:* As above.
- SURVIVES `test_a_database_that_lost_its_number_is_not_taken_for_a_new_one` (180): A database that lost its number is not taken for a new one. *Change:* As above.
- SURVIVES `test_a_creation_an_older_server_did_not_finish_is_finished` (192): A creation that was not finished is finished. *Change:* As above.
- NOT TOUCHED, 3 others: A newer database is refused; steps run in order; tables and steps agree.<br>`test_a_database_of_a_newer_sezam_is_refused_and_not_touched` (89), `test_the_steps_run_in_order_and_only_the_missing_ones` (149), `test_what_today_s_tables_have_and_a_step_adds_is_said_once_each` (203)

### test_s1_upgrade_mariadb.py (7 tests; p41a)
- SURVIVES `test_an_upgraded_database_is_word_for_word_a_new_one` (86): The same on a real MariaDB: word for word like a new one. *Change:* Take `gc_floor_seq` out of `_made_by`.
- SURVIVES `test_a_server_killed_after_any_statement_finishes_at_its_next_start` (103): Killed after any statement it finishes at the next start. *Change:* As above.
- SURVIVES `test_workers_starting_at_once_back_up_and_upgrade_once` (138): Several servers starting at once upgrade once. *Change:* As above.
- NOT TOUCHED, 4 others: A database that comes back with less in it is not served; no false alarm; nothing is stored on a cut log.<br>`test_a_database_of_a_newer_sezam_is_refused` (159), `test_what_mariadb_comes_back_without_is_not_served` (206), `test_a_look_in_the_middle_of_pushes_and_appends_is_no_false_alarm` (226), `test_a_push_onto_a_log_cut_by_hand_stores_nothing` (255)

### test_s1_whole_database.py (17 tests; p41a)
- SURVIVES `test_records_put_back_onto_a_cut_log_are_not_the_new_truth` (225): Records put back onto a cut log are not the new truth. *Change:* Use the ordinary append in place of the route.
- OWED[J] `test_what_a_device_puts_back_after_a_whole_restore_moves_the_recorded_end` (290): After a whole restore the server's note of where the log ends moves with what comes next. The route goes; a start must move the note too, or the server refuses itself at the next start.
- LOSES `test_what_the_cleanup_deleted_is_no_loss` (327): What the cleaning deleted is no loss. L1: nothing is cleaned. The check in `whole.py` becomes stricter; take the floor out there.
- NOT TOUCHED, 14 others: A database that lost something is not served, and says how to restore the backup. L246 (a log an older Sezam went on with) goes later with the old databases.<br>`test_a_database_that_lost_something_is_not_served` (142), `test_a_reconnect_looks_before_it_serves` (160), `test_a_record_lost_in_the_middle_is_found_by_a_worker_that_knows_the_log` (172), `test_a_reconnect_to_a_whole_database_serves_on` (183), `test_a_reconnect_to_another_database_waits_for_a_new_start` (194), `test_a_log_cut_under_a_running_server_is_found_at_the_next_push` (207), `test_a_table_dropped_under_a_running_server_is_found_by_the_request_that_needs_it` (238), `test_a_log_an_older_sezam_went_on_with_is_taken` (247), `test_every_change_of_the_team_moves_the_recorded_end` (262), `test_a_log_and_no_account_at_all_is_refused` (309), `test_a_member_the_log_names_without_an_account_is_no_loss` (319), `test_a_refusing_worker_stays_and_says_so` (367), `test_a_serving_worker_runs_its_tasks` (384), `test_every_api_route_asks_first_whether_the_database_is_whole` (392)

### test_s2_login_records_mariadb.py (5 tests; p41a)
- SURVIVES and OWED[D] `test_a_new_device_opens_the_vault_with_the_new_password_after_a_restore` (154): After a restore the newest password opens the vault, the old one does not, and the devices go on. *Change:* It imports `log_put_back.full_resync_refusal`: take it from where the function moves, or drop the line. In the case `rekeyed` the team log is older too: after X the laptop cannot sync any more, so keep there only "new device yes, thief no" until 4.4.
- NOT TOUCHED, 4 others: The way out the restore prints works; killed at any place there is one password with all its keys.<br>`test_the_way_out_for_one_as_the_restore_prints_it` (226), `test_killed_after_any_statement_an_account_has_one_password_and_all_its_keys` (317), `test_a_line_is_of_one_password_when_somebody_changes_it_meanwhile` (380), `test_a_password_changed_while_the_file_is_looked_at_stays` (401)

### test_same_version_after_gc_sm20.py (1 test; p41a)
- SURVIVES `test_rename_on_an_old_copy_conflicts_with_the_collected_delete` (29): Two different texts never stand under one number. *Change:* L1: leave the mark in place: the rename meets the delete as an ordinary conflict.

### test_server_spec.py (154 tests; p41a)
154 tests of the server's rules. The words appear in the double of the database (`MockCursor`, `MockDatabase`: take `collected_objects` and `gc_floor_seq` out, L1) and in nine tests. "410" in L1892, L1925, L1992, L2011 is "invitation or code used up" and stays.
- SURVIVES `test_rotate_keys_is_disabled` (2129): The old way of changing the keys is switched off and changes nothing. *Unchanged.* Goes later with the route `rotate-keys` (clean-start, list H).
- LOSES `test_pull_below_gc_floor_returns_410` (3344): A device that asks below the cleaned part is told so. L1: there is no cleaned part.
- SURVIVES `test_explicit_full_resync_bypasses_gc_floor_and_returns_snapshot` (3359): A full download returns everything the account may see. *Change:* L1: drop the line that sets the floor. A guard: with X and 4.3 every loss ends in this call.
- NOT TOUCHED, 151 others: Sign-in, accounts, pushes, shares and headers behave as the specification says.

### test_signed_messages_vectors.py (13 tests; p41a)
- LOSES `test_reseed_message` (67): Desktop and server build the same bytes for "set the server up again". The message goes; the start gets its own examples in 4.4.
- NOT TOUCHED, 12 others: All programs sign the same bytes.<br>`test_login_message` (28), `test_a_malformed_challenge_is_no_login` (36), `test_key_rotation_message` (48), `test_a_key_rotation_the_message_cannot_hold_is_refused` (55), `test_org_recovery_rewrap_message` (77), `test_a_rewrap_the_message_cannot_hold_is_refused` (87), `test_ai_policy_message` (97), `test_an_ai_policy_the_message_cannot_hold_is_refused` (103), `test_ai_anchor_message` (112), `test_an_ai_anchor_the_message_cannot_hold_is_refused` (119), `test_a_team_log_record_is_signed_over_the_cores_message` (127), `test_the_web_builds_every_message_through_the_core` (134)

### test_sync_conformance.py (1 test; p41a)
One function that plays 19 stories on desktop, page and phone. Sixteen stories stay as they are.
- SURVIVES `test_sync_conformance` (666): The same story ends the same on the desktop, the page and the phone, and on a new device. *Change:* Three stories change. `gc_collected_tombstone`: drop the step `gc`, keep the story (L1). `server_restored_from_backup` and `own_write_only_the_client_had` restore a backup with the SAME team log, so they work after X until 4.3 replaces "accept the restore" with "download again".

### test_sync_core_web.py (5 tests; p41a)
- SURVIVES `test_the_web_and_desktop_bindings_answer_alike` (116): The page and the desktop get the same answer from the core. *Change:* L1: take `gc_floor_seq` out of the examples.
- SURVIVES `test_the_send_side_after_a_rekey` (133): After a new folder key a waiting text goes out under the newest key or waits. *Change:* L1: drop `gc_floor_seq=0` from one call.
- NOT TOUCHED, 3 others: The page carries the core built from today's sources.<br>`test_the_built_file_is_from_the_current_core_sources` (93), `test_the_digest_covers_every_rust_file_of_the_core` (99), `test_the_page_pins_the_core_before_the_app` (107)

### test_sync_s1_version_identity.py (2 tests; p41a)
- SURVIVES `test_same_number_other_content_is_a_conflict` (51): A change made on another text under the same number is a conflict. *Unchanged.*
- SURVIVES `test_a_collected_tombstone_keeps_its_version` (69): A deleted item keeps its number, so no other text ever gets it. *Change:* L1: the mark stays, so leave the cleaning out; the same three writes are refused, the last one is taken.

### test_sync_state_machine.py (94 tests; p41a)
The random test and the 92 stories written with its steps. The steps themselves (`server_restore`, `gc_tombstones`, `operator_loses_...`, `user_forgets_the_pin`, `member_forges_a_restore...`) are another reader's part; here only the test functions. Six name the words, twenty more use a step that goes. A story with a backup keeps working after X only when the backup has the SAME team log. In 3.1b the end of L6573 is different (the change goes through at once), in 3.2 the end of L7348.
- SURVIVES `test_sync_state_machine_full_resync_lies` (6484): A server that sends old keys during a full download harms no key a device has. *Change:* L1: the case `gone` (410) goes, `check_token` stays.
- SURVIVES `test_sync_state_machine_from_zero_list_leaves_out_held_objects` (6505): A list that leaves items out deletes nothing on the device. *Change:* L1: no 410 any more: let a full download or a new list leave them out; the case `gc` goes. A guard named in the plan.
- SURVIVES `test_sync_state_machine_full_resync_lies_about_a_new_key` (6545): The same for a key the device never had. *Change:* L1: the case `gone` goes.
- SURVIVES `test_sync_state_machine_gc_floor_lie_over_a_tombstone` (6595): An item deleted here does not come back because the server shows an older copy. *Change:* L1: the lie "I cleaned up" goes; show the older copy without it.
- OWED[D] `test_sync_state_machine_restore_loses_a_password_change_and_the_rotation_on_it` (6782): The restored server lost a new password and new keys made on it: the admin's devices work again.
- OWED[D] `test_sync_state_machine_takeover_after_a_lost_rotation_went_out_again` (6817): The same, and meanwhile another device changed the password.
- SURVIVES `test_sync_state_machine_server_lies_in_a_field` (6878): A lie in any single field of an answer does no lasting harm. *Unchanged.* The register of fields gets shorter by itself.
- SURVIVES `test_sync_state_machine_ai_kill_switch_under_any_condition` (6971): "AI off" stays off through a password change, a full download and a restored server. *Change:* The restore here also loses a password change, which X no longer sends again: take the backup after the change.
- OWED[A][X] `test_sync_state_machine_restore_loses_another_accounts_rotation` (7009): The restored server lost the admin's new keys: a member's computer goes on.
- OWED[G][J] `test_sync_state_machine_restore_takes_back_a_member_rekey` (7080): The restored server lost a new folder key: a member's computer goes on.
- OWED[G] `test_sync_state_machine_restore_brings_back_a_revoked_envelope` (7106): Somebody removed gets no key back through a restore.
- SURVIVES `test_sync_state_machine_folder_back_on_the_key_of_a_withdrawn_grant` (7501): A folder brought back is not readable for somebody removed meanwhile. *Change:* L1: without the cleaning the rename is a conflict; choose "mine".
- SURVIVES `test_sync_state_machine_pulled_version_the_restore_lost` (7754): A restored server lost two moves; another device's later change is not overwritten without a question. *Unchanged.* Same team log: works after X. 4.3 replaces the full resync.
- SURVIVES `test_sync_state_machine_second_admin` (7812): Random steps with a second admin leave every device with the same vault and lose nothing. *Change:* The steps of X and L1 go; the rest stays.
- SURVIVES `test_sync_state_machine_web_retry_of_a_lost_tombstone_after_a_rekey` (7983): A restore brings a deleted folder back; the page's queue does not get stuck on it. *Unchanged.* Same team log.
- SURVIVES and OWED[D] `test_sync_state_machine_team_device_joins_while_the_pinned_log_is_lost` (8070): A computer that signs in while the team log is missing puts nothing of its own on the server. *Change:* Let the server hide its log and show it again; the loss itself is owed.
- OWED[D][T] `test_sync_state_machine_team_admin_resends_a_rotation_the_server_lost` (8124): The admin's new keys, lost by a restore, count again.
- OWED[D][B] `test_sync_state_machine_team_restore_from_before_two_rotations` (8153): A backup from before two key changes: every device ends with the newest keys.
- OWED[D] `test_sync_state_machine_team_founder_takes_over_a_rotation_made_without_the_log` (8190): New keys made on a server without a log: the founder's other device goes on. An honest server without a log does not serve any more.
- SURVIVES and OWED[D] `test_sync_state_machine_team_founder_takes_over_a_rotation_after_its_own_failed` (8257): Two devices asked for new keys, one failed, one lost its answer: both go on. *Change:* Leave the lost log out.
- SURVIVES `test_sync_state_machine_team_log_under_attack` (8460): No forgery a member can sign and no lie about the log gets through. *Change:* Leave out: the path `restore`, "forget the pin", the lost log. A guard of X.
- SURVIVES `test_sync_state_machine_team_log_handover_sends_a_delete_that_ages_out` (8546): An entry edited and deleted here, edited elsewhere, ends in one answer. *Change:* L1: leave the cleaning out.
- SURVIVES and OWED[D] `test_sync_state_machine_team_log_lost_while_a_device_only_pins_it` (8573): A device that only knows the team's mark refuses a missing log and works again when it is there. *Change:* Let the server hide its log.
- SURVIVES `test_sync_state_machine_team_log_key_comes_back_after_the_folder` (8602): What came before the log could judge it is judged again when the log arrives. *Change:* Hide the end of the log from B only. A guard: without this an item stays invisible for ever.
- SURVIVES `test_sync_state_machine_member_envelope_comes_back_with_its_key` (8638): The same for a member's folder key. *Change:* As above.
- OWED[S] `test_sync_state_machine_the_admin_puts_back_a_handover_and_removal_the_server_lost` (8677): The restored server lost the hand-over: the new admin is admin again.
- SURVIVES and OWED[D] `test_sync_state_machine_team_grant_not_sent_before_the_keys_are_taken_over` (8719): A right given while the admin's keys were changing is not lost. *Change:* Leave the restore out.
- OWED[J] `test_sync_state_machine_team_rekey_waits_for_the_key_a_restore_lost` (8753): Two devices changed one folder key, a restore lost one: the folder takes writes.
- OWED[U] `test_sync_state_machine_team_log_stolen_key_the_member_copy_names` (8786): A stolen admin key puts no made-up history on the server. A test of the test: goes with its step.
- OWED[G][X] `test_sync_state_machine_team_log_lost_grant_to_a_removed_member` (8811): A right given and lost, and the person removed: nothing hangs, he reads nothing.
- OWED[M][I][K] `test_sync_state_machine_team_log_server_lost_and_reseeded` (8844): The server is empty: one device fills it, nothing anybody had is lost, the members come back. 4.6b.
- SURVIVES `test_sync_state_machine_team_log` (9007): Random steps with a team keep all promises. *Change:* The steps of X and L1 go.
- SURVIVES `test_sync_state_machine_saved_program` (9025): Every old counterexample still passes. *Change:* By the plan's own count 104 of 135 programs use a step of X, 117 with L1. Those of an ordinary story are recorded again without the step.
- OWED[D] `test_sync_state_machine_reseed_by_a_device_behind_a_rotation` (9108): The server is filled by a device with the old keys: the newest keys win.
- OWED[X] `test_a_member_pull_holds_back_only_what_a_retired_key_signed` (9165): Until then a member's computer holds back only what the old key signed.
- SURVIVES `test_sync_state_machine_saved_counterexample` (9273): Every old random counterexample still passes. *Change:* The seeds depend on the list of steps: after each step that goes they show nothing. Record the few important ones as stories.
- OWED[J] `test_sync_state_machine_phone_reads_through_own_archive` (9297): The phone opens a folder whose newest key the server lost. A seed; write it as a story.
- SURVIVES `test_sync_state_machine_phone_keeps_the_web_change` (9319): A change made on the page is not lost when the phone is there too. *Change:* A seed (as L9272): record again.
- OWED[D][T] `test_sync_state_machine_phone_org_recovery_push_after_the_log_is_lost` (9341): The account was recovered with printed shares, the answer was lost, then the server too. A seed; write it as a story.
- NOT TOUCHED, 55 others: Any mix of edits, deletes, moves, removals, new keys, lost answers and lies of the server ends the same on all devices and loses nothing.

### test_team_log_desktop.py (12 tests; p41a)
- LOSES `test_a_log_rolled_back_by_the_server_is_never_followed_back` (277): A device puts a shortened log back and never goes back itself. After X the pull is refused and nothing is sent; that guard already stands in L117/L127 of `test_team_log_web_pull.py` for the page. Write the same six lines for the desktop here instead of deleting: "a log rolled back by the server is refused, nothing goes out".
- SURVIVES and OWED[A] `test_a_forked_log_is_refused_while_a_record_seen_here_is_missing` (290): A log that branches off is refused while a change seen here is missing. *Change:* Keep the first half (a guard of X); the words of the error change. The second half (the admin made the change again, so follow) goes.
- LOSES `test_a_server_without_the_log_gets_it_back` (318): A server without the log gets it back from any device. After X it is refused ("is gone").
- NOT TOUCHED, 9 others: Invitation and device link carry the team's mark; a lying server is refused; a member follows the log once the founder is confirmed.<br>`test_invitation_exports_only_locally_trusted_genesis` (70), `test_provisioning_exports_only_locally_trusted_genesis` (94), `test_cli_provisioning_link_carries_trusted_anchor` (121), `test_external_genesis_anchor_survives_restart_and_rejects_server_lies` (142), `test_expected_but_not_downloaded_log_cannot_authorize_writes` (185), `test_malformed_genesis_anchor_never_opens_vault` (221), `test_desktop_invitation_dialog_copies_anchor_fragment` (232), `test_member_follows_the_log_and_trusts_it_once_the_founder_is_confirmed` (251), `test_records_this_device_would_refuse_are_never_sent` (331)

### test_team_log_fork_follow_vectors.py (5 tests; p41a)
The examples of the rules for following a branch (file `team_log_fork_follow.json`, its builder, the phone's twin test `team_log_fork_follow_vectors_test.dart`). All of it goes with `fork.rs` and `fork_follow.rs`. What a device asks before it accepts a start gets its own examples in 4.5.
- LOSES `test_the_builder_still_gives_the_file` (45): The builder gives the same file.
- OWED[A][C] `test_each_case` (50): Every way two branches can meet has one answer on all programs. Read the list of cases when the examples of 4.5 are written: each case where a member lost something is one row there.
- LOSES `test_the_desktop_has_no_rules_of_its_own` (54): The desktop has no rules of its own. The same check is worth having for the acceptance in 4.5.
- OWED[A][C] `test_the_page_gives_each_case` (64): The page gives the same answer. As L49.
- LOSES `test_the_page_has_no_rules_of_its_own` (82): The page has no rules of its own. As L54.

### test_team_log_phone.py (7 tests; p41a)
- SURVIVES `test_phone_team_key_receipt_requires_confirmed_authority` (32): The phone takes a folder key only from an admin it has confirmed. *Change:* One of 19 cases imports `_pull_confirming` from `test_review9_team_log_restore.py`: move the helper.
- NOT TOUCHED, 6 others: The phone keeps what waits, survives lost answers and restarts while it joins, and refuses what the log gives nobody.<br>`test_phone_founder_confirmation_ui_restart` (129), `test_phone_unconfirmed_team_writes_preserve_queue` (156), `test_qr_anchor_survives_join_failure_retry_and_restart` (189), `test_invitation_anchor_survives_approval_pull_and_restart` (238), `test_phone_refuses_validly_signed_envelope_outside_log_access` (301), `test_phone_refuses_what_the_log_refuses_and_writes_the_current_generation` (329)

### test_team_log_web_pull.py (23 tests; p41a)
The list FUNCTIONS names seven functions X deletes (`webTeamLogPutBack`, `followWebTeamLogFork`, `webForkFollowServer`, `webSettledThere`, `restoreWebTeamLog`, `remakeWebLostTeamChanges`, `webRekeysTheServerLost`): shorten it, then all tests that stay load again.
- SURVIVES `test_a_log_forked_at_the_pinned_record_is_refused_after_a_reload` (117): A log that differs from the one this browser saw is refused, also after a reload. *Change:* Only the list. A guard of X.
- SURVIVES `test_a_shorter_log_than_the_pinned_one_is_refused` (127): A shorter log is refused. *Change:* Only the list. A guard of X.
- LOSES `test_a_reloaded_page_puts_back_from_its_kept_copy` (160): A reloaded page puts back from its kept copy.
- OWED[D] `test_a_reloaded_page_puts_back_nothing_of_its_own_rotation_to_keys_it_does_not_hold` (185): A page puts back nothing of a key change whose keys it does not hold. The rule behind it ("never bring back keys that lock the account out") is owed by the start.
- LOSES `test_a_page_puts_back_its_own_rotation_to_keys_it_holds` (205): A page puts back its own key change.
- OWED[D] `test_an_open_page_puts_back_nothing_of_its_own_rotation_to_keys_it_does_not_hold` (220): The same for an open page. As L185.
- LOSES `test_a_rotation_the_server_still_has_does_not_stop_the_put_back` (238): A key change the server still has does not stop the putting back.
- LOSES `test_a_kept_copy_that_no_longer_replays_leaves_the_pin_alone` (254): A damaged kept copy is not used. The kept copy goes.
- LOSES `test_a_kept_copy_that_does_not_hold_the_pin_is_not_used` (271): A kept copy of another log is not used. As above.
- SURVIVES `test_a_server_without_the_log_this_browser_saw_is_refused` (282): A server without the log this browser saw is refused. *Change:* Only the list. A guard of X.
- SURVIVES, 13 others: The log alone decides who reads and writes in a team folder; a forged record, two admins or a false head is refused. *Change:* Only the list.<br>`test_invitation_anchor_rejects_missing_or_other_genesis_before_fetch` (71), `test_a_fresh_browser_replays_the_whole_log_in_pages` (88), `test_records_after_the_pulls_head_wait_for_the_next_pull` (100), `test_a_head_the_served_records_do_not_reach_is_refused` (296), `test_a_forged_record_does_not_replay` (305), `test_a_head_with_two_admins_is_refused_but_a_handover_is_followed` (316), `test_the_log_decides_who_writes_in_a_team_folder` (350), `test_an_old_or_unknown_key_is_not_the_folders_key` (366), `test_a_refused_removal_or_move_out_keeps_what_was_shown` (383), `test_without_a_log_another_accounts_write_is_held_back` (405), `test_the_browser_does_not_send_what_the_log_refuses` (431), `test_a_folder_waiting_for_a_re_key_is_not_sealed_to` (452), `test_the_folders_key_is_the_logs_current_generation` (459)

### test_team_log_web_rekey.py (25 tests; p41a)
The list FUNCTIONS names functions X deletes (`webTeamLogPutBack`, `followWebTeamLogFork`, `webForkFollowServer`, `webSettledThere`, `restoreWebTeamLog`, `webLostSuccessors`, `webRemovedAndBack`): shorten it. 3.2's page has its own version of this file; the list differs there. The re-key itself goes to the core in 3.3c.
- SURVIVES `test_complete_web_login_uses_persisted_anchor_and_retries_after_server_lie` (441): A page that was lied to once signs in, shows no team item, and works again with the honest server. *Unchanged.* It names no deleted function itself (it runs the whole page); the storing step uses the list.
- SURVIVES and OWED[G] `test_a_member_already_removed_in_the_log_is_not_removed_again` (830): A member the log has already removed is not removed a second time. *Change:* The rows `revoked` and `None` stay; the row `active` ("let in again in a part the log lost") goes with `lost_rekey_record`. After a start: newest news wins.
- SURVIVES, 23 others: A removal or a new key goes to exactly the people the log names; the founder is confirmed by hand; nothing is written before that. *Change:* Only the list.<br>`test_web_onboarding_saves_invitation_anchor_before_approval` (120), `test_web_invitation_anchor_survives_reload_and_password_change_without_trusting_observed_pin` (169), `test_web_founder_confirmation_failures_preserve_trust_and_allow_retry` (201), `test_web_founder_confirmation_ui_reads_secret_and_survives_restart` (270), `test_web_anchor_session_change_cannot_publish_confirmation` (320), `test_web_expected_but_missing_log_blocks_invitation_and_queue` (340), `test_web_unconfirmed_log_cannot_authorize_queued_writes` (361), `test_web_unconfirmed_log_does_not_block_personal_or_legacy_writes` (396), `test_web_anchor_corruption_missing_key_and_cross_account_copy_fail_closed` (410), `test_complete_web_unconfirmed_member_write_refused_then_anchored_retry` (504), `test_web_team_key_receipt_requires_confirmed_authority` (587), `test_web_invitation_genesis_parser_rejects_malformed_and_duplicate_pins` (685), `test_web_invitation_uses_verified_local_genesis_not_server_response` (697), `test_web_invitation_refuses_unconfirmed_log_before_issuing_token` (721), `test_readding_our_public_keys_does_not_make_an_attacker_genesis_trusted` (738), `test_a_team_folder_is_re_keyed_to_the_logs_recipients_only` (752), `test_the_rekey_does_not_sign_a_members_folder_below_the_root_again` (790), `test_the_admin_with_access_of_its_own_seals_the_new_key_to_itself_too` (804), `test_a_member_without_team_folders_is_only_removed_from_the_log` (819), `test_a_member_with_an_envelope_from_before_the_log_loses_the_current_key` (853), `test_rotated_founder_can_remove_and_rekey_from_the_web` (878), `test_only_the_founder_with_its_current_keys_removes_members_from_the_web` (890), `test_the_records_go_with_the_objects_or_alone` (895)

### test_tombstone_after_gc_sm21.py (1 test; p41a)
*Other trees:* p32 renames twice, because a delete now carries the name the server had. Take that version.
- SURVIVES `test_tombstone_sent_after_gc_replaces_the_collected_one` (31): Two devices delete the same item differently; nobody is accused of a forgery. *Change:* L1: leave the mark in place: the phone's delete is an ordinary conflict of two deletes.

### test_tombstone_gc_orphans_r5k1.py (2 tests; p41a)
- SURVIVES `test_server_refuses_a_live_entry_below_a_deleted_folder` (31): The server takes no item below a deleted folder; the item is not lost. *Unchanged.*
- SURVIVES `test_new_device_and_full_resync_reattach_an_orphan` (54): An item whose folder is missing on the server still shows on a new device, in the root. *Change:* L1: leave the two floor lines out; the folder is simply missing. A guard against "FOREIGN KEY failed" locking a new device out.

### test_username_trim_review_n3.py (10 tests; p41a)
- LOSES `test_reseed_signs_the_trimmed_name` (188): The device that sets the server up again signs the trimmed name. Its route goes. The start names people by their account number (p44); see 4.5b for a name typed with a space.
- NOT TOUCHED, 9 others: A space before or after the name never makes a second account and never locks anybody out. L149 and L161 go later with the old databases.<br>`test_padded_name_registers_the_trimmed_account_once` (59), `test_bootstrap_rejects_a_blank_name` (72), `test_padded_name_logs_in_to_the_existing_account` (79), `test_recover_with_a_padded_name_reaches_the_account` (98), `test_existing_untrimmed_accounts_are_renamed_unless_taken` (149), `test_schema_migration_runs_the_rename` (161), `test_cli_username_prompt_strips_and_refuses_blank` (170), `test_desktop_sends_the_trimmed_name_of_an_older_vault` (178), `test_web_login_uses_the_trimmed_name` (202)

### test_web_gc_checkpoint_r5v4.py (3 tests; p41a)
- SURVIVES `test_a_pull_missing_only_collected_tombstones_passes_the_checkpoint` (84): The page tells "nothing changed" from "the server went back" and "an item is hidden". *Change:* L1: the two cases with cleared marks go; hidden, changed, back and same stay. A guard of X.
- SURVIVES `test_the_checkpoint_keeps_the_live_hash_and_the_pull_uses_the_server_floor` (94): The page keeps its place in the list. *Change:* L1: only the line about `gcFloor` goes.
- LOSES `test_pull_reports_the_gc_floor` (103): The server tells how far it cleaned. L1: it cleans nothing.

---

## 2. What a builder of X and L1 must know

### 2.1 Move these helpers before a file is deleted
These files go whole, but tests that live on import from them. Deleting first turns living tests red by import, not by a fault.

| helper | stands in | needed by living tests in |
|---|---|---|
| `_grant`, `_key`, `_reads`, `_pw`, `_revoke`, `_on_server`, `_team`, `_yes`, `_restored`, `_resync`, `_restore`, `_everybody_ends_synced`, `_second_changes_the_team` | `test_r13_restore_requeued_rekey` | 13 files: `test_r13_archives_of_a_former_admin`, `..._archives_sent_again`, `..._i9_...`, `..._i12_...`, `..._i13_...`, `..._i21_...`, `..._i22_...`, `..._i23_...`, `..._phone_own_writes_rekey`, `..._phone_unsent_delete_rekey`, `..._restore_lost_key`, `..._restore_meets_edit_vs_move`, `..._restore_page` |
| `_levels` | `test_r13_restore_meets_grant_key` | `test_r13_archives_of_a_former_admin`, `test_r13_archives_sent_again` |
| `_revoke_fails` | `test_r13_rekey_without_absent_members` | `test_r13_i12_...`, `test_r13_restore_lost_key` |
| `_lost_rotated_device`, `_confirming`, `_fingerprint` | `test_review10_readmit` | `test_r13_sign_in_waits_for_a_rotation`, `test_review11_readmit_hand_over` |
| `_run`, `_forget_run` | `test_review13_forget_pin_web` (section 3) | `test_review14_forget_pin_login_web`, `test_r13_restore_page` |
| `_change_password` | `test_r13_token_from_before_the_account` | `test_s2_login_records_mariadb` |
| `_restore_the_saved_copy` | `test_restore_resends_lost_keys` | `test_r13_archives_of_a_former_admin` |
| `Story`, `ADMINS`, `_pw`, `_yes` | `test_r13_i10_...` (first half) | `test_r13_i13_...` |

These files live on, but the helper itself uses code that goes, so its callers need another one: `_pull_confirming` (`test_review9_team_log_restore`, 8 files), `_lose_the_log` and `_join` (`test_r13_rotation_meets_a_key_the_log_lost`, 11 and 12 files), `_carol_is_back` (`test_r13_rekey_net`), `log_back` (`test_r13_phone_sign_in_waits_for_the_log`), the lists `FUNCTIONS` in `test_team_log_web_pull` and `test_team_log_web_rekey` (they name functions of the page that go, and every test of the file fails to load until the list is shorter).

### 2.2 Living behaviour that looks like recovery
1. **A text can fall out of the vault after X without any loss.** `keep_of_a_writer_out` (`V/resync_went_back.py:85`, called at `V/sync_resync.py:858` in p32) and the page's `webHeldOfWritersOut` (`P:9872`, called at `P:4277`) are written for a restored server, but they do not ask whether anything was lost. The story: Anna removes Carol on her second computer. Carol saves an item in the moment between that computer's last look at the server and the removal, and Anna's laptop still gets it. The server's copy stays under the old key and every device refuses it. **I ran this once in p41a** (`/tmp/claude-0/s/307991339862/scratchpad/x2probe/test_x2_writer_out.py`, desktops only): with the function the item reaches everybody; without it, and with a full resync as the laptop's *first* step after the removal, the item is gone on every device. When an ordinary sync comes first, the laptop seals it again itself and nothing is lost. It should still be in the copy the full resync saves (read, not run); for the page I only read the code. Keep the function until 4.2b or 4.3, or take the probe as a guard before X. Tests: `test_r13_restore_lost_key` (595), `test_r13_restore_page` (331).
2. **`rekeyWebOverLostKeys`** (`P:11559`) also finishes new folder keys that wait after an ordinary removal or lowering. It must stay until 3.3c. Test: `test_r13_restore_page` (255).
3. **What came before the log could judge it is judged again when the log arrives.** The tests of this use a lost log, but a slow or lying server does the same, and without the rule an item or a folder key stays invisible for ever. Keep them with a server that hides the end of its log: `test_sync_state_machine` (8602, 8638), `test_r13_refused_envelope_waits_for_the_log` (75, 120).
4. **Callers in code that lives:** `V/key_change.py:45` and `V/sync_own_keys.py:19` use `lost_rekey_record.removed_and_back`; `V/sync_collect.py:12` uses `lost_log_key`; `V/sync_apply.py:597, 631, 633` use `unnamed_removal`; `sezam pull --full-resync` (`src/sezam/cli.py:3208`) and `V/sync_resync.py:636` ask `log_put_back.full_resync_refusal`. The last one becomes a plain `full_resync_blocker()`.
5. **`V/rekey_absent_accounts.py`** (44 lines) is reached only when the server lacks an account the log names, so only after a loss. It is not in X's list of files.
6. **The server's own check at start-up** (`server/app/whole.py:116`) reads `gc_floor_seq` and the noted end of the log. L1 must take the first out in the same commit. In 4.4 a start must move the second, or the server refuses itself at its next restart (`test_s1_whole_database` 289, 326).
7. **Sentences that become false with X.** The phone tells a person who cannot sign in: "staci, ak na svojom desktope spusti sezam pull" (it is enough if the admin runs it on his desktop; `mobile/lib/services/team_log_client.dart:489`). After X nothing puts a log back. Also every text that names `sezam server reseed`, `sezam server rejoin`, `team-log forget-pin` (`V/sync_common.py:48-50, 342`, `V/pending_states.py:856`, `src/sezam/cli_team_log.py:165, 199`, page `i18n.js:451`).

### 2.3 Where today's designs do not keep an owed promise yet
1. **An admin can be locked out.** Anna prints recovery shares *after* the backup, forgets her password and has no computer left. Today the shares open her account, because their sealed part (`org.recovery.wrap`) stands in the log and any member's device brings the log back (`server/app/routers/recovery.py:336`; test `test_review10_single_admin` 133). p44 section 7 lets only a blob in the server's own table count, and a server put back to before the printing has none. The information file and Boris' log still have the sealed part, but nothing in p44 reads it from there. Reading it while the server waits would give a thief nothing: the shares only *read*, and the start still needs Peter's code. Read, not run. Story V.
2. **The record of events.** p44 says that no event is taken while the server waits. It does not say what a start does with the old lines, whose signers may have replaced keys or be out. Three tests hold today that such lines stop no sign-in. Story Z.
3. **A right that was *given* after the backup and stands only in another device's log.** p44 1.4 puts *removals* and *lowered* rights from other logs in front of the start, and 5.4 asks only about people who have *more* than my log knows. Nobody tells Anna that Dave had a right he no longer has. Nothing leaks, but Dave's folder is gone without a word. Story F.
4. **The trash.** p43 and p44 do not name it. p33 1.3 says that it goes along with a new folder key; the start should say the same in one line. Stories J and N.
5. **p44 10.1 is out of date where X comes first:** it lists `test_r13_restore_*` and `test_review9_team_log_restore*` as "must stay unchanged and green", and `WAIT_AFTER_LOSS = False` (2.9) exists only because the old recovery still had to work.

### 2.4 What X opens for a while, and two questions
- **Old keys are good again on a server put back honestly.** Between X and 4.4 a server restored to before a change of keys takes the old, perhaps stolen, keys as today's. Only the devices refuse them (`test_review9_retired_key_after_restore`). Nothing is released in that time.
- **A hand-over the server refused but kept** can be shown later on top of the log, and every device follows it: Boris becomes the admin. `team_log_withdrawn` guards today against half of this. A known limit of p33 (section 11). Look at `test_r16_fork_following` (593) once more in 3.4. *Question: is the limit acceptable until 3.4?* Recommended: yes, because it needs a lying server and nobody uses Sezam yet.
- **A backup with the same team log** is the only restored server on which "download again" still works after X. All tests of a restored server that survive must use one until 4.3. *Question: does the random test keep a step "the server goes back to a backup with the same team log"?* Recommended: yes. Without it 30 surviving tests of section 3 lose their random counterpart (e).

### 2.5 Tests that are in no list
`test_review10_gc_clock_workers.py` (5 tests) and `test_review10_gc_keeps_trashed_write_acl.py` (1 test) stand in p31s, p32, p32ph and p32pg, but not in p41a: L1's first step has deleted them. Do not take them back when these trees are joined.

---


## 3. Files the words of the task do not catch

586 files of this half exist; 108 name a word of the task. In the other files I searched for everything that puts a server back or imports a helper from a file above, and read the 54 that came out. 12 of them go whole. Most of the rest put back a backup with the *same* team log, and that still works after X: they are guards. The columns of section 4 count them apart.


### test_r13_phone_follow_server_after_restore.py (2 tests; p41a)
- OWED[S][A] `test_the_phone_names_the_way_out` (56): The phone names the way out when the server lost something it saw.
- OWED[S][A] `test_the_phone_follows_once_its_user_gives_the_lost_records_up` (60): It follows once its user has given the lost change up.

### test_r13_phone_member_drops_refused_change.py (5 tests; p41a)
- NOT TOUCHED, 5 others: A member can drop a change the team does not take, and her phone is in step again. No loss in them.<br>`test_use_server_drops_the_change_and_ends_synced` (78), `test_the_full_resync_keeps_no_refused_change_queued` (99), `test_a_member_demoted_while_her_change_waits_drops_it` (115), `test_use_server_of_the_change_first_drops_the_folder_put_back_too` (144), `test_a_change_with_no_copy_held` (177)

### test_r13_phone_member_shared_folder.py (17 tests; p41a)
Five tests put the server back to a backup with the same team log (L300, L526, L552, L598, L622), so they work after X until 4.3 (e).
- NOT TOUCHED, 17 others: A member's phone and laptop have one private root, also after a restore, and write in a folder shared with her.<br>`test_a_members_phone_writes_in_a_folder_shared_with_them` (134), `test_a_readers_phone_shows_the_folder_and_writes_nothing` (196), `test_a_folder_copy_the_log_refuses_is_not_shown` (212), `test_the_phone_counts_the_folders_above_a_shared_one` (248), `test_an_admins_phone_makes_no_second_root` (274), `test_a_restored_server_leaves_her_phone_its_root` (300), `test_a_laptop_filled_before_joining_syncs_after_another_device` (334), `test_a_root_the_phone_has_not_sent_gives_way_to_another_devices` (432), `test_the_phone_names_a_conflict_the_pull_before_its_root_met` (460), `test_a_push_pulls_first_only_for_a_folder_that_is_not_here` (482), `test_a_root_the_laptop_has_not_sent_gives_way_to_the_phones` (507), `test_a_root_the_server_lost_gives_way_to_the_phones` (527), `test_a_root_the_phone_puts_back_gives_way_to_another_devices` (553), `test_an_admins_laptop_filled_before_connecting_keeps_its_root` (583), `test_a_root_of_another_account_is_not_hers` (598), `test_a_root_that_became_a_personal_folder_is_no_root_of_the_laptops` (623), `test_a_personal_folder_not_sent_yet_is_no_root` (666)

### test_r13_phone_own_writes_rekey.py (6 tests; p41a)
- SURVIVES `test_what_the_phone_seals_again` (108): Which items the phone seals again under a new folder key. *Unchanged.*
- OWED[M][J] `test_what_the_phone_sent_before_the_next_key_is_not_lost` (114): What the phone sent just before the folder's next key is not lost. The set-up is a lost re-key.
- OWED[M][J] `test_the_page_of_the_account_was_faster` (155): The page of the same person was faster: nothing is asked and nothing is lost. As above.
- SURVIVES `test_the_laptop_seals_it_too` (198): The laptop seals the same item too; whoever comes second gives way. *Unchanged.* No restore in it.
- OWED[X] `test_lowered_to_read_it_sends_nothing_and_drops_nothing` (235): Somebody lowered to reading sends nothing and drops nothing. As L112.
- OWED[J] `test_sealed_but_not_sent_when_the_key_changes_again` (259): The key changes again before the phone has sent: the item goes out once, under the newest. As L112.

### test_r13_phone_unsent_delete_rekey.py (5 tests; p41a)
- OWED[J][X] `test_the_phones_unsent_delete_goes_under_the_key_made_over_the_lost_one` (199): The phone's unsent delete goes out under the key made over the lost one.
- NOT TOUCHED, 4 others: An unsent delete on the phone gives a removed member nothing and waits for nothing. No loss in them.<br>`test_which_key_an_unsent_delete_goes_under` (140), `test_an_unsent_delete_gives_the_removed_member_nothing` (145), `test_nor_does_a_members_phone` (165), `test_the_current_key_withheld` (177)

### test_r13_r2_launder_review2.py (12 tests; p41a)
- NOT TOUCHED, 12 others: A change in place gives nobody new a secret. "Restored" means here "out of the trash" (e). Its helpers come from `test_r13_r2_launder.py`.<br>`test_an_item_restored_from_the_trash_goes_to_no_new_reader` (89), `test_a_folder_restored_from_the_trash_goes_to_no_new_reader` (101), `test_an_item_that_leaves_tier_2_goes_to_no_new_reader` (118), `test_the_admin_can_still_give_his_restored_item_away` (135), `test_a_new_desktop_seals_no_trash_of_the_admins_own_folder_for_ops` (157), `test_what_was_deleted_offline_in_a_folder_shared_meanwhile_comes_back_for_its_readers` (183), `test_a_folder_named_anew_in_place_stops_no_removal` (207), `test_a_folder_of_a_member_in_the_admins_own_tree_can_be_named_anew` (231), `test_what_no_client_writes_does_not_go_into_fin` (265), `test_a_folder_whose_place_is_gone_goes_back_to_the_root` (291), `test_nothing_goes_under_a_key_that_is_itself_replaced` (317), `test_an_unsent_edit_is_not_replaced_by_the_copy_a_pull_refused` (345)

### test_r13_refused_grant_of_a_removed_member.py (2 tests; p41a)
- OWED[G] `test_a_removal_rekeys_for_a_grant_the_log_lost` (56): A right the log lost gives the removed member nothing: the removal still makes a new key.
- OWED[G] `test_a_removal_made_elsewhere_withdraws_the_refused_grant` (91): The same when another computer made the removal.

### test_r13_restore_item_under_lost_key.py (3 tests; p41a)
- OWED[O][J] `test_the_admins_desktops_sync_and_a_later_removal_completes` (62): One item under a lost key stops neither the sync nor a later removal.
- LOSES `test_a_key_the_log_lists_for_another_folder_still_stops_the_re_key` (93): A key the log lists for another folder still stops the re-key. A rule of `lost_log_key`.
- OWED[O] `test_an_item_that_does_not_open_stays_on_the_key_it_names` (124): An item that does not open is named with its key and left.

### test_r13_restore_meets_edit_vs_move.py (2 tests; p41a)
- SURVIVES `test_an_older_copy_stays_below_an_edit_that_is_to_come_home` (27): An older copy stays below an edit that is still to come home. *Unchanged.* No restore. See also 2.2 no. 1.
- OWED[G][L] `test_over_a_lost_key_no_edit_of_the_removed_member_goes_along` (64): What the removed member puts on the restored server does not go along under the new key.

### test_r13_restore_phone_next_key.py (3 tests; p41a)
- OWED[J][P] `test_the_phone_shows_the_folder_after_the_next_key` (71): The phone shows the folder again after its next key.
- OWED[M][J] `test_what_the_phone_puts_back_before_the_next_key_is_not_lost` (85): What the phone puts back before that key is not lost.
- OWED[P] `test_a_server_that_equivocates_afterwards_is_still_reported` (104): A server that really shows two texts under one number afterwards is still reported.

### test_r13_restore_sends_what_does_not_wait.py (1 test; p41a)
- SURVIVES `test_the_restore_sends_only_what_waits_for_no_rekey` (32): Of the changes set aside, those that wait for no folder key go out at once. *Change:* "Restore" means here "bring back what was set aside". Record the program again without its four steps `gc_tombstones` (L1).

### test_r13_resync_hold_gives_way_to_servers_copy.py (8 tests; p41a)
- NOT TOUCHED, 8 others: What a full resync held back gives way to the server's later copy and never blocks. Until 4.3.<br>`test_an_unsent_delete_left_by_the_resync_gives_way_after_the_drop` (101), `test_an_unsent_folder_delete_left_by_the_resync_gives_way_after_the_drop` (127), `test_a_change_made_on_the_row_left_goes_out_on_the_copy_the_server_holds` (150), `test_an_unsent_delete_left_by_the_resync_gives_way_to_a_later_copy` (180), `test_a_copy_behind_the_server_is_asked_for_again_after_the_drop` (200), `test_the_dropped_copy_served_again_is_not_waited_for_again` (225), `test_a_copy_older_than_the_one_the_unsent_work_was_made_on_stays_out` (242), `test_the_base_version_with_other_signed_fields_stays_out` (268)

### test_r13_tl_reseal_new_version.py (1 test; p41a)
- SURVIVES `test_the_hand_over_re_key_is_not_refused_as_a_batch_conflict` (29): A hand-over is not refused as a conflict of versions. *Change:* Record the program again without `user_forgets_the_pin`.

### test_r13_waiting_rotation_over_a_restored_server.py (5 tests; p41a)
- OWED[D][T] `test_the_lost_rotation_goes_out_again_and_every_device_opens_every_key` (74): The change of keys the restore lost goes out again and every device opens every key.
- LOSES `test_a_wrap_its_key_does_not_open_is_reported_on_a_restored_server_too` (111): (random test) A wrapped key that does not open is reported. Judge of a step that goes.
- SURVIVES `test_a_lower_wrap_on_a_server_that_only_lies_is_reported` (119): (random test) An older wrapped key from a lying server is reported. *Unchanged.* No restore.
- LOSES `test_a_lower_wrap_on_a_restored_server_is_reported` (132): (random test) The same on a restored server. As L111.
- SURVIVES `test_a_wrap_on_the_server_no_device_opens_fails_the_run` (147): (random test) A wrapped key no device opens fails the run. *Unchanged.* No restore.

### test_r13_web_follow_server_after_restore.py (4 tests; p41a)
- OWED[S][A] `test_the_member_page_follows_once_its_user_gives_the_lost_records_up` (36): The member's page follows once she has given the lost change up.
- OWED[S][A] `test_a_page_closed_before_the_restore_names_the_way_out_and_follows` (133): A page that was closed before the restore names the way out and follows.
- OWED[A] `test_a_page_closed_before_the_restore_follows_a_fork_its_author_makes_again` (162): It follows too when the author makes the change again.
- OWED[A] `test_a_page_closed_through_a_restore_that_only_shortened_the_log_puts_it_back` (193): A page closed during a restore that only cut the end off goes on.

### test_r15_append_own_records.py (1 test; p41a)
- SURVIVES `test_a_member_cannot_append_the_admins_record_with_its_own` (11): A member cannot put the admin's record into the log beside his own. *Unchanged.* It takes `Honest`, `Keys`, `append` from `test_inv2_restore_within_append.py`: move them.

### test_r15_grant_after_restore.py (2 tests; p41a)
- SURVIVES `test_a_grant_refused_as_a_rollback_is_dropped_whole_by_the_resync` (26): A share refused because the server went back is dropped whole by the full resync. *Unchanged.* Same team log. Until 4.3.
- SURVIVES `test_an_envelope_without_its_access_set_is_withdrawn_once` (62): A share without its record is withdrawn once, not tried for ever. *Unchanged.*

### test_r15_rotation_cycle.py (4 tests; p41a)
- OWED[U] `test_rotation_walk_terminates` (66): The server's check of a log with a circle of keys ends. The check belongs to the route that goes; the start's check must end too.
- SURVIVES `test_a_rotation_never_lands_on_keys_the_member_holds` (114): Nobody can change his keys to keys he had before. *Unchanged.*
- OWED[U] `test_the_cores_restore_check_over_a_rotation_cycle_finishes` (185): The same in the core.
- OWED[U] `test_restore_of_a_rotation_cycle_finishes` (215): The same over the server's door.

### test_r15_web_forget_with_queue.py (1 test; p41a)
- OWED[M] `test_the_team_trust_forget_leaves_a_lost_log_with_anything_queued` (96): Before the page leaves a lost team, what it has not sent is offered as a file.

### test_r16_sm_admin_after_restore.py (2 tests; p41a)
- SURVIVES `test_an_admin_command_waits_for_the_full_resync` (48): An admin command on a server that went back waits for "download again". *Unchanged.* Same team log. Until 4.3.
- SURVIVES `test_after_the_full_resync_the_handover_goes_through_with_the_lost_writes` (64): Afterwards the hand-over goes through. *Unchanged.* As above.

### test_r17_l_team_log_cli_lock.py (1 test; p41a)
- SURVIVES `test_the_team_log_sync_outside_a_pull_holds_the_sync_lock` (31): Reading the team log outside a pull holds the lock of the vault. *Change:* Drop the spies on `forgotten_genesis` and `team_log_refusal`.

### test_r17_l_web_forget_keeps_personal.py (1 test; p41a)
- LOSES `test_the_forget_keeps_the_personal_writes_rule_1_sends` (54): "Forget the team" keeps private changes. The page's "forget" goes. The promise about unsent text: O-M.

### test_r17_r9s_forget_web.py (2 tests; p41a)
- LOSES `test_a_browser_that_left_a_log_falls_back_to_no_server_flag` (44): A browser that left a log does not fall back to the server's word. Nobody leaves a log any more.
- SURVIVES `test_a_browser_that_never_held_a_log_keeps_the_servers_role` (57): The browser of somebody who works alone, without a team, counts him as his own admin. *Change:* Only the helper `_after_forget` loses its "forget" step.

### test_r17_r9s_server.py (8 tests; p41a)
- NOT TOUCHED, 8 others: The server does its dear work on the team log before the lock, and only for people who may ask. L145 (a shorter log is read once) stays too.<br>`test_a_sync_push_replays_its_team_log_records_before_the_lock` (49), `test_a_members_oversized_batch_is_refused_before_a_body_is_parsed` (62), `test_a_handover_meanwhile_leaves_the_old_admins_push_no_admin_rights` (81), `test_a_handover_carries_the_new_admins_envelopes_in_its_own_push` (106), `test_a_team_log_page_is_limited_in_sql` (124), `test_after_a_restore_to_a_shorter_log_the_worker_replays_it_once` (146), `test_org_recovery_status_tells_who_set_it_up_only_to_a_session` (166), `test_ever_admin_reads_no_log_bodies_once_replayed` (185)

### test_r18_l9_invite_after_lost_log.py (1 test; p41a)
- LOSES `test_the_admin_invites_after_the_server_lost_the_log` (16): The admin can invite after the server lost its log. Nothing is put back any more. After X the refusal needs a clear sentence.

### test_rekey_after_restore_audit_sm39.py (1 test; p41a)
- SURVIVES `test_rekey_push_after_restore_resends_the_audit_records_it_builds_on` (28): After a restore the re-key brings the events it builds on. *Unchanged.* Same team log.

### test_rekey_rebase_waits_for_missing_key.py (8 tests; p41a)
Seven tests share `_the_log_names_keys_only_a_holds`: the server goes back and device A puts the log back.
- SURVIVES `test_a_recorded_wait_ends_with_its_batch_or_its_key` (356): A recorded wait ends with its batch or its key. *Unchanged.* No server in it.
- SURVIVES, 7 others: A folder key only my other device has is a wait with a name and a way out, never a crash. *Change:* Do not restore: take the rows of A's push out of the server's table by hand and leave the log. Until 3.3b.<br>`test_unlock_names_the_key_and_its_holders` (142), `test_the_rekey_waits_for_the_key_and_says_so` (166), `test_a_device_that_kept_no_copy_of_the_old_key_waits` (187), `test_the_rebases_wait_ends_when_the_rebase_goes_through` (200), `test_what_is_outside_the_waiting_rekey_goes_out` (238), `test_an_unsent_change_under_a_key_held_elsewhere_waits` (279), `test_a_delete_sealed_with_the_former_admins_key_opens_everywhere` (329)

### test_reseal_after_archive_pruned.py (6 tests; p41a)
- OWED[J] `test_the_three_step_reduction_of_d12_sa1_settles` (65): After the loss every device shows the folder's items again.
- LOSES `test_the_reduction_is_pinned` (72): The saved program is the short one. The program goes.
- OWED[G][J] `test_the_owner_seals_again_another_writers_copy_the_restored_server_holds` (91): The owner seals again what another person wrote and the restored server holds.
- OWED[J][T] `test_the_second_desktop_that_sealed_the_same_copy_again_gives_way` (201): Two of his computers do it at once: the second gives way, nobody is asked.
- OWED[M] `test_a_change_of_the_users_on_the_copy_sealed_again_stays_a_conflict` (234): A change he typed on top stays a question.
- OWED[J] `test_a_members_full_resync_takes_the_owners_copy_with_a_key_only_its_key_store_holds` (252): A member whose key the server lost takes the owner's copy.

### test_restore_keeps_rekey_dek_sm50.py (1 test; p41a)
- OWED[G][J] `test_full_resync_after_a_restore_keeps_the_dek_of_a_lost_rekey` (24): "Download again" keeps the folder key of the lost re-key.

### test_review10_single_admin.py (7 tests; p41a)
Four tests about the printed recovery shares after a restore.
- OWED[V] `test_lone_admin_recovers_after_the_server_lost_the_recovery_key` (56): The only admin gets in with the printed shares although the server lost the recovery key.
- OWED[V] `test_a_web_setup_survives_a_server_restore` (103): Shares made on the page survive a restore.
- OWED[V] `test_the_browser_recovers_a_lone_admin_after_a_server_restore` (135): They open in the browser too.
- OWED[V] `test_a_restored_server_takes_only_the_recovery_key_the_log_names` (257): A thief of the signing key cannot put a recovery key of his own on the restored server.
- NOT TOUCHED, 3 others: A desktop takes no recovery key the log does not name; a lone admin can hand over; the status names the danger. No loss in them.<br>`test_a_desktop_takes_no_recovery_key_the_log_does_not_name` (191), `test_the_lone_admin_hands_the_role_over` (210), `test_status_names_a_lone_admin_without_recovery_and_no_impossible_reset` (237)

### test_review10_stateful_seeds.py (7 tests; p41a)
L182 restores a backup with the same team log.
- NOT TOUCHED, 7 others: Old counterexamples of the random test: a repeated change of keys, a renamed folder, a cancelled re-key. L182 until 4.3 (e).<br>`test_a_resent_rotation_meets_a_grant_the_second_admin_revoked` (19), `test_a_resent_rotation_meets_a_folder_key_a_revocation_replaced` (47), `test_reviewer_seed_the_second_admin_keeps_a_folder_shared_with_it` (86), `test_a_grant_whose_push_failed_still_counts_as_granted` (155), `test_a_folder_renamed_before_a_server_restore_reaches_every_device` (182), `test_an_abandoned_rekey_keeps_the_sender_of_a_made_up_envelope` (241), `test_withholding_rekey_archives_leaves_no_copy_on_sync_client` (268)

### test_review11_lone_admin_without_log.py (3 tests; p41a)
- SURVIVES `test_an_admin_alone_on_the_server_resets_without_a_log` (62): An admin alone on the server resets his password without a team log. *Unchanged.*
- LOSES `test_an_older_organisation_without_a_log_changes_nothing_and_says_what_is_needed` (83): An organisation without a log says what it needs. Such organisations go in X.
- SURVIVES `test_without_a_recovery_key_the_way_out_is_the_server_password` (112): Without a recovery key the way out is the server's password. *Unchanged.*

### test_review11_readmit_hand_over.py (4 tests; p41a)
- SURVIVES `test_a_refused_readmit_changes_nothing_and_can_run_again` (58): A refused "let in again" changes nothing and can be tried again. *Change:* The helper `_awaiting_readmit` restores the server; ask through a member who lost his keys.
- SURVIVES `test_a_removal_still_deletes_the_share_links` (95): A removal still deletes the public links. *Unchanged.*
- SURVIVES `test_no_hand_over_to_an_account_waiting_for_a_readmit` (105): The role is not handed to somebody who waits to be let in again. *Change:* As L58.
- SURVIVES `test_no_hand_over_to_an_account_without_a_users_row` (127): Nor to an account that does not exist. *Unchanged.*

### test_review13_forget_pin_web.py (2 tests; p41a)
- LOSES `test_a_browser_leaves_a_lost_log_and_follows_the_new_one` (63): A browser leaves a lost log and follows the new one. "Forget" goes; the new way is story A.
- LOSES `test_the_account_bundle_does_not_pin_a_forgotten_log_again_until_confirmed` (95): A forgotten log is not taken again by itself. As above.

### test_review6_dek_lost_by_restore_resent_sm87.py (1 test; p41a)
- OWED[J][N] `test_push_past_a_restore_sends_the_lost_dek_again` (28): A folder key the restore lost comes back and its items open.

### test_review6_key_change_lost_with_pending_rekey.py (1 test; p41a)
- SURVIVES `test_rekey_push_after_a_restore_lost_the_key_change_takes_over_the_server_keys` (31): A device takes over the server's keys after a restore lost its newer ones. *Unchanged.* Same team log.

### test_review6_phone_lowered_key_epoch.py (1 test; p41a)
- SURVIVES `test_phone_takes_over_the_older_key_epoch_of_a_restored_server` (31): The phone takes over the older keys of a restored server after a question. *Unchanged.* Same team log. Until 4.3.

### test_review6_rekey_after_restore_sm85.py (1 test; p41a)
- SURVIVES `test_queued_rekey_after_a_restore_waits_for_the_full_resync` (23): A waiting re-key does not go to a server that went back. *Unchanged.* Until 3.3b.

### test_review7_phone_commit_token_rollback.py (1 test; p41a)
- SURVIVES `test_phone_detects_a_restored_server_pushed_past_its_checkpoint` (30): The phone sees that the server went back although others wrote on. *Unchanged.* A guard of X.

### test_review7_phone_full_resync_asks_password.py (1 test; p41a)
- SURVIVES `test_phone_full_resync_asks_for_the_restored_servers_password` (30): The phone asks for the password the restored server knows. *Unchanged.* Until 4.3.

### test_review7_phone_resync_keeps_rekeyed_key_h9.py (1 test; p41a)
- SURVIVES `test_phone_resync_after_restore_keeps_the_key_of_a_kept_folder` (31): The phone keeps the key of a folder it keeps. *Unchanged.* Same team log. Until 4.3.

### test_review7_rollback_shown_cli.py (1 test; p41a)
- SURVIVES `test_push_and_status_name_the_rollback_and_the_way_out` (36): `push` and `status` say that the server went back and name the way out. *Unchanged.* A guard of X.

### test_review8_phone_resync_after_restore_rotation.py (1 test; p41a)
- SURVIVES `test_phone_resync_after_a_restore_and_a_rotation_keeps_its_entry` (30): After a restore and new keys the phone keeps its entry. *Unchanged.* Same team log. Until 4.3.

### test_rival_key_change_same_epoch_sm30.py (2 tests; p41a)
- NOT TOUCHED, 2 others: Two different key changes with one number stop the sync; nobody picks one silently. A guard of X.<br>`test_rival_key_change_at_the_epoch_a_restore_lost_stops_sync` (25), `test_change_taken_over_then_lost_and_replaced_at_its_epoch_stops_sync` (51)

### test_rollback_commit_token_sm7.py (4 tests; p41a)
- NOT TOUCHED, 4 others: A server that went back is seen, also when the numbers match again; a healthy one is never accused. A guard of X.<br>`test_restore_is_seen_after_another_device_pushed_past_the_checkpoint` (58), `test_restore_is_seen_when_the_head_comes_back_to_the_checkpoint` (96), `test_a_push_the_restore_dropped_is_seen` (119), `test_a_healthy_server_never_reads_as_a_rollback` (145)

### test_rotation_lost_by_restore_sm14.py (2 tests; p41a)
- NOT TOUCHED, 2 others: A person alone whose new keys the restore lost has a way out. No team log. With a team: story D.<br>`test_rotation_lost_by_restore_has_a_way_out` (31), `test_rotation_lost_by_restore_seen_with_a_live_session` (58)

### test_server_restore_r5v5.py (2 tests; p41a)
- NOT TOUCHED, 2 others: The device asks until the user decides; then what the server lost is in the saved copy. A guard of X.<br>`test_after_a_rollback_the_pull_keeps_asking_for_a_full_resync` (62), `test_full_resync_takes_the_restored_servers_state` (83)

### test_team_log_desktop_pull.py (10 tests; p41a)
- SURVIVES `test_a_key_the_log_does_not_know_never_becomes_the_folders_key` (415): A key the log does not know never becomes the folder's key. *Change:* Drop the patch of `sync_push.put_back_lost_own_rekeys`.
- NOT TOUCHED, 9 others: The desktop takes keys and items only from people the confirmed log allows.<br>`test_cached_legacy_data_cannot_be_written_under_unconfirmed_log` (64), `test_unconfirmed_log_accepts_no_keys_and_retries_after_confirmation` (122), `test_desktop_cached_team_key_requires_live_authority` (166), `test_server_signed_genesis_cannot_replace_confirmed_founder` (248), `test_trusted_log_rejects_envelopes_without_current_matching_access` (317), `test_an_item_by_a_member_the_log_gives_read_is_not_applied` (352), `test_a_personal_key_below_a_team_folder_needs_write_access_in_the_log` (371), `test_a_personal_key_below_a_team_folder_with_write_access_is_applied` (383), `test_moving_an_item_out_of_a_team_folder_needs_write_access_there` (394)

### test_web_checkpoint_while_refused.py (1 test; p41a)
- SURVIVES `test_a_refused_sign_in_still_moves_the_rollback_floor` (34): A refused sign-in still remembers how far the server was. *Unchanged.* A guard of X.

### test_web_delta_after_restore_ci44293105454.py (1 test; p41a)
- SURVIVES `test_web_pull_after_server_restore_takes_the_restored_history` (28): The page takes the restored server's history. *Unchanged.* Same team log. Until 4.3.

### test_web_full_pull_rollback_sm75.py (1 test; p41a)
- SURVIVES `test_web_full_pull_notices_a_restored_server` (50): The page sees that the server went back. *Unchanged.* A guard of X.

### test_web_restore_after_key_change_sm89.py (1 test; p41a)
- SURVIVES `test_web_notices_a_restore_after_a_password_change_elsewhere` (40): It sees it also after a new password made elsewhere. *Unchanged.* A guard of X.

### test_web_rollback_accept_sm71.py (1 test; p41a)
- SURVIVES `test_web_accepts_a_restored_server_only_when_asked` (47): It takes the older state only when the user says so. *Unchanged.* A guard of X. Until 4.3.

### test_web_set_aside_records_272.py (7 tests; p41a)
- NOT TOUCHED, 7 others: Changes the page set aside before a new password come back with the old one. No loss.<br>`test_a_revocation_set_aside_by_a_password_change_is_finished` (83), `test_an_unfinished_set_aside_revocation_stays_for_the_next_login` (107), `test_retry_rebuilds_a_refused_rekey_batch_instead_of_resending_it` (119), `test_a_network_failure_keeps_the_batch_for_the_next_retry` (138), `test_unsent_changes_set_aside_by_a_password_change_are_restored_with_the_old_password` (181), `test_changes_set_aside_without_kdf_data_are_reported_not_guessed` (208), `test_login_offers_set_aside_work_back_and_lock_clears_the_password_field` (221)

## 4. Counts

A script counted this from the lines above and checked every test name and line number against the files.

| | section 1 | section 3 |
|---|---|---|
| survive, nothing to do | 31 | 30 |
| survive, the set-up must change | 164 | 14 |
| lose their subject | 88 | 10 |
| owed by the new start | 193 | 35 |
| in the same files, not touched by X or L1 | 379 | 90 |
| **together** | **855** | **179** |
| files | 108 | 54 |

Of the tests that survive in section 1, 14 have a second half that is owed; they stand once, under "survive".

**35 files of section 1 go whole:** `test_r13_one_way_handover_after_restore`, `test_r13_passed_rotations_rule`, `test_r13_phone_sign_in_waits_for_a_rotation`, `test_r13_rekey_without_absent_members`, `test_r13_remade_grant_waits_in_the_queue`, `test_r13_restore_meets_grant_key`, `test_r13_restore_requeued_rekey`, `test_r13_rotated_and_back`, `test_r13_sa3_rejoin_drops_lost_servers_holds`, `test_r13_stale_reseeder_keeps_removals`, `test_r13_token_from_before_the_account`, `test_r13_web_follow_server_only_for_lost_changes`, `test_r13_x1_rejoin_replaced_copy_saved`, `test_r15_restore_within_append`, `test_r17_l_restore_parts`, `test_r17_n8_fork_removal`, `test_r18_deep_reseed_after_rotation`, `test_r18_deep_reseed_pending_rotation`, `test_r18_h1_sibling_fork`, `test_r18_l6_withdrawn_per_device`, `test_r18_m7_reseed_unknown_target`, `test_r18_m9_resync_retired_key_envelope`, `test_r18_reseed_identity_archives`, `test_r19_audit_signer_not_rejoined`, `test_reseed_sends_every_named_key`, `test_restore_resends_lost_keys`, `test_restore_resends_no_envelope_to_a_removed_member`, `test_review10_readmit`, `test_review10_rejoin_phone`, `test_review10_restore_before_member`, `test_review11_rejoin_name_taken`, `test_review13_phone_forget_pin`, `test_review8_reseed_after_rollback`, `test_rotation_reply_lost_then_log_lost_sm19`, `test_team_log_fork_follow_vectors`.

**12 files of section 3 go whole:** `test_r13_phone_follow_server_after_restore`, `test_r13_refused_grant_of_a_removed_member`, `test_r13_restore_item_under_lost_key`, `test_r13_restore_phone_next_key`, `test_r13_web_follow_server_after_restore`, `test_r15_web_forget_with_queue`, `test_r17_l_web_forget_keeps_personal`, `test_r18_l9_invite_after_lost_log`, `test_reseal_after_archive_pruned`, `test_restore_keeps_rekey_dek_sm50`, `test_review13_forget_pin_web`, `test_review6_dek_lost_by_restore_resent_sm87`.

| file | unchanged | change | lose | owed | not touched |
|---|---|---|---|---|---|
| test_r13_one_way_handover_after_restore |  |  |  | 2 |  |
| test_r13_passed_rotations_rule |  |  | 6 | 2 |  |
| test_r13_phone_edit_of_a_collected_item |  | 4 | 1 |  |  |
| test_r13_phone_key_store | 5 |  |  |  |  |
| test_r13_phone_sign_in_waits_for_a_rotation |  |  | 7 | 2 |  |
| test_r13_phone_sign_in_waits_for_the_log |  | 2 | 6 | 1 |  |
| test_r13_push_answer_is_no_rollback |  |  |  |  | 9 |
| test_r13_r2_launder |  |  |  | 2 | 18 |
| test_r13_refused_envelope_waits_for_the_log |  | 2 |  |  |  |
| test_r13_rekey_net |  |  | 1 | 6 | 25 |
| test_r13_rekey_without_absent_members |  |  | 1 | 2 |  |
| test_r13_remade_grant_waits_in_the_queue |  |  |  | 1 |  |
| test_r13_removal_unnamed |  | 13 | 3 | 25 |  |
| test_r13_removal_unnamed_server |  | 1 | 3 |  |  |
| test_r13_restore_lost_key | 1 | 2 | 1 | 16 |  |
| test_r13_restore_meets_grant_key |  |  |  | 4 |  |
| test_r13_restore_page |  | 4 | 3 | 6 |  |
| test_r13_restore_requeued_rekey |  |  | 3 | 15 |  |
| test_r13_review_zz11_programs |  | 2 |  |  |  |
| test_r13_rotated_and_back |  |  |  | 6 |  |
| test_r13_rotation_meets_a_key_the_log_lost | 1 |  | 3 |  |  |
| test_r13_sa3_rejoin_drops_lost_servers_holds |  |  |  | 4 |  |
| test_r13_saved_copy_restores_in_one_step |  | 1 |  | 1 |  |
| test_r13_sign_in_waits_for_a_rotation | 1 |  | 4 | 3 |  |
| test_r13_stale_reseeder_keeps_removals |  |  | 1 | 3 |  |
| test_r13_token_from_before_the_account |  |  |  | 3 |  |
| test_r13_token_issue_time |  |  |  |  | 2 |
| test_r13_web_after_reseed_stale_folder | 1 |  |  |  |  |
| test_r13_web_follow_server_only_for_lost_changes |  |  | 1 | 1 |  |
| test_r13_web_key_store |  |  |  |  | 6 |
| test_r13_web_set_aside_held_not_lost |  | 11 |  |  |  |
| test_r13_web_stale_key_epoch |  |  |  |  | 3 |
| test_r13_x1_rejoin_replaced_copy_saved |  |  |  | 1 |  |
| test_r15_restore_within_append |  |  | 1 | 10 |  |
| test_r16_ai_anchor_marker |  |  |  | 1 | 7 |
| test_r16_fork_following |  | 5 | 12 | 9 |  |
| test_r16_sm6_withdrawn_taken_again |  | 2 |  |  |  |
| test_r16_sm_id_padding | 3 | 1 |  |  |  |
| test_r17_l_restore_parts |  |  | 3 |  |  |
| test_r17_n8_fork_removal |  |  | 2 |  |  |
| test_r17_r9c_desktop_e3 | 2 | 1 | 1 |  |  |
| test_r17_r9c_web_key_wipe | 1 |  |  |  |  |
| test_r17_r9s_forget |  | 1 |  |  |  |
| test_r18_deep_reseed_after_rotation |  |  |  | 2 |  |
| test_r18_deep_reseed_pending_rotation |  |  |  | 2 |  |
| test_r18_h1_sibling_fork |  |  | 1 | 2 |  |
| test_r18_h2_prejoin | 2 |  | 1 |  |  |
| test_r18_l6_withdrawn_per_device |  |  | 1 |  |  |
| test_r18_l9_web_invite_after_lost_log | 1 |  | 1 |  |  |
| test_r18_m7_reseed_unknown_target |  |  |  | 2 |  |
| test_r18_m9_resync_retired_key_envelope |  |  |  | 1 |  |
| test_r18_reseed_identity_archives |  |  | 1 | 1 |  |
| test_r19_audit_signer_not_rejoined |  |  |  | 2 |  |
| test_reattached_folder_moves_back_sm51 |  | 1 |  |  |  |
| test_removed_member_device_refuses_fork |  | 3 |  | 1 |  |
| test_reseed_sends_every_named_key |  |  |  | 1 |  |
| test_reseed_stale_device_review_m6 |  | 2 |  |  |  |
| test_restore_over_rewritten_tombstone_sm56 |  | 1 |  |  |  |
| test_restore_resends_lost_keys |  |  |  | 2 |  |
| test_restore_resends_no_envelope_to_a_removed_member |  |  |  | 1 |  |
| test_review10_phone |  |  |  |  | 5 |
| test_review10_readmit |  |  |  | 2 |  |
| test_review10_rejoin_phone |  |  |  | 1 |  |
| test_review10_restore_before_member |  |  |  | 5 |  |
| test_review11_phone_registration | 1 |  |  |  |  |
| test_review11_rejoin_name_taken |  |  |  | 3 |  |
| test_review13_forget_pin |  | 1 | 3 | 1 |  |
| test_review13_handover_rekey |  |  |  |  | 3 |
| test_review13_phone_forget_pin |  |  |  | 1 |  |
| test_review13_server_perf |  |  |  | 1 | 4 |
| test_review13_team_log_restore_admin_only |  | 1 |  |  |  |
| test_review14_forget_pin_login_web |  | 2 |  | 2 |  |
| test_review14_team_log_restore_forged_genesis | 1 |  |  | 3 |  |
| test_review14_web_queue_m7 |  |  |  |  | 4 |
| test_review6_sync_client_split |  | 1 |  |  | 3 |
| test_review7_full_resync_keeps_dek_wrap_h1 |  | 1 |  |  |  |
| test_review8_full_snapshot_below_gc_floor |  | 2 |  |  |  |
| test_review8_phone_snapshot_below_gc_floor |  | 1 |  |  |  |
| test_review8_reseed_after_rollback |  |  |  | 1 |  |
| test_review9_member_rotation_envelope |  |  |  |  | 7 |
| test_review9_retired_key_after_restore |  | 6 | 1 |  |  |
| test_review9_team_log_restore | 2 | 1 |  | 4 |  |
| test_review9_team_log_restore_web | 1 | 1 |  | 3 |  |
| test_review_server_medium |  |  |  |  | 13 |
| test_revive_above_own_sent_version_sm18 |  | 1 |  |  |  |
| test_revoked_envelope_resent_r5s5 | 1 |  | 1 |  |  |
| test_rollback_gate_vectors |  | 4 |  |  |  |
| test_rotation_reply_lost_then_log_lost_sm19 |  |  |  | 1 |  |
| test_s1_upgrade |  | 7 |  |  | 3 |
| test_s1_upgrade_mariadb |  | 3 |  |  | 4 |
| test_s1_whole_database |  | 1 | 1 | 1 | 14 |
| test_s2_login_records_mariadb |  | 1 |  |  | 4 |
| test_same_version_after_gc_sm20 |  | 1 |  |  |  |
| test_server_spec | 1 | 1 | 1 |  | 151 |
| test_signed_messages_vectors |  |  | 1 |  | 12 |
| test_sync_conformance |  | 1 |  |  |  |
| test_sync_core_web |  | 2 |  |  | 3 |
| test_sync_s1_version_identity | 1 | 1 |  |  |  |
| test_sync_state_machine | 3 | 19 |  | 17 | 55 |
| test_team_log_desktop |  | 1 | 2 |  | 9 |
| test_team_log_fork_follow_vectors |  |  | 3 | 2 |  |
| test_team_log_phone |  | 1 |  |  | 6 |
| test_team_log_web_pull |  | 16 | 5 | 2 |  |
| test_team_log_web_rekey | 1 | 24 |  |  |  |
| test_tombstone_after_gc_sm21 |  | 1 |  |  |  |
| test_tombstone_gc_orphans_r5k1 | 1 | 1 |  |  |  |
| test_username_trim_review_n3 |  |  | 1 |  | 9 |
| test_web_gc_checkpoint_r5v4 |  | 2 | 1 |  |  |

---

## 5. OWED: what the new start must keep

27 stories stand behind the owed tests of sections 1 and 3. `tests/model/not_yet.json` holds 5 of them at least for the main case (C, G, J, L, R), 9 in part or something near (A, D, E, F, K, M, P, S, V), and **13 not at all (B, H, I, N, O, Q, T, U, W, X, Y, Z, AA)**. "First half" names the story of `x.tests-1.md` section 4 that says the same or a part of it; join them before you write tests. By the rule of the clean start, 4.7 may not begin while this list has a line.


**A. A device that saw what the server lost goes on with one click.** *(owed by 4.5)*
Anna gave Boris a folder on Friday, and only his laptop saw it. The server goes back to Thursday and Anna makes the start on a computer that never heard of that right. Boris' laptop, his phone and his open page each take the start with one click and wait for nobody to repeat anything. Somebody who has only a browser gets the same offer on the sign-in screen, because he never gets past it. It works too when Anna hands the role to Boris afterwards.
*In `not_yet.json`:* No story of its own. Near: `hand over` (3.4). p44 tests 17 and 23. *First half:* 3, 12, 22. *Held today by* 27 tests in 14 files, for example `test_r13_one_way_handover_after_restore` (127), `test_r13_removal_unnamed` (777), `test_r13_restore_requeued_rekey` (450), `test_r13_web_follow_server_only_for_lost_changes` (71).

**B. A stolen old key opens nothing and leads nobody.** *(owed by 4.4 (server), 4.5 (one click))*
On Tuesday somebody stole Anna's old laptop, on Wednesday she made new keys. The server goes back to Monday and knows only the old keys again. A start made with the old keys is one click for nobody, and Anna's own device asks "Did you make it yourself?". After her real start the old keys sign in nowhere and read nothing that was written later.
*In `not_yet.json`:* No. p44 tests 3 and 17. *First half:* 10, near 21. *Held today by* 7 tests in 5 files, for example `test_r13_passed_rotations_rule` (199), `test_review10_readmit` (119), `test_review10_restore_before_member` (118), `test_review9_retired_key_after_restore` (96).

**C. A removal that only one computer knows is asked about and made again.** *(owed by 4.5 (asks), 4.6a ("Remove again"))*
Anna removed Boris on her laptop. Her desktop never heard of it and makes the start, so Boris is in the team again. The laptop says so, sends nothing until she has answered, and "Remove again" is enough: what he could read gets new keys and the question goes away everywhere.
*In `not_yet.json`:* Yes: `removal; mistake=no R8`. p44 test 19. *First half:* 19. *Held today by* 11 tests in 7 files, for example `test_r13_passed_rotations_rule` (219), `test_r13_removal_unnamed` (565), `test_r13_restore_lost_key` (350), `test_r13_restore_page` (401).

**D. A new or late device gets in after the loss, and its right password works.** *(owed by 4.5, for lost keys 4.5b)*
Boris signs in on a new phone, a new computer or a fresh browser while the server waits. It tells him whom he waits for and keeps nothing of the refused try, so after Anna's start the same password opens it. A device that missed a change of keys asks for the password once and is in. It holds too when the device with the newest keys is gone for good (a member then asks to be admitted, the only admin still gets everything back), and when the answer to the change of keys was lost just before.
*In `not_yet.json`:* Partly: `password; mistake=old login wins`, `keys; mistake=old own key deleted`, `keys and password; mistake=the request stays`. The new device that comes while the server waits: no. p44 tests 8, 21, 22. *First half:* 10, 13. *Held today by* 26 tests in 12 files, for example `test_r13_phone_sign_in_waits_for_a_rotation` (88), `test_r13_phone_sign_in_waits_for_the_log` (132), `test_r13_sign_in_waits_for_a_rotation` (60), `test_r18_deep_reseed_after_rotation` (32).

**E. A forged move does not get into the start.** *(owed by 4.4 (d1))*
Carol may write in Operations but may not read Finance. With a forged signature she moved an item of Finance into Operations, Anna's desktop took it, and then the server was lost. Anna makes the start on that desktop. The item comes out under Finance's key: Finance reads it, Operations does not, and Carol's removal changes nothing in that.
*In `not_yet.json`:* Near: `taken out, then shared; start_rows=server`, `liar, forged row; writers=server`. The forged move itself: no. *First half:* none. *Held today by* 3 tests in 2 files, for example `test_r13_r2_launder` (500), `test_r13_restore_page` (285).

**F. A right given after the backup is named and given again by one click.** *(owed by 4.6a (the screen), 4.5)*
After the backup Anna gave Dave a folder on her laptop, and she makes the start on her desktop, which does not know it. The laptop's news names the lost right, one click on Share gives it again, and Dave reads. Her second computer, which had already worked on the server that was put back, is not shut out by any of this.
*In `not_yet.json`:* Near: `new folder, two devices, one lost`. A lost right to an old folder: no (see 2.3 no. 3). *First half:* 23. *Held today by* 11 tests in 7 files, for example `test_r13_remade_grant_waits_in_the_queue` (64), `test_r13_removal_unnamed` (860), `test_r16_fork_following` (387), `test_r18_h1_sibling_fork` (68).

**G. The newest news about a person wins, in both directions.** *(owed by 4.4, the screen in 4.6a)*
Anna removed Carol, or lowered Boris to reading, once or twice, on any of her computers, and the server lost it. Nothing written after the start opens with a key they had; no device sends them a key that still lies on it; nobody gets back in by making new keys; a second loss changes nothing. The other way round: somebody who was removed and let in again before the loss is a member and keeps his folders.
*In `not_yet.json`:* Yes for the first half: `removal; mistake=newer information ignored`, `tiny; mistake=no file`, `two losses, removal; mistake=no start number`, `lower right; team_change_on=server's rows`. Let in again before the loss: no. p44 test 12. *First half:* 18, 19. *Held today by* 55 tests in 16 files, for example `test_r13_r2_launder` (532), `test_r13_rekey_net` (418), `test_r13_removal_unnamed` (178), `test_r13_restore_lost_key` (297).

**H. Somebody who stays away stops nobody.** *(owed by 4.5)*
Dave is ticked but on holiday. Anna removes somebody, makes new folder keys and new keys of her own, and shares, all without waiting for him. When he comes back he clicks once, types his password if his keys are older, and reads everything he may. If he was removed meanwhile, he is told so.
*In `not_yet.json`:* No. p44 test 22 has a part of it. *First half:* 24 in part. *Held today by* 6 tests in 5 files, for example `test_r13_rekey_without_absent_members` (52), `test_r13_restore_meets_grant_key` (38), `test_r13_restore_page` (42), `test_r18_deep_reseed_pending_rotation` (64).

**I. Somebody who joined after the backup comes back as himself.** *(owed by 4.5b)*
Erin joined after the backup, perhaps only on her phone, and has typed things since. Her Sezam says that she is not in the team and asks once to be let in; Anna says yes. She is the same person as before, her items are hers, what she typed goes out and she has her folder again, also when she made new keys or somebody took her name meanwhile. Nobody else can take her place, and nobody stands in the list twice.
*In `not_yet.json`:* No, only the cut request `join`. p44 tests 24 and 25. *First half:* 24. *Held today by* 13 tests in 6 files, for example `test_r13_removal_unnamed` (489), `test_r13_restore_meets_grant_key` (69), `test_review10_rejoin_phone` (26), `test_review10_restore_before_member` (70).

**J. Every folder takes writes again, and everything somebody still has opens.** *(owed by 4.4)*
The newest key of a folder is on one computer only, or on none, or the computer already says "the server went back". After one start every folder can be written in, and every item, the trash too, opens for all its readers and on a new device. The server's own note of where the log ends moves with the start, or it would refuse itself at its next restart. An admin who has only the page is told that he needs a computer for this.
*In `not_yet.json`:* Yes for living folders: `new folder, admin`, `new folder, two devices, one lost`, `new folder, two losses`, `new folder, two backups`. The server's note: no. p44 test 11. *First half:* 17. *Held today by* 31 tests in 15 files, for example `test_r13_restore_lost_key` (127), `test_r13_restore_page` (285), `test_r13_restore_requeued_rekey` (265), `test_r13_sign_in_waits_for_a_rotation` (94).

**K. What a removed person wrote before stays.** *(owed by 4.4 (d1))*
Carol wrote ten items in two shared folders, in a folder below and in the trash; then she was removed or lowered, and then the server was lost. Anna's start holds all ten with their text under the new keys. Nothing is left out because its writer is no longer in the team.
*In `not_yet.json`:* Near: `items with a creator; keep_creator=no`. *First half:* none. *Held today by* 8 tests in 4 files, for example `test_r13_restore_lost_key` (431), `test_r13_restore_page` (331), `test_r13_restore_requeued_rekey` (291), `test_sync_state_machine` (8844).

**L. What a removed person writes on the server that was put back does not get in.** *(owed by 4.4 (s2 and d1))*
Carol was removed after the backup, so the server that went back still takes her for a member. She tries to write before Anna comes: the waiting server refuses. If Peter put a disk image back without the command and the server did not wait, what she wrote is shown to Anna by name, is not ticked, and is never sealed under a new key by itself.
*In `not_yet.json`:* Yes for the waiting server: `tiny; mistake=writes while waiting`. The disk image: no. *First half:* none. *Held today by* 3 tests in 2 files, for example `test_r13_restore_lost_key` (189), `test_r13_restore_meets_edit_vs_move` (64).

**M. Nothing typed is lost: saved copy, list, one click.** *(owed by 4.3 (the list), used by 4.5)*
Boris sent three changes after the backup, has two he has not sent, and one that was set aside at a change of the password. When he accepts the start, all six are in the saved copy and in the list, and one click sends what he ticks. Nothing is dropped without his yes. The page offers a file first, and an old copy never brings back what somebody else deleted meanwhile.
*In `not_yet.json`:* Partly: `edits; save=before download`, `edits; list_rows=unsent only`, `private edits; pretick=lacking`. The page, and what was set aside: no. *First half:* 15. *Held today by* 13 tests in 11 files, for example `test_r13_restore_lost_key` (250), `test_r13_sa3_rejoin_drops_lost_servers_holds` (206), `test_r13_saved_copy_restores_in_one_step` (59), `test_r13_x1_rejoin_replaced_copy_saved` (41).

**N. A folder that lay in the trash can still be taken out.** *(owed by 4.4)*
A shared folder with items was in the trash when the server was lost. After the start Anna takes it out again, and it opens on every device of its readers, also on a new one. p44 does not name the trash at all; p33 says that it goes along when a folder gets a new key.
*In `not_yet.json`:* No. *First half:* 17 in part. *Held today by* 3 tests in 3 files, for example `test_r13_restore_meets_grant_key` (149), `test_reseed_sends_every_named_key` (107), `test_review6_dek_lost_by_restore_resent_sm87` (28).

**O. One bad item stops no start.** *(owed by 4.4, shown in 4.6a)*
One item is damaged, too large, or sealed with a key nobody has any more. The start goes through without it. Anna reads its name and the reason, it stays where it is, and later removals do not wait for it either.
*In `not_yet.json`:* No for the start (`an item is damaged on the server's disk` is 4.2a, without a loss). *First half:* 17, last sentence. *Held today by* 3 tests in 2 files, for example `test_r13_restore_lost_key` (486), `test_r13_restore_item_under_lost_key` (62).

**P. No false alarm after the start, but a real one still comes.** *(owed by 4.5 (page and phone))*
After a loss numbers come again that the page and the phone have seen before, now with other texts. After the start neither says "two different texts under one number". When the server later really shows two texts under one number, both say so.
*In `not_yet.json`:* Near: `private edits; numbers=one more`. The alarm: no. *First half:* none. *Held today by* 4 tests in 2 files, for example `test_r13_restore_page` (129), `test_r13_restore_phone_next_key` (71).

**Q. Half a start is no start.** *(owed by 4.4 (k and s2))*
The connection breaks in the middle of the start, or a server hands out only its first records. Nobody is out, nobody is in, no folder has a new key; when the rest is there, the whole start counts.
*In `not_yet.json`:* No. p44 tests 1 and 5. *First half:* 5. *Held today by* 1 test in 1 file, for example `test_r13_removal_unnamed` (460).

**R. A shared folder made after the backup is in the start.** *(owed by 4.4)*
After the backup Anna made a new shared folder. It is in her start, its members write in it, and she can give it to one more person afterwards.
*In `not_yet.json`:* Yes: `new folder, admin`. *First half:* 23. *Held today by* 2 tests in 2 files, for example `test_r13_removal_unnamed` (703), `test_r13_restore_requeued_rekey` (223).

**S. A former admin does not come back through a loss.** *(owed by 4.5, the screen in 4.6a)*
On Friday Anna handed the role to Carol, and the server went back to Thursday, when Anna was the admin. For everybody who saw the hand-over, Anna's start is not one click, and Carol's is. Carol can make one, and she can remove Anna afterwards. No help of the server undoes the hand-over.
*In `not_yet.json`:* Near: `a member seizes the role; ask_whom=the maker`; under 3.4 `former admin starts; base=own only` and `hand over, then the new admin removes somebody`. *First half:* 9, 22. *Held today by* 10 tests in 4 files, for example `test_r13_removal_unnamed` (806), `test_sync_state_machine` (8677), `test_r13_phone_follow_server_after_restore` (56), `test_r13_web_follow_server_after_restore` (36).

**T. Do the same thing again, get the same result.** *(owed by 4.4 and 4.5)*
The answer is lost, the program is closed, or two of Anna's computers do it at the same moment. Doing it again ends in one start, one new key for each folder and nobody in the list twice; the computer that came second asks nothing.
*In `not_yet.json`:* No for the cut. p44 tests 5, 18 and 20. *First half:* 5, 29. *Held today by* 9 tests in 7 files, for example `test_r13_restore_lost_key` (508), `test_r13_restore_page` (401), `test_r13_restore_requeued_rekey` (172), `test_review10_restore_before_member` (156).

**U. The server refuses a start no honest program would build, fast.** *(owed by 4.4 (k and s2), 4.5b)*
Somebody with the code sends a start with two admins at the end, with a person who was never in any log, with a made-up founder, or with a replaced key whose way to the new one is missing or runs in a circle. Each is refused within a second and changes nothing. A request without a valid signature costs no lock and no heavy work. The honest start of a team that once let somebody in again is taken. **Two old refusals turn round in p44 (2.5 step 4):** a person the log names but the server lacks gets an account, and keys newer than the server's record count. Write these two as starts that must be taken.
*In `not_yet.json`:* No. p44 tests 3, 8 and 13. *First half:* 2, 7, 14. *Held today by* 20 tests in 8 files, for example `test_r15_restore_within_append` (52), `test_r18_reseed_identity_archives` (47), `test_review13_server_perf` (160), `test_review13_team_log_restore_admin_only` (48).

**V. The newest printed shares open the account after the loss.** *(owed by 4.4 (d1), 4.6a)*
Anna printed new recovery shares after the backup, on her computer or on the page, and then lost every device. Two of three people bring their shares; they open her account, in the browser too, and with Peter's code her start goes through. The older set is worth nothing, and a thief of her signing key cannot bring in shares of his own.
*In `not_yet.json`:* Partly: `forgotten password; shares=on the server`. Printed after the backup and no device left: no, and p44 section 7 seems to shut her out (see 2.3 no. 1). p44 test 14. *First half:* 11 in part. *Held today by* 7 tests in 2 files, for example `test_r15_restore_within_append` (66), `test_review10_single_admin` (56).

**W. The AI switch belongs to the new server at once.** *(owed by 4.6b)*
An empty server is filled from one vault in which AI access is on. The vault seals the switch to the new server in the same step, so that nobody can switch AI on again by deleting rows of the file.
*In `not_yet.json`:* No. *First half:* near 28. *Held today by* 1 test in 1 file, for example `test_r16_ai_anchor_marker` (107).

**X. Nothing waits for ever for something only the lost server had.** *(owed by 4.5)*
Boris' laptop holds back rows signed with Anna's new keys, which he had not confirmed yet; it also has an envelope for Carol, who is out, and a right given under an old key. The server that had all that is gone. After he accepts the start, none of it is waited for, asked about or refused again, and his next push goes through.
*In `not_yet.json`:* No. *First half:* near 27. *Held today by* 13 tests in 8 files, for example `test_r13_restore_lost_key` (314), `test_r13_restore_requeued_rekey` (692), `test_r13_sa3_rejoin_drops_lost_servers_holds` (86), `test_r18_m7_reseed_unknown_target` (37).

**Y. A session that was ended stays dead.** *(owed by 4.4 (s2), 4.5b, 4.6b)*
Boris signed out on a phone that was stolen, or changed his password. Then the server is put back, waits, gets a start, or makes his account anew when he is admitted. At none of these moments does the phone's old session work again. (`issued_before_account` on the server stays.)
*In `not_yet.json`:* No. p44 2.6 and test 9 for the start; the account made anew: no. *First half:* none. *Held today by* 3 tests in 1 file, for example `test_r13_token_from_before_the_account` (56).

**Z. The record of events stays readable and stops no sign-in.** *(owed by 4.4 or 4.5: **open question**)*
The record of events has lines signed with Anna's replaced key and lines of Dave, who has not come back. The page and the phone sign in all the same, and a member who may see the list sees these lines. p44 says only that no event is taken while the server waits; it does not say what a start does with the old ones.
*In `not_yet.json`:* No. *First half:* none. *Held today by* 3 tests in 2 files, for example `test_r18_deep_reseed_after_rotation` (54), `test_r19_audit_signer_not_rejoined` (65).

**AA. "You are not in the team", not "wrong password".** *(owed by 4.5)*
Carol was removed, or nobody ticked her. Her computer, signed in or new, tells her so. It keeps her copy, lets her save her own things to a file, and offers to ask to be admitted.
*In `not_yet.json`:* No. p44 test 21. *First half:* 18. *Held today by* 1 test in 1 file, for example `test_removed_member_device_refuses_fork` (162).

