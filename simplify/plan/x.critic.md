# Attack on the plan of package X (and L1)

Written 29 December 2026. It attacks `x.design.md` (same directory). Everything below was read in the code. "Run" means a small script or test of mine was run on tree `p32` (47c8b52); no tree was changed. "(e)" is a guess, "(c)" is counted. `V/` is `src/sezam/vault/`, `S/` is `server/app/`, `C/` is `core/src/`. The trees are in `/tmp/claude-0/s/307991339862/scratchpad/wp/`: `p41a` 50f5213, `p32` 47c8b52 (desktop), `p32ph` 6bb0114 (phone), `p32pg` 1dd09b8 (page). What was plainly wrong is put right in `x.design.md` and marked **(critic)**.

## The result

**The deletions hold, some of the repairs do not.** I found no deleted function an honest person needs *without* a loss. Three things must change before anybody builds:

1. **Two of the plan's own repairs would stop private items without any loss** (1.1 desktop, 1.2 page). Both are put right in the plan.
2. **After a loss one door still destroys something: "connect" on an empty server** (2.1). After it the shared items of that vault do not open. The door is there today too, but after X it is the only command left to try. The plan has a new repair for it (Repair 6).
3. **The list of commits is not green as it stood** (section 4). 15 of 27 commits have no red test, D6 and D1 break a test about texts, and C3 breaks 35 test files outside the random test.

The promises are named well: of 25 tests drawn, 24 rightly, one too narrowly. But 17 promises in files "read by nobody" were in no list (3.3).

---

## 1. Without a loss: who reaches a deleted thing and is stuck?

### 1.1 Desktop: a program that is too old believes the server lost data (run)
Dana's laptop is one release behind. The admin's newer program writes a kind of log record the laptop does not know. The core answers `bad_schema` (`C/teamlog/canonical.rs` 172-175, 187-190), and the laptop calls that `does_not_replay`.
- **Today:** only the team's changes wait. Three private items typed one after the other all reached the server.
- **With Repairs 1 and 2 as written:** the first arrives, then the flag "the server went back" is set, and the second and third stay on the laptop until somebody updates it. Dana reads a sentence about lost data that is false.
- The new start of 4.4 brings a new kind of record (`start`), so this would hit everybody who has not updated on that day.

**Put right in D2:** `does_not_replay` sets the flag only for `bad_prev` and `bad_seq` (`C/teamlog/replay.rs` 164, 168). A red test is named.

### 1.2 Page: a refused log would keep every private text in the browser (read; an existing test says it)
C2 wanted the page to refuse `POST /api/sync` also "while the log is refused". Four things refuse a log without any loss of the data: a damaged invitation, a damaged copy in the browser, a log of a newer version, a lying server. Today the private items go out in all of them (`webPersonalWrite`, app.js 12145; `webTeamLogJudges` 12173), and `test_inv7_web_unlock_never_blocked` asserts it in four states.

**Put right in C2:** `/api/sync` and `/api/sync/stage` are shut only after "no"; `/api/team-log` also while the log is refused.

### 1.3 Smaller
- **`_send_lost_rotation_again` (D2).** If only the call goes, `adopt_rotated_key_material` (`V/sync_client.py` ~594-600) runs on into `take_over`, and the device ends on keys its own log has retired. It must raise the sentence there. In the plan.
- **`follow-server` (D1).** `V/team_log_fork.py` 36-40 tells people to run it and goes only in D2, so for one commit people would be sent to a command that is not there. Moved to D2.
- **State `anchor_conflict` (D1).** Its way out is "forget-pin" today. The plan did not say what the person shall do instead; two tests of INV-7 ask for the words.
- **A desktop that joined by a link with a wrong `#g=`.** `pin_invited_genesis` (`V/onboarding.py` 40-50) puts the wrong name into the account's bundle, so the repair in D1 refuses it. It needs a new invitation, like page and phone (section 9, question 4). A name typed wrongly at `confirm-genesis` is not published, and the repair works there (run).

### 1.4 What I tried and found nothing in
| Story | What I looked at |
|---|---|
| Lost answer | a push, a removal, a role, a new password whose answer never came: `_push_checked`, `_requeue_lost_by_restore`, `_drop_rekeys_the_server_lost` are reached only with a server that is behind |
| Refused change | `_own_unsent_envelopes_the_log_gives`, `key_resend.py`; the page's `sealToRotatedMembers` while the log is slow |
| Two devices | two programs writing at once give no false "went back": number and row come together (P1, P2) |
| Former admin | `forget_superseded_own_keys` moves (4.1) and serves him; `_own_keys_the_log_names` |
| Removed and invited again | `_drop_access_removed_since` keeps its living test `test_r17_n8_removal_then_readd` |
| Away for months | the marks stay (L1); the phone's own archive while the log is slow ends with the next honest pull |
| A lying server | `to_send_again`, `send_again`, `confirmed_folders` (`V/resync_went_back.py`): only with a forged copy of a folder another device of mine made. The laptop's full resync then drops the folder; the phone and the saved copy still have it. Such a server could simply leave the folder out today |
| A bad item | "one bad item stops no removal" keeps 25 untouched tests in `test_r13_rekey_net` |

---

## 2. After a loss, with X done and nothing new built

### 2.1 "Connect" on an empty server takes the vault away from its team (run: `test_connect_empty`, `test_connect_lone`)
The server's machine is gone, a new empty one stands at the same address. The laptop's sync fails and changes nothing: right. The person then presses "connect" (`_server_connect_flow`, `cli.py` 552-745; window: `_handle_bootstrap`, `gui/server_connect_dialog.py` ~157). This way does not pass the door of Repair 2.
- The program says "Hotovo! Si administrátor. Dáta boli synchronizované." Zero objects were sent.
- The vault gets a **new account number** (`rebind_server_identity`, `V/crud.py` 2098). From then on its **shared items do not open**, also after lock and unlock. Private items open.
- An ordinary **member** gets the same: he "becomes administrator".
- Somebody alone without a log: also a new number and "synchronised"; the next push says "went back", and a full resync then empties the vault. All of it is in the saved copy.
- The way back is the copy `server-connect`, or for the member the old server and "connect" again.
- The new start (4.4 to 4.6) needs the same account numbers. This destroys its source.

The phone has the same path (`connectToServer`, `auth_service.dart` 1540; read only). The page shows only the first set-up (app.js 1193).

**Put into the plan:** Repair 6 in D1 (desktop, ~6 lines (e)) and P7 (phone), a red test, and a row in table 1.2.

### 2.2 Doors that Repair 2 left open
The plan named `/api/sync` and `/api/team-log`. An invitation posts to `/api/users/invite` directly (`create_invitation`, `V/sync_client.py` 288-306), so D3's own red test "an invitation posts nothing" could not have turned green. `/api/sync/stage` is the other one (`V/sync_push.py` 919, `V/key_change.py` 365). Both are in D3 now. Staying open on purpose: "AI off", the sign-in, a removal by `DELETE`.

### 2.3 Smaller
- `grant_member` (`V/revocation.py` 106-115) tells the admin "run 'sezam pull --full-resync' first": the opposite of the new sentence. Changed in D3.
- Page, "no" at a *fresh* sign-in: the vault does not open; "yes" opens it. Table 1.2 said "opens". Put right.
- `gate()` answers "went back" for ever if the flag stands and the device has no anchor; only a full resync ends it. Rare (e), not changed.

**Nothing else is overwritten or deleted, and every vault opens** with its own password on desktop and phone. I followed: the page's six posting places, the phone's `_push`, removal and password change under the flag, and the restored copy (D3).

---

## 3. Are the promises named rightly?

### 3.1 The draw
Drawn with the seed 20261229 out of 537 lines (367 owed, 170 lost with the code). **25 tests: 24 rightly named, and each is owed or still tested.** One too narrow: `test_sync_state_machine_restore_loses_another_accounts_rotation` stands under 3 and 27, but it was made because one line of the record of events, signed with a lost key, stopped *every sync*. Line 34 said only "no sign-in"; it says "and no sync" now.

**10 seeds (32, 49, 27, 66, 28, 19, 7, 68, 15, 40): all verdicts fit.** Seed 15 is guard W3. Seed 32 has no holder: a waiting re-key is dropped and a rename is gone without a word (`V/rekey_abandon.py`). Seed 21 and programs 16 and 135 are like it. `x.seeds.md` says so honestly; that code goes only with 3.3b.

All 367 owed tests stand in `x.owed.json` (c, none missing).

### 3.2 Then I read all 170 "lost" lines: three were wrong
- `test_team_log_web_pull` 254 and 271 hold that a **damaged or foreign copy of the log in the browser stops no sync**. No loss is in them, and the plan keeps that copy (`webKeptTeamLog`, app.js 11299). They live, unchanged.
- `test_r13_restore_item_under_lost_key` 93 holds a rule of `V/crud.py` 3498, which stays, not of `lost_log_key.py`.

### 3.3 The 37 files nobody had read: 17 names for the owed list
I read all 37 and ran 11 with D2 imitated from outside (`/tmp/claude-0/s/307991339862/scratchpad/xcrit/t/patch_d2.py`: nothing put back, no fork followed, no lost change of keys sent again): **19 cases failed, 57 passed**, 4 cases (the cut at every request) left out for time. The other 26 are only read. The files and their commits are in 5.5 of the plan. None of the 37 is in `x.owed.json`. To add to `was` in C1:

| Test | Line |
|---|---|
| `lost_key_change_goes_out_again` `test_without_consent_nothing_is_taken_and_nothing_sent` | 13 |
| same, `test_the_copy_the_command_names_holds_what_was_never_sent` | 13 |
| same, `test_cut_at_every_request_one_password_opens_it` | 5 |
| same, `test_a_folder_key_the_backup_does_not_have_stops_nothing` | 16 |
| same, `test_nor_does_the_folder_key_of_somebody_else` | 10 |
| same, `test_a_folder_that_waits_for_its_next_key_stops_nothing` | 18 |
| `lost_rotation_sent_again_sm23b` `test_a_lost_rotation_goes_out_again_under_the_kek_the_other_device_holds` | 10 |
| `r13_handover_after_a_lost_folder` `test_the_role_goes_over_without_the_lost_folders_key` | 16 |
| `r13_d14_sa_r4_lost_downgrade` `test_a_lost_downgrade_and_an_unsent_rename_end_synced` | 18 |
| `r13_lost_grants_listed` `test_the_full_resync_lists_a_grant_the_restore_took` | 22 |
| same, `test_a_grant_the_backup_kept_is_not_listed` | 22 |
| same, `test_a_folder_below_with_a_key_of_its_own_is_listed` | 22 |
| same, `test_a_grant_to_a_member_queued_for_removal_is_not_listed` | 18 |
| `r12_restore_loses_a_grant_shared_again` `test_a_restore_loses_a_grant_and_grant_access_shares_it_again` | 22 |
| `r13_i23_grant_changed_before_it_went_out` `test_it_goes_out_after_the_full_resync_a_restore_asks_for` | 22 |
| `org_recovery_in_one_request` `test_a_reset_after_the_server_went_back` (backup from before the shares were printed) | 11 |
| `r11_phone_export_keys` `test_a_full_resync_file_still_reads_after_the_next_sync` | 13 |

Without an owed line: `test_a_full_resync_asked_for_later_is_one_of_its_own` (it holds only a step of the old way). To look at in D3: `r12_n3_other_content_same_version` stays green in D2, but it sends from a restored copy, which D3 forbids (e).

### 3.4 Two lists with different numbers
"owed 13" in `x.seeds.md` and `x.tests-1.md` is line 10 of the plan, and so on from 13 upwards. The key stands in section 6 of the plan now.

---

## 4. Is each commit green by itself?

**No: L1-3, C2, C3, D1, D3, D6 and E2 were not, and 15 commits would be refused for want of a red test.** All are put right in the plan or have their instruction there.

### 4.1 No red test (process)
`scripts/commit_discipline.py` accepts "No fix:" only without product code. Without a red test were L1-4, L1-5, L1-6, D4, D5, D6, P2, P3, P4, P6, P7, P8, E1, E2, E3. The way out: the search test of E4 begins in L1 and grows by one line with each commit. L1-3, C3, D3 and E4 change the random test and need the lines "Oracle narrowed" and "Mutant" if an assert goes.

### 4.2 Texts that name a command that is gone
`test_r18_pending_states_name_real_commands` checks every command a text names. D6 deletes `team-log init` and changed no text. Places in p32:
- **Desktop, with D6:** `cli_team_log.py` 47; `V/revocation.py` 124; `V/sync_client.py` 320; `V/sync_common.py` 228, 234; `V/team_log_local.py` 1180; `V/team_log_state.py` 273; `V/team_migration.py` 277, 300, 450; `gui/team_dialog.py` 794; `gui/team_log_actions.py` 4; `src/sezam/authority.py` 475; `docs/AUTHORITY_MAP.md` 139.
- **Server, with E3:** `S/authority.py` 315; `S/routers/users.py` 48; `S/dependencies.py` 278, 288.
- **Page, with P4:** `i18n.js` 13-15, 426-428.
- **Phone, with P8:** `vault_service.dart` 990, 995; `sync_service.dart` 4255.
- **Documents:** `TECHNICKA_DOKUMENTACIA.md` 829; `DESIGN_TEAM_LOG.md` 686-738; `ZNAME_OBMEDZENIA.md` 54, 279.

The same for `forget-pin` (`cli_team_log.py` 164, 199; `V/team_log_state.py` 74) and `server reseed` / `server rejoin` (`cli.py` 878-929; `V/pending_states.py` 746, 857; `V/sync_common.py` 47, 336), all with D1.

### 4.3 Mutants on code that stays
| Mutant | Place (p32) | Decision |
|---|---|---|
| RL1, RL2, RL9, GW1, DC14, MD1, MD3 | several | a living file is named beside the deleted one: take the name out, then see that the living one still kills it |
| TE1 | `S/dependencies.py` 127 | stays (E2 keeps the line). New small test in C1: a token older than its account's row is refused |
| TL2 | `V/sync_client.py` 190 | point at `test_identity_rotation::test_another_desktop_of_the_account_takes_the_new_identity_over` (not run) |
| NX1 to NX4 | `V/crud.py` 3181, 3504, 3505, 3515 | live code. Move four small tests to `test_r13_rekey_net`, or delete `_waits_for_its_key` in D5 |
| NX5, NX7 | `sync_service.dart` `kept: heldBack`; `below_refused.dart` 81 | the phone's full resync stays until 4.3, so these stay too: give them a phone test without a lost key, in P6 |
| RL8, LS1r | `V/sync_resync.py` 116, 824 | the full resync stays: a test with a backup that has the same log, in D4 |
| LS1 | `V/pending_states.py` 458 | reached from number 0: same test as LS1r, or it goes in D1 with "rejoin" |
| EH2, EH3 | `V/sync_writers.py` 180, 173 | the line stays until 3.3b (4.1 of the plan). New guard in C1: a server that hides the end of the log |
| EH4 | `V/revocation.py` 846 | goes with `_queue_refused_grants` in D5; no list named that function |
| PC33 | `vault_service.dart` 2811 | live code on the phone. New test in P5: a phone that never held the root names the refused log |
| KC22 | `V/sync_client.py` 712 | live until rights are given only online (3.3): keep the test with another set-up, in D1 |
| KC42 | `V/key_change.py` 180 | I found only a loss that leads there (e): goes in D2, or gets a test |
| FW6 | app.js 11881 | live. Test in P1: a page that is opened again after a stored pull uses its copy |
| SA3, SA4 | app.js 7541, 7603 | point at the new guard W5 |
| SG26 | `V/own_text.py` 62, 72 (`_hung_here`) | live module, in no list of the plan. Its only killer goes in D1: a test with a folder deleted elsewhere, or the line goes |
| GK6, I72 to I76 | `V/sync_own_keys.py`, `V/key_change.py`, app.js | their lines go in D5 and P3 |
| FO14 to FO20 | `V/team_folders_home.py` | with `bring_team_folders_home` and `r13_i10` in D1 |
| HD1 to HD8, CD9, CD10 | `V/sync_pull.py`, `V/sync_reask.py`, `V/pending_states.py` | with L1-3 |
| MB1 to MB15, PR1 to PR6, LG7 | the random test | with the excuse each guards, in C3 |
| CD1 to CD8, CD11 to CD13 | the random test | the same, in L1-3 |
| SA1, SA2, SA5 to SA9 | the random test | "set aside" stays on the page: move their tests out of `r13_web_set_aside_held_not_lost` before it goes |

192 mutants (c) outside the deleted desktop modules name one of the 73 files; those not in the table sit on lines that go in the same commit (e: I judged them by their description).

### 4.4 C3 and L1-3: files outside the random test
39 test files (c, on p41a) name a removed step or program. Two only in a comment (`r13_i12_rekey_a_dead_desktop_left`, `r12_known_open`); two only call the L1 step (`public_ci_stateful_seeds`, `review8_sm_sibling_rekey_171717`). **The other 35 turn red in C3 as it stood**, though 5.1 says that nobody deletes a file before the commit that deletes what it tests.

- **Go whole (5.1), 19 files:** `r12_full_resync_keeps_keys_the_log_names`, `r12_seed120504_off_waits_...`, `r12_seed120504_rejoin_...`, `r13_d13_sae1_...`, `r13_d15_sa_lost_rekey_record`, `r13_f1114_...`, `r13_i18_...`, `r13_i19_...`, `r13_i25_...`, `r13_one_way_handover_...`, `r13_phone_sign_in_waits_for_a_rotation`, `r13_refused_grant_...`, `r13_remade_grant_...`, `r13_stale_reseeder_...`, `r13_web_set_aside_...`, `r13_x1_...`, `r18_h1_sibling_fork`, `r19_audit_signer_...`, `reseal_after_archive_pruned`.
- **Stay and change (5.2), 9 files:** `r12_former_admin_...`, `r13_i21_...`, `r13_lost_grant_key_rekeyed`, `r13_phone_sign_in_waits_for_the_log`, `r13_refused_envelope_...`, `r13_sign_in_waits_...`, `r13_waiting_rotation_...`, `rekey_rebase_waits_...`, `removed_member_device_...`.
- **In no list, 7 files:** `g11_second_admin_scripted_r16z`, `r13_handover_signs_the_record_a_forger_signed`, `review10_stateful_seeds`, `r12_restore_loses_a_grant_shared_again`, `r13_lost_grants_listed`, `web_delta_after_restore_ci44293105454`, `web_phantom_refused`.

The way out in the plan: the steps lose only `@rule` and live on as plain methods in `tests/old_loss_steps.py` until the last caller goes (E2).

### 4.5 The rest
- **E2 and the core.** The core refuses fields it does not know. Desktop, page and phone still send `forgotten`, `left_earlier_log`, `withdrawn`, `given_up` (empty) after D2, P1 and P5. The last callers and the core must therefore change in one commit: `V/team_log_local.py` 391; `V/team_log_state.py` 503; app.js 11155, 11169, 11247, 11983; teamlog.js 205, 220; `team_log.dart` 488, 533; `team_log_client.dart` 335, 727; `vault_service.dart` 1356, 1376; `sync_service.dart` 3432, 3778.
- **E2 and the nightly run.** `.github/workflows/tests.yml` 303 names `tests/test_inv2_restore_within_append.py`.
- **D1.** `ENVELOPES_WAITING_FOR_REJOIN_META` is still written until D6 (`V/sync_push.py` 925-976).
- **P3.** Five living functions of app.js call `webLostSuccessors`, `webRemovedAndBack` or `webLostKeysReplaced`: `sealToRotatedMembers` 4552, `webGrantsWithoutKey` 4626, `buildWebRekeyBatch` 5156, and lines 9620 and 9636. `x.phone-page.md` 3.2 lists them, the row in the plan did not; it does now. A forgotten one fails only when a person reaches it.
- **P8.** `docs/METRICS_RATCHET.json` names `_openThroughOwnArchive`. The desktop's twin `_open_through_own_archive` (`V/dek.py` 442) was in no list; decided in D5.
- **Documents that name deleted tests:** `TECHNICKA_DOKUMENTACIA.md` 921, 1434; `CORE_UNIFICATION.md`; `DESIGN_TEAM_LOG.md` (6); `ZNAME_OBMEDZENIA.md`; `S/authority.py` (4); `S/team_log.py`; `src/sezam/authority.py` (5).

---

## 5. What I am not sure of
- Page and phone I read and did not run, but for what `x.phone-page.md` and `x.guards.md` had run.
- D2 was imitated, not built. My imitation raises the refusal of a lost change of keys in a slightly wrong form; four of the six failures in `lost_key_change_goes_out_again` name that. By reading, these tests need the change to be sent again, so they fail with the right form too.
- The mutants: I read where they sit and what they name, I did not run them.
- 26 of the 37 files were only read.
