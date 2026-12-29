# L1 and X: the build plan

Written 29 December 2026 from eight deliveries (`x.desktop`, `x.phone-page`, `x.core-server-random`, `x.tests-1`, `x.tests-2`, `x.guards`, `x.seeds`, `x.diary`, all beside this file). None is missing. Where two of them disagreed I read the code; those decisions are in 1.4. Nothing was changed in any tree.

**L1** = marks of deleted items are never cleared any more, so everything that served the clearing goes. **X** = the old recovery after a loss of server data goes; the user said yes on 29 December ("áno, môžeš").

**Words.** *Loss*: the server was put back to an older backup. *Log*: the signed list of team changes. *Kind A*: only items were lost, the log is the same. *Kind B*: the newest log records were lost too. *Flag*: the note "the server went back" on a device (`SERVER_ROLLBACK_META`). *Full resync*: the device takes everything from the server again, after saving a copy. *Re-key*: a folder gets a new key after a removal. *The pair*: "add him and remove him" in one step, for somebody the log never named. *New start*: what 4.4 to 4.6 will bring instead.

**Trees and lines.** `V/` = `src/sezam/vault/`, `S/` = `server/app/`, `C/` = `core/src/`. If nothing else is said, desktop lines are those of `p32` (47c8b52), page `p32pg` (1dd09b8), phone `p32ph` (6bb0114), server and random test `p41a` (50f5213). "(c)" counted, "(e)" estimated, "(run)" tried in a program, by me or by the reader.

---

## 1. In one page

### 1.1 What goes
Every device stops repairing the server. No program puts log records back, follows a second branch of the log, sends lost keys or items again, makes a lost re-key or grant again, fills an empty server, joins again with an old id, or forgets the pinned log. The commands `sezam server reseed`, `sezam server rejoin`, `team-log follow-server` and `team-log forget-pin`, the same buttons on page and phone, and the server's routes `/api/team-log/restore` and `/api/auth/rejoin` go. So does the clearing of delete marks. About **9,300 lines of program (e)** for both packages, 73 Python test files and 13 Dart test files (c).

### 1.2 What a person sees after a loss until the new start is built
| | Desktop | Page | Phone |
|---|---|---|---|
| **Says it** | yes, at every pull and push, one text (below) | yes, asks "take the server's older state?" | yes |
| **Opens** | always, with today's password, without the server | with the password the server now knows | always, without the server |
| **What was typed before and after** | stays, can be read and edited | stays in the browser, also after "yes" and after a sign-out | stays |
| **Sends** | nothing (new: today it puts the log back, and has three holes, 3.3) | nothing after "no" (new: today it goes on sending) | nothing (new: today it puts the log back) |
| **Full resync, kind A** | works: first a saved copy that opens, then the server's state. Afterwards the device sends normally | the same after "yes", with a file to keep | the same |
| **Full resync, kind B** | refused, no copy left behind (new: today one more file at each try) | after "yes" only private items show, until the new start | refused |
| **A new device** | signs in, has the state of the backup, goes on working | the same | the same |
| **Somebody who joined after the backup** | reads and types, cannot sync | is signed out; his text stays in the browser | reads and types, cannot sync |

The one text: *"The server lost data (it was restored from an older backup). Nothing of yours is gone: this device keeps everything, and you can go on reading and typing. It sends nothing until your admin has made a new start. Do not delete this vault."* For the admin one sentence more, before he takes a full resync: *"The new start reads this vault. Do not take the server's older state first."* For kind B on the page: *"...then this browser shows only your private items until your team starts anew. Do not clear the site data."*

**Honestly:** in kind B a team stands still until 4.4 to 4.6a are there. Nobody is locked out of his own items and no text is lost, but nobody can share or sync. That is right only because nobody uses Sezam yet and nothing is released before the rehearsal.

### 1.3 What stays
"The server went back" is still noticed by all three programs. The full resync stays until 4.3, and so do the saved copy, "AI off", the server's backup and `restore` command, the information file, "the database is not whole", `allow-key-reset`, `rekey_trash` and `reseal_plan` (until 4.2b), and every refusal of a log that does not continue the known one.

### 1.4 Where the deliveries disagreed, and what the code says
1. **`keep_of_a_writer_out` (`V/resync_went_back.py` 85, called `V/sync_resync.py` 858) stays**, against `x.desktop` row 39. I tried it (run), with no loss anywhere: Carol sends an item in the very second in which Anna's second computer removes her. Anna's laptop has the item, the new folder key misses it. With the function a full resync of the laptop sends it again and everybody has it. Without it the laptop drops the only copy anybody accepts, and it stays away from Anna's second computer and from Dave too. The page's twin `webHeldOfWritersOut` (app.js 9993) stays too.
2. **The pair stays until 3.4 in all three programs**, against `x.desktop` row 22, `x.core-server-random` 3.1 and `clean-start.md`. An admin can remove an account that was approved but never entered into the log (`_remove_unnamed`, `V/revocation.py` 925; page app.js 5041-5083). Without the pair a "member.add" still waiting on another device of the admin would be taken later and make the removed person active again (`S/team_log.py` 436-496). About 40 lines on the page and 60 elsewhere (e) stay.
3. **`_send_lost_rotation_again` (`V/sync_client.py` 605-676) goes**, against `clean-desktop.md` list 2 no. 10. It only runs if this device's log retired the server's keys, and that needs a loss of kind B, where it can no longer succeed. Instead the sentence comes *before* any question for a password.
4. **The page does not take an older log after "yes"**, against the trial of the guard builder. A server that lies could undo a removal that way, and the SPEC says a device goes on only if the server's log continues its own. Hence the honest text of 1.2 and line 35 of the owed list.
5. **The page posts in six places, not one** (app.js 4579, 9058, 9329, 9872, 9964, 10060; counted). So the stop belongs into the one function under all of them, `apiFetch` (8762), not into `postWebObjects`.
6. **`fork::readmitted` (`C/teamlog/fork.rs` 272) moves, it does not go.** `C/teamlog/replay.rs` 514 needs it: without it an ordinary "let him in again" silently ends all public links of that person.
7. **`forget_superseded_own_keys` (`V/lost_log_key.py` 97) moves** to `V/sync_collect.py`; it serves somebody who was admin for a while. **`taken_over` (`V/sync_resync.py` 511-525) goes:** only `key_resend.send_as_own` ever made such a row (I searched for its writers), and that goes. Its mutant KC43 goes with it.
8. **"The log has retired this account's key" on the server** (`S/dependencies.py` 95-110, 160-197, 237-251 and four more files) is dead after X, but it decides who gets in. It does not go in X; 4.4 (part s2) takes it out together with the accounts.
9. **`test_r13_i18_member_the_backup_does_not_know` goes whole**, against `x.phone-page` 8.2: "removed and invited again" needs an admin's device that still sends after the loss, and after X there is none.
10. **One new test W5** replaces the 11 tests of `test_r13_web_set_aside_held_not_lost` (447 lines); ten of them test only the judge of the random test.

---

## 2. L1 in six commits
**Start:** 3.1b, 3.2 (desktop, page, phone) are joined. Two files must *not* come back when those branches are joined: `tests/test_review10_gc_clock_workers.py` and `tests/test_review10_gc_keeps_trashed_write_acl.py`. Then run the 25 saved programs that live on **once**, before the first commit; otherwise nobody can say later what broke one. One person, nothing beside it.

| # | Commit | What | Green because |
|---|---|---|---|
| **L1-1** | The diary | Ready: `bea0fa5` in tree `l1d`, five files, -3,634 / +223 (c). `docs/ZNAME_OBMEDZENIA.md` 4,256 to 814 lines. Join by hand: the limits that 3.1b (five), the phone (five) and the page (one) added to the old text. | documents only |
| **L1-2** | Guards | Ready: `1c2279d` in tree `xg`, four test files, +903, 27 cases, green on 50f5213 and, each program on its own tree, on the four trees not joined yet (`test_marks_stay` was not tried there). Add **W2, W3, W4** (2.2) and point mutant AO1 at `test_review14_ai_off_anchored::test_an_unreachable_server_does_not_hold_back_the_brake`. | no program changes |
| **L1-3** | Tests let go of the clearing | Random test: steps `gc_tombstones` 4137-4151 and `zeroed_list_after_a_410` 4047-4103 (its promise is W2), the lie `gc_floor` 344, 3506-3545, 3687, the trigger `gone` 3733-3815, and every excuse that says "cleared". All 60 seeds of the random test and the programs that need a step of L1. `tests/legacy_gc.py` (58 lines) and what only it feeds. | the server has not cleared anything since 50f5213; these tests made the state by hand |
| **L1-4** | The server's number line | `S/upgrade.py`: `FIRST = 2`, step 1 goes, a lower number gets the sentence of clean-start section 1; the same line in `S/restore.py` `check`. The tests of the engine move onto one made-up step. Taken over from L3b, because L1-5 is the first commit that changes a server table. | ~8 new lines, ~35 gone (e) |
| **L1-5** | The server lets go | See 2.1. | clients read a missing floor as 0 (checked in all three) |
| **L1-6** | Core and all programs, **one commit** | See 2.1. | the core refuses an unknown field and demands `gc_floor_seq`; if one caller is forgotten, that program cannot sync at all |

### 2.1 The places
**L1-5, server (p41a).** `S/routers/sync.py` 1188-1214 (what is left is `_number_allowed(obj.version, 0)`), 1765-1783, 1867; `S/models/schemas.py` 586; `S/errors.py` 44-46, 78; `S/database.py` 261-292 (table `collected_objects`, columns `gc_floor_seq`, `gc_clock_ms`, `gc_clock_wall_ms`) and 703; **`S/whole.py` 116-125 in the same commit, or the server does not start**; `S/unsigned_fields.py` 49, 170, 194, 203, 508, 688; `tests/schema_double.py`; the three inserts in `test_s1_upgrade` 33, 197 and `test_s1_upgrade_mariadb` 75. *Other 410 answers stay* (an invitation or link that was used or ran out): `S/routers/users.py` 111-122, 455, `S/routers/auth.py` 882-903. Never replace by the number.

**L1-6.**
- **Core:** `gate.rs` 25-50, 78, 108-114, 149-186 (`gone`, `Gate::FromZero`, `gc_explains`, `live_state_hash`); `pull.rs` `against_held` 192-207; `json.rs` 63, 101, 171, 196. The next cursor becomes the higher of `max_commit_seq` and `last_seq`. **`head_commit_seq` stays in the reply:** it shows that a server went back. Vectors cut: `rollback_gate` (17 cases), `next_cursor` (9), `not_served` (9), `lost_by_server` (11).
- **Desktop:** `V/sync_pull.py` 57, 64-70, 187, 204-219, 225-226, 297-298, 336, 356, 394-395; `V/sync_reask.py` 104-129, 137-156 (`without_collected`; the rest stays until 4.3); `V/sync_apply.py` 165-173; `V/sync_resync.py` 715, 1040-1045; `V/sync_push.py` 691-717, 811-830; `V/sync_client.py` 126; `V/pending_states.py` 815. **`_RekeyRebasedOnCollected` (`V/sync_common.py` 538) lives** and gets another name: a re-key also meets a newer copy without any clearing.
- **Phone:** `database_service.dart` 216-283, 1027 `buildOnNamedCopy`; `vault_service.dart` 2264 `keepOverCollected`, 2409, 3621; `sync_service.dart` 227, 1313-1325, 2335-2383, 2422, 3024-3075, 3152, 4422. `auth_service.dart` 2626 stays (an invitation).
- **Page:** app.js 2622-2654, 3404-3410, 3710-3716, 3786, 4274, 4305, 6668, 9410-9412, 9499-9509, 10561-10606. `web/static/js/vendor/sezam-sync-core.js` is **built again**, never joined by hand.
- **Mutants** of the deleted lines go in the same commit.

**What the reviewer of L1 looks at:** (a) no caller of `gate`, `next_cursor`, `against_held` forgotten (`docs/CORE_CALLS.json` lists them); (b) a device that was away 200 days learns of a delete and keeps its unsent text; (c) a list from 0 deletes nothing; (d) the text "deleted and cleared away" is in no program.

### 2.2 The tests to write in L1-2
- **W2** (programs 51, 52). Boris was the admin for a week and is a member again. The server sends a list from 0 that leaves a folder out. In three syncs his desktop keeps the folder, says so, seals nothing again and sends nothing of it. The page shows the same after a reload.
- **W3** (seed 15). The server sends a share but keeps back its key. The pull goes through, the share is not stored, the next honest pull brings both. The guard is one `if` in `V/sync_apply.py` (about 584); no test and no mutant names it today.
- **W4** (seed 59; page and phone). A folder comes a moment before its key is in the log. No error stops them; the next honest pull shows it without a full resync.

### 2.3 Seeds and saved programs, both packages
- **71 seeds** (c). All go: 60 of the random test in L1-3, 11 of `test_inv2_restore_within_append` with that file in E2. A seed is only a number; once a step is gone it plays another story. Two more stand in the random test itself (9319, 9341).
- **135 programs** (c): 106 go, 18 stay as they are (9, 11, 15, 36, 60, 72, 74, 81, 85, 86, 104-108, 119-121), 7 are shortened and already ran green (28, 35, 54, 57, 58, 75, 97), 4 become W1 and W2 (51, 52, 61, 62). 54 need a step of L1, 104 a step of X, 41 both. L1-3 takes out the 49 programs with an L1 step that are to go; C3 the other 57.
- 18 test files load a program by its name; `x.seeds.md` section 6 says for each what becomes of it.

---

## 3. X in 21 commits
**Start:** L1 is joined and CI is green. One person makes C1 to C3. Then two builders work side by side: **D** (desktop) and **P** (page, then phone). One person makes E1 to E4. Each commit is green alone and gets its own review.

**The rule for every commit:** first the calls, then the module. The mutants, the ceilings in `docs/METRICS_RATCHET.json`, the names in `docs/AUTHORITY_MAP.md`, `src/sezam/authority.py` and `S/unsigned_fields.py` that point at deleted lines go in the same commit. 140 entries of `scripts/mutants.py` point at the desktop's modules (fork 50, lost_rekey_record 30, resync_went_back 30, key_resend 10, reseed 8, others 12), 150 at page and phone (c). A mutant of a line that moves, moves along. **The reviewer of each commit holds every deleted test, name by name, against its verdict in `x.tests-1/-2.md`, and each owed one against `was` in the list of section 6.**

### 3.1 The common start, one person
| # | Commit | What is in it | Size |
|---|---|---|---|
| **C1** | Guards, helpers, the list | Git tag **`before-old-recovery-goes`** on the commit before. The helpers of 5.4 move into support files; one helper founds a team in a test (25 files call `found_team_log`). New guards, all green today: **W1**, **W5**, **W6** (below), "the reader keeps the item of a writer who was removed" (the script I ran, `/tmp/claude-0/s/307991339862/scratchpad/xplan/test_x2_writer_out.py`), "let in again, his public link still opens", G4 to G6 and R5 of `x.desktop.md` section 8. `tests/model/owed.json` with its test (section 6). **No line of the program changes.** | tests, ~600 new (e) |
| **C2** | The page sends nothing after a loss | One door in `apiFetch` (app.js 8762): each `POST /api/sync` without `check_seq` gets the last commit the page knows, so the server answers 409 (`S/routers/sync.py` 612); after "no", or while the log is refused, the page itself refuses `POST /api/sync`, `/api/sync/stage` and `/api/team-log` until a pull fits. The text stays in the queue. New sentences `sync.rollback_confirm`, `sync.pending.waits_for_team_log`, `sync.import_unsent_help`, both languages. **Red first:** "after 'no' nothing on the server changes", with a backup of the same log. (With a shorter log, case 3 of `x.guards/test_after_x.py`, it is green from P1 on.) | ~15 new + texts |
| **C3** | The random test lets go | Out: the steps `server_restore` 4158-4211 (old form), `operator_loses_the_log`, `..._and_a_device_reseeds`, `user_forgets_the_pin`, `member_forges_a_restore_of_the_lost_log` 5586-5866, their helpers, and the excuses of `x.core-server-random.md` 4.2 (about 1,000 lines, mostly permissions "this may fail after a loss"); 22 scripted tests that need these steps; 57 programs. (The 11 seeds of `test_inv2_...` go with their file in E2.) In: a new step **`server_restore`**, only backups with the *same* log, about 60 lines (e). It checks: everybody still opens; what was typed is on the device or in the saved copy; page and phone changed no table of the server. For the desktop this last check is switched on in D3. **Stays untouched:** `server_lies_about_the_log`, `the_server_log_follows_the_rules`, `every_device_holds_one_log`, `no_device_loses_key_material`, `ai_stays_off`. | -1,100 / +60 (e) |

**W1** (programs 61, 62; until 4.3): the file the phone saved before the full resync holds an item signed with the *earlier* key, and an import brings it back. One more check in `mobile/test/phone_resync_after_restore_rotation_test.dart`. **W5** (until 4.3): typed on the page, password changed elsewhere, server back to a backup with the same log, "yes", the old password given: the text is sent. Beside `test_web_set_aside_records_272` line 181. **W6** (until 3.4): somebody approved but never entered into the log is removed; a "member.add" for him that comes later does not bring him back. Desktop and page.

### 3.2 Side by side: is it safe?
Yes. **D** touches only `src/sezam/` (not `teamlog.py`) and the tests of the desktop. **P** touches only `web/`, `mobile/` and tests named `*web*`, `*page*`, `*phone*`, with `tests/web_tab.py` and `tests/three_programs.py`. Both leave the core and the server alone until E2 (but for two texts in D1), so every mixed state works: a page that still puts the log back only makes a desktop find it whole. Neither touches `tests/test_sync_state_machine.py` except D3 for one switch. Shared are only the lists: `src/sezam/authority.py`, `docs/AUTHORITY_MAP.md`, `S/unsigned_fields.py`, `docs/METRICS_RATCHET.json`, `docs/CORE_CALLS.json`, `scripts/mutants.py`. Each builder changes only his own lines there, and **one person joins them** after each pair of commits. Two full test runs at once are the most this machine carries.
Six test files belong to both (`r16_fork_following`, `r13_passed_rotations_rule`, `r17_l_restore_parts`, `team_log_fork_follow_vectors`, `inv8_forget_acts_only_on_lost`, `r13_fork_given_up_follow_server`): each builder takes out his half, E2 deletes what is left.

### 3.3 Builder D: the desktop, about 3,970 lines (e; 2,885 of them counted in twelve modules)
| # | Commit | Goes | Must be in the same commit | Size (e) |
|---|---|---|---|---|
| **D1** | The commands | `V/reseed.py`, `V/team_log_forget.py`; `cli.py` 849-919 (the group `server`), `cli_team_log.py` `follow-server`, `forget-pin`; the outbox kind `reseed`; the states `server_reseed`, `envelopes_wait_for_rejoin`; `bring_team_folders_home`; the parameter `team=` of `fold_personal_tree_keys` | **The repair of `confirm-genesis`** (`cli_team_log.py` 133-170, ~3 lines): a confirmed name of the log may be replaced as long as the device holds no log rows, no `GENESIS_META` and no `ACCOUNT_ANCHOR_META`. Without it somebody who typed the code of an old invitation never syncs again. All texts of `x.desktop.md` 4.3; `docs/EMERGENCY_KIT.md` 50, 63 (a test checks each command in it); `README.md`; `S/restore.py` 39-45; `S/dependencies.py` 167 | 980 |
| **D2** | The log is no longer put back | `V/team_log_fork.py`, `V/team_log_withdrawn.py`, `V/log_put_back.py`; `V/team_log_local.py` 381-387, 402-411, 473-546; `V/sync_push.py` 540-548, 642-652; `V/sync_client.py` 299-306, 605-676; the state `team_log_fork_waits`. `full_resync_refusal` becomes `full_resync_blocker()` in both callers | **Repair 1:** a refused log (`went_back`, `differs`, `does_not_replay`, `log_gone`, `other_genesis`) sets the flag if this device holds log rows. **Repair 4:** the full resync asks for the log *before* it writes the copy (`V/sync_resync.py` 650). **Repair 5:** the sentence before any question for a password. The known limit "a refused record shown later" goes into `docs/TECHNICKA_DOKUMENTACIA.md`. To the core still `withdrawn=[]`, `forgotten=[]`, `left_earlier_log=False` | 880 |
| **D3** | Nothing is sent again | `V/sync_push.py` 147-263; `_requeue_lost_by_restore`, `_resend_audit_lost_by_restore` | **The restored copy keeps its place:** `mark_copy_before_rollback` and `_forget_server_that_went_back` (`V/snapshots.py` 493-531), the marking in `V/saved_copy.py` 51-54, 65-77 go *here*, or a restored copy sends an audit record whose parents are lost and **no new device ever finishes its first sync again** (run). **Repair 2:** `_request` refuses `POST /api/sync` and `/api/team-log` while the flag stands; ten places post there, and `bring_home` and `bring_removed_members_folders_home` do so at the end of *every* push without naming the last commit. Switch in the random step on; case 1 of `test_after_x.py` is green from here | 230 |
| **D4** | The full resync only takes | `V/key_resend.py`, `V/resync_went_back.py`, `V/lost_grant_keys.py`; `V/sync_resync.py` 287-398, 434-499, 511-525, calls 716-988; `cli.py` 960-973; notes "replaced at rejoin" | Moves (4.1): `accepted_copies`, `keep_of_a_writer_out`, `resend_refused` with `kept_sent` | 780 |
| **D5** | A re-key is never made again | `V/lost_rekey_record.py`, first half of `V/lost_log_key.py`, `V/unnamed_removal.py` without the pieces of the pair; `finish_lost_key_rekeys` with its three callers; the parameter `lost` in `V/crud.py`; `puts_back`, `removed_and_back` | Moves (4.1): `forget_superseded_own_keys`, `refuse_half_a_removal`; one line stays in `V/sync_apply.py` 619 and `V/sync_writers.py` 165. `_remove_unnamed` stays without its first line (939) | 700 |
| **D6** | Accounts the server does not know; old teams | `V/rekey_absent_accounts.py`, `V/sync_push.py` 925-976, `V/team_log_local.py` 918-936, notes of the rejoin; moving an old team into the log (`V/team_migration.py` 38-57, 86-260, 539-569) | nothing | 400 |

**Why this order:** the fork uses `withdrawn` and `unnamed_removal`, `reseed` uses `key_resend`, `lost_rekey_record` uses `unnamed_removal`. **Look hardest at D3** (a mistake closes the door for new devices) **and D5** (it takes conditions out of ordinary re-keys; run `test_r13_edit_vs_move`, `test_r13_grant_key_readmit`, the whole of `test_guard_an_ordinary_week`).
**Red first:** D1 "a wrong name of the log can be replaced, with a log it cannot"; D2 "only the log lost: the second push sends nothing", "three full resyncs, not one new file", "the sentence comes before the password"; D3 "removal, role, invitation and the end of a push post nothing while the flag stands".

### 3.4 Builder P: the page about 1,150 lines, then the phone about 2,075 (e)
| # | Commit | Goes | Stays or changes |
|---|---|---|---|
| **P1** | Page: fork, putting back, "follow the server's log" | `followWebTeamLogFork`, `restoreWebTeamLog`, the banner "team changes set aside", the fields `sent`, `withdrawn`, `set_aside`, `given_up`, `lost_rekeys` of `team_ledger` | `syncWebTeamLog` is left with: refuse, nothing new, or fetch the rest. ~35 lines less |
| **P2** | Page: "forget the pinned log", both entrances | the dialog, `forgotten_team_genesis`, 14 texts | the refusal says what to do about a damaged invitation: *"Ask your admin for a new invitation under another user name"*, because the removed account keeps the old name (`S/routers/users.py` 76-183, unique) |
| **P3** | Page: keys the server lost | in `rekeyWebOverLostKeys` (app.js 11578) the parts "the log names a key nobody has" and "lost re-keys"; `webLostKeyRekey`, `webLostSuccessors` 4978, `webRemovedAndBack` 5016 | the third part (folders in `team.stale`, that wait for a re-key another device never finished) lives, under a new name, until 3.3c. `webHeldOfWritersOut`, the pair with `TL.removalKeys`, `webGrantsWithoutKey` 4610 stay |
| **P4** | Page: organisation without a log; the rest of `teamlog.js` (~155) | `renderWebNoTeamLog` 11693, `team.no_log_*` | 3.1b gave the same banner a second job (`team.unusable_key`): that half stays under another name |
| **P5** | Phone: fork, putting back, making again, "follow" | `_followFork` 1043 and its neighbours in `team_log_client.dart`, both tiles, the dialog (107 lines) | `nextBody`, `signRecord` move to `mobile/test/support` |
| **P6** | Phone: "forget" | the tile, `sezam_forgotten_team_genesis`, `forgotten_log_resync` | as P2 |
| **P7** | Phone: joining again | `rejoinServer` (`auth_service.dart` 3852-3942), outbox kind `rejoin` | `AccountLostOnServerException` stays; new sentence: *"The server does not know your account: it was restored from an older backup, or you were removed. Everything stays readable here. Keep this phone; you can export your own items."* |
| **P8** | Phone: the notice about a missing log, the own archive | `_openThroughOwnArchive` (`vault_service.dart` 695, 87 lines) | the full resync after a refused log says why it cannot work instead of offering it |

24 texts of `i18n.js` end in both languages. **Red first:** P1 and P5 "nothing goes to `/restore`" (case 2 of `test_after_x.py`). P2 to P4 need P1; P6 to P8 need P5.

### 3.5 The common end, one person
| # | Commit | What |
|---|---|---|
| **E1** | The audit record `rekey` and the mark of a removal in a new key's archive id | the page's writer (app.js ~5422-5475, `removalArchiveId` 8923, used 5029 and 5173). The desktop's reader fell in D5 |
| **E2** | Core and server | **Core ~830 lines (e):** `fork.rs` 305 without `readmitted` (moves to `replay.rs`), `fork_follow.rs` 219, `passed_rotations`, in `C/server.rs` 16-240 and 449-496. Then the core drops the arguments `forgotten`, `left_earlier_log`, `withdrawn`, `given_up`: never before all programs stopped sending them. Vectors whole: `team_log_fork` 59, `_fork_follow` 24, `_restore_parts` 7, `_passed_rotations`. **Server ~590 (e):** `/restore` (`S/routers/team_log.py` 81-87, `S/team_log.py` 713-979 and the `restore`, `history`, `whole` branches at 42, 262-349, 359-390, 436-496, 679-691), `/rejoin` (`S/routers/auth.py` 379-491), the refill half of `/api/bootstrap` (232-352), `S/identity_archives.py` `restore`. **Must stay:** `_refuse_superseded_recovery` 618, `_removals_of_unnamed` 551 without `restore`, `rebuild_write_acl` 177, `core_rule`, `_remember(stale)`, `issued_before_account`, `resolve.rs`, `rotated.rs`. The page's core is built again |
| **E3** | An organisation of several people without a log | `no_log_founder` (`S/authority.py` 312-327), `S/dependencies.py` 116-135, 271-291, 409, `S/routers/users.py` 29, 189, 191, `S/team_log.py` 256-259, 518-528, `admin_code` in `S/routers/sync.py`. `lone_account` stays until F. ~210 lines (e) |
| **E4** | The last look | `x.guards/test_after_x.py` goes into `tests/`; its fourth case now says "only private items show, the shared ones come back with the log". The random step gets backups with a *shorter* log: the run ends there with "says it, opens, keeps, sends nothing". A search test: no text of any program or paper names `reseed`, `rejoin`, `follow-server`, `forget-pin`. The 37 unread files of 5.5 and the 25 programs run once more. Texts in `docs/DESIGN_TEAM_LOG.md`, `CORE_UNIFICATION.md`, `SYNC_SINGLE_SOURCE.md`, `tests/model/RULES.md` |

**The proof that it can work:** all 27 guards stayed green after a trial in which the functions of eleven desktop modules did nothing, both routes were gone and page and phone repaired nothing (run by the guard builder; the core was not changed in that trial).

---

## 4. Calls that serve another case too

### 4.1 What moves or stays, and which package ends it
| What | Other case, without any loss | New home | Ends in |
|---|---|---|---|
| `full_resync_blocker()` (calls `cli.py` 3203, `V/sync_resync.py` 637) | every full resync: a device away for long, a damaged row | the client's own method, exists | stays |
| `accepted_copies` (10 lines) | feeds the list "the server no longer has these" | `V/sync_resync.py` | 4.3 |
| `keep_of_a_writer_out` (~50) | an item sent in the second of its writer's removal, then a full resync of an admin's device (1.4 no. 1). Its clause about lost folder keys goes | `V/sync_resync.py` | 4.3 (3.3a makes new cases impossible (e)) |
| `resend_refused` + `kept_sent` (29) | a member forged a move of my item: every device refuses his copy, mine must send the good one or new devices never see it | `V/drop_refused.py` | the way out in 4.2 ("Send mine again"), the code in 4.3 |
| `forget_superseded_own_keys` (66) | admin for a while, his new folder key was refused; without it the server refuses *every* later push | `V/sync_collect.py` | 3.3b |
| one line of `goes_with_their_rekey` | laptop gives Bob a folder, desktop removes Bob in the same minute | in place, `V/sync_apply.py` 619, `V/sync_writers.py` 165 | 3.3b |
| the pair: `_remove_unnamed`, `refuse_half_a_removal` (8), `teamlog.removal_keys`, core `removal_keys`, server `_removals_of_unnamed`, page `webTeamRekeyPlan(..., true)` with `TL.removalKeys` | an account approved but never entered into the log is removed (1.4 no. 2) | `V/revocation.py`; the others in place | 3.4 |
| the second half of `confirm-genesis` | the code of an old or foreign invitation was typed | `cli_team_log.py` | F (then the invitation names the log itself) |
| `fork::readmitted` (20) | somebody is let in again: his public links live | `C/teamlog/replay.rs` | 3.4 |
| page: the `team.stale` part of `rekeyWebOverLostKeys`, `keysMadeOverLost` | another device of the admin died between the removal and the re-key | in place, new name | 3.3c |
| page: `webHeldOfWritersOut` 9993 | as `keep_of_a_writer_out` | in place | 3.3c |
| page: `webKeptTeamLog` 11299, `webPinnedTeamGenesis` 10815 | a damaged copy of the log; the name of the log from the invitation | in place | 4.5 builds on it; F |
| page: the banner `team.unusable_key` | a member's public key takes nothing (3.1b) | new name | stays |
| phone: recognition of a lost account | also: the account was removed | in place, new sentence | 4.5b |
| phone: `teamLogSignInRefusal` 480, own private root in the full resync | a wrong log at the sign-in; a member's root not sent yet | in place | stays; 4.3 |

### 4.2 Live neighbours the deletion comes close to. They look old. They stay.
`_own_unsent_grants` `V/sync_resync.py` 400 (3.4), `_writes_to_reseal_on_retired_keys` 70 (3.3b; only its parameter `lost` goes), `_restore_own_dek_wraps` 501 without `taken_over`, own root sent again 736-742 and 799-804, `_not_there` `V/key_change.py` 271 (4.1 part 4), `waiting_sealed_again` 310 (3.4), `_drop_access_removed_since` `V/team_log_local.py` 277 (3.4), `_ServerLostAudit` `V/sync_pull.py` 42 (it *notices* a loss; 4.3), `bring_removed_members_folders_home` `V/team_folders_home.py` and page 9936 (every removal; 3.4), `withdrawn_holder_keys`, `leaked_grant_keys` (3.3b), `_removed_before` `V/sync_own_keys.py` 417, the switch `reseal_trash` in `V/crud.py` 3207 (a new key also seals the trash again; decided in 3.3).
All other calls of the old recovery have no case without a loss. The reason is the same for most: a log record and its rows land in one transaction, and the server serves its database whole or not at all. Line by line in `x.desktop.md` section 2 (51 calls in 14 files) and `x.phone-page.md` sections 3 and 4. **Run `/tmp/claude-0/s/307991339862/scratchpad/xdesk/calls.py` again before D1: 51 is the number to find.**

---

## 5. Tests, by file

**How to read the numbers.** The two readers read 233 files of `tests/` that touch L1 or X. Of their tests 389 live on, 170 lose their subject, 367 are promises the new start must keep (c). After my decisions (1.4 no. 2 and 10) it is **382 live, 177 lose, 367 owed**. Another 697 tests stand in the same files and touch neither package. The verdict on each single test, with what changes in its set-up, is in `x.tests-1.md` sections 1 and 3 and `x.tests-2.md` sections 1, 3 and 4: the builder of a commit has these two files open.

### 5.1 Files that go whole: 73, with 12,635 lines (c)
Names without `test_`. In the commit that deletes what they test; before that commit nobody deletes them.
`gc_revival_not_equivocation_sm8`, `inv1_restore_admin_from_log`, `inv2_restore_within_append`, `inv8_forget_acts_only_on_lost`, `lost_log_put_back_over_two_rotations_sm21`, `r11_p1_2_cheap_refusals_first`,
`r12_cursor_never_past_the_head`, `r12_full_resync_keeps_keys_the_log_names`, `r12_inv2_revoked_author_restore`, `r12_seed120504_off_waits_for_the_sibling_rotation`, `r12_seed120504_rejoin_after_a_queued_removal`,
`r12_tl2_rejoin_equivocation`, `r13_d13_sae1_saved_copy_holds_it`, `r13_d15_sa_lost_rekey_record`, `r13_d26_sa_reseed_behind_the_log`, `r13_f1114_rejoin_resumes`, `r13_fork_given_up_follow_server`, `r13_fork_over_passed_rotations`,
`r13_fork_role_handed_after_restore`, `r13_i10_reseed_without_the_founder`, `r13_i18_member_the_backup_does_not_know`, `r13_i19_held_delete_the_server_collected`, `r13_i25_member_holds_a_collected_delete`,
`r13_int9_web_lost_rekey_refused_apart`, `r13_one_way_handover_after_restore`, `r13_passed_rotations_rule`, `r13_phone_follow_server_after_restore`, `r13_phone_sign_in_waits_for_a_rotation`, `r13_refused_grant_of_a_removed_member`,
`r13_rekey_without_absent_members`, `r13_remade_grant_waits_in_the_queue`, `r13_restore_item_under_lost_key`, `r13_restore_meets_grant_key`, `r13_restore_phone_next_key`, `r13_restore_requeued_rekey`, `r13_rotated_and_back`,
`r13_sa3_rejoin_drops_lost_servers_holds`, `r13_stale_reseeder_keeps_removals`, `r13_token_from_before_the_account`, `r13_web_follow_server_after_restore`, `r13_web_follow_server_only_for_lost_changes`,
`r13_web_set_aside_held_not_lost`, `r13_x1_rejoin_replaced_copy_saved`, `r15_restore_within_append`, `r15_web_forget_with_queue`, `r17_l_phone_settings_judge`, `r17_l_restore_parts`, `r17_l_web_forget_keeps_personal`,
`r17_n8_fork_removal`, `r18_deep_reseed_after_rotation`, `r18_deep_reseed_pending_rotation`, `r18_h1_sibling_fork`, `r18_l6_withdrawn_per_device`, `r18_l9_invite_after_lost_log`, `r18_m7_reseed_unknown_target`,
`r18_m9_resync_retired_key_envelope`, `r18_reseed_identity_archives`, `r19_audit_signer_not_rejoined`, `reseal_after_archive_pruned`, `reseed_sends_every_named_key`, `restore_keeps_rekey_dek_sm50`, `restore_resends_lost_keys`,
`restore_resends_no_envelope_to_a_removed_member`, `review10_readmit`, `review10_rejoin_phone`, `review10_restore_before_member`, `review11_rejoin_name_taken`, `review13_forget_pin_web`, `review13_phone_forget_pin`,
`review6_dek_lost_by_restore_resent_sm87`, `review8_reseed_after_rollback`, `rotation_reply_lost_then_log_lost_sm19`, `team_log_fork_follow_vectors`.
**`mobile/test`: 13 files, 1,683 lines, 32 tests (c)**, with P5 to P7: `phone_rejoin_after_restore`, `review11_phone_rejoin_name_taken`, `r13_phone_follow_server`, `r13_phone_fork_way_out_named`, `r16_fork_following`, `review13_phone_forget_pin`, `team_log_forget_acts_vectors`, `r17_l_restore_parts`, `r17_n9_remake_kept`, `team_log_fork_follow_vectors`, `team_log_passed_rotations_vectors`, `r17_l_settings_judge_no_write`, `r11_team_log_required`.

### 5.2 Files that stay and change
**live / lose / owed**, tests counted. "Live" tests here need another set-up in most cases (a backup with the same log, a list without the floor, another helper).
`ai_r3_reseed` 1/2/12, `ai_r4_emergency_kit` 3/0/0, `auth_challenge_domain` 1/0/0, `core_differential` 11/0/0, `crypto` 3/0/0, `full_resync_unsent_r5v6` 4/0/0, `handover_rekey_collected_trash_sm18` 1/0/0, `identity_rotation` 1/0/0,
`identity_rotation_envelopes_past_gc_floor_sm57` 1/0/0, `identity_rotation_past_gc_floor_sm54` 1/0/0, `integration_client_server` 1/0/0, `inv3_replay_over_tombstone` 1/0/0, `inv6_every_writer_locked` 4/0/0,
`inv7_forget_offer` 5/1/0, `inv7_unlock_never_blocked` 7/1/1, `inv7_web_unlock_never_blocked` 1/0/0, `key_change_past_gc_floor_sm40` 3/0/0, `key_store_survives_full_resync` 2/0/0, `landed_change_of_detached_dek_sm64` 1/0/0,
`marks_stay` 1/1/0, `numbers_server` 0/1/0, `pending_states_blocks` 5/0/0, `r11_p2_6b_unknown_hash_keeps_held` 2/0/0, `r11_phone_gc_410` 1/0/0, `r11_rollback_one_reply` 7/0/0, `r11_web_rollback_one_reply` 4/0/0,
`r12_410_pull_learns_the_server` 1/0/0, `r12_former_admin_queues_no_revocation` 1/0/1, `r12_known_open` 1/0/0, `r12_n1_from_zero_omits` 2/0/0, `r12_n1_phone_from_zero_omits` 1/0/0, `r12_seed120504_ai_off_after_a_reseed` 1/0/1,
`r13_archives_of_a_former_admin` 1/2/7, `r13_archives_sent_again` 2/3/5, `r13_d14_sa_item_below_a_resealed_folder` 2/0/0, `r13_d14_sa_kept_copy_below_a_refused_folder` 3/0/1, `r13_d14_sa_r2_waits_end_synced` 8/0/1,
`r13_d15_sa_web_lost_rekey` 3/3/2, `r13_folder_key_lost_with_a_former_admin` 2/0/1, `r13_grant_key` 7/1/11, `r13_grant_key_rules` 5/4/0, `r13_i13_folder_in_a_removed_members_tree` 22/1/1, `r13_i21_queued_removal` 8/4/2,
`r13_i22_envelope_of_a_replaced_key` 6/1/3, `r13_i9_reseed_leaves_a_folder_out` 1/2/12, `r13_lost_grant_key_rekeyed` 1/2/2, `r13_phone_edit_of_a_collected_item` 4/1/0, `r13_phone_own_writes_rekey` 2/0/4,
`r13_phone_sign_in_waits_for_the_log` 2/6/1, `r13_phone_unsent_delete_rekey` 1/0/1, `r13_r2_launder` 0/0/2, `r13_r2_launder_review2` 1/0/0, `r13_refused_envelope_waits_for_the_log` 2/0/0, `r13_rekey_net` 0/1/6,
`r13_removal_unnamed` 15/1/25, `r13_removal_unnamed_server` 3/1/0, `r13_restore_lost_key` 3/1/16, `r13_restore_meets_edit_vs_move` 1/0/1, `r13_restore_page` 4/3/6, `r13_restore_sends_what_does_not_wait` 1/0/0,
`r13_review_zz11_programs` 2/0/0, `r13_rotation_meets_a_key_the_log_lost` 1/3/0, `r13_saved_copy_restores_in_one_step` 1/0/1, `r13_sign_in_waits_for_a_rotation` 1/4/3, `r13_tl_reseal_new_version` 1/0/0,
`r13_waiting_rotation_over_a_restored_server` 2/2/1, `r15_rotation_cycle` 1/0/3, `r16_ai_anchor_marker` 0/0/1, `r16_fork_following` 5/12/9, `r16_sm6_withdrawn_taken_again` 2/0/0, `r16_sm_id_padding` 4/0/0,
`r17_l_team_log_cli_lock` 1/0/0, `r17_r9c_desktop_e3` 3/1/0, `r17_r9s_forget` 1/0/0, `r17_r9s_forget_web` 1/1/0, `r18_h2_prejoin` 2/1/0, `r18_l9_web_invite_after_lost_log` 1/1/0, `reattached_folder_moves_back_sm51` 1/0/0,
`rekey_rebase_waits_for_missing_key` 2/0/0, `removed_member_device_refuses_fork` 3/0/1, `reseed_stale_device_review_m6` 2/0/0, `restore_over_rewritten_tombstone_sm56` 1/0/0, `review10_single_admin` 1/0/4,
`review11_lone_admin_without_log` 2/1/0, `review11_readmit_hand_over` 4/0/0, `review13_forget_pin` 1/3/1, `review13_server_perf` 0/0/1, `review13_team_log_restore_admin_only` 1/0/0, `review14_forget_pin_login_web` 2/0/2,
`review14_team_log_restore_forged_genesis` 1/0/3, `review6_sync_client_split` 1/0/0, `review7_full_resync_keeps_dek_wrap_h1` 1/0/0, `review8_full_snapshot_below_gc_floor` 2/0/0, `review8_phone_snapshot_below_gc_floor` 1/0/0,
`review9_retired_key_after_restore` 6/1/0, `review9_team_log_restore` 3/0/4, `review9_team_log_restore_web` 2/0/3, `revive_above_own_sent_version_sm18` 1/0/0, `revoked_envelope_resent_r5s5` 1/1/0, `rollback_gate_vectors` 4/0/0,
`s1_upgrade` 7/0/0, `s1_upgrade_mariadb` 3/0/0, `s1_whole_database` 1/1/1, `s2_login_records_mariadb` 1/0/0, `same_version_after_gc_sm20` 1/0/0, `server_spec` 2/1/0, `signed_messages_vectors` 0/1/0, `sync_conformance` 1/0/0,
`sync_core_web` 2/0/0, `sync_s1_version_identity` 2/0/0, `sync_state_machine` 22/0/17, `team_log_desktop` 1/2/0, `team_log_desktop_pull` 2/0/0, `team_log_phone` 1/0/0, `team_log_web_pull` 16/5/2, `team_log_web_rekey` 25/0/0,
`tombstone_after_gc_sm21` 1/0/0, `tombstone_gc_orphans_r5k1` 2/0/0, `username_trim_review_n3` 0/1/0, `web_gc_checkpoint_r5v4` 2/1/0, `web_set_aside_records_272` 1/0/0.
These are 121 files. The other 41 of the files read need no change; most of them are guards.
**Not to be thinned, whatever happens:** `test_guard_*`, `test_marks_stay`, `test_after_x`, `test_inv7_unlock_never_blocked`, `test_inv7_web_unlock_never_blocked`, `test_sync_state_machine` (55 of its scripted tests are untouched), the tests of s1 and s2, the four `r13_phone_key_store*` of the phone.
**`mobile/test`, 13 files change:** `team_log_client` loses two tests (388, 444) and keeps "a fork is refused" (376) and "shorter, missing, another name is refused" (422): these are the guard. Full resync and rollback tests stay until 4.3. The rest: `x.phone-page.md` 8.1.

### 5.3 Two disagreements about single tests, decided
- `test_r13_removal_unnamed` 417, 547 and `test_r13_removal_unnamed_server` 52, 66 **live until 3.4** (the readers said "lose"): they hold the pair.
- `test_r13_web_after_reseed_stale_folder` stays unchanged until 3.3c: I read it, there is no loss in it.

### 5.4 Helpers to move first (C1), or living tests turn red by import
| Helper | Stands in | Used by |
|---|---|---|
| 13 helpers (`_grant`, `_key`, `_reads`, `_pw`, `_revoke`, `_on_server`, `_team`, `_yes`, `_restored`, `_resync`, `_restore`, `_everybody_ends_synced`, `_second_changes_the_team`) | `r13_restore_requeued_rekey` | 13 files |
| `_state`, `_sync` | `r13_d15_sa_web_lost_rekey` | 29 files |
| `_wipe` | `ai_r3_reseed` | 24 files |
| `Honest`, `Keys`, `Forger`, `append` | `inv2_restore_within_append` | `r15_append_own_records`, and later owed 7 and 8 |
| `Story`, `ADMINS` | `r13_i10_...` | `r13_i13_...` (22 living tests) |
| `_lost_rotated_device`, `_confirming`, `_fingerprint` / `_levels` / `_revoke_fails` / `_change_password` / `_restore_the_saved_copy` | `review10_readmit` / `r13_restore_meets_grant_key` / `r13_rekey_without_absent_members` / `r13_token_from_before_the_account` / `restore_resends_lost_keys` | 2 / 2 / 2 / 1 / 1 files |
| `_run`, `_forget_run` | `review13_forget_pin_web` | 2 files |
| `_member`, `_serve`, `_row`, `_value` / `start_lying` / `_seals` / `_removed_and_let_in_again` | files that stay in part | 3 / 1 / 1 / 1 |
| written anew: `_pull_confirming` (8 files), `_lose_the_log` and `_join` (11 and 12 files), `_carol_is_back`, `log_back`, the lists `FUNCTIONS` of `team_log_web_pull` and `team_log_web_rekey` | they use code that goes | in the commit that breaks them |
| what `r12_known_open` borrows from `r13_web_set_aside_held_not_lost` | goes with W5 | 1 file |

### 5.5 Not read by anybody
37 files put a server back without naming a deleted module; the list is in `x.tests-1.md` 2.6. Run them after D2, D3 and P1, and all once more in E4. `test_r13_grant_key_readmit` (8 tests) belongs to the pair and **stays** until 3.4.

---

## 6. Owed: every promise the new start must keep
**Where it goes.** Not into `tests/model/not_yet.json`: `tests/model/replay.py` plays each entry against the stories of the model and refuses one that has none. So **a file beside it, `tests/model/owed.json`**. It is ready: **`/tmp/claude-0/s/307991339862/scratchpad/simple/plan/x.owed.json`**, 36 lines, copy it in C1. One line:

`{"id": 16, "promise": "...", "tests": {"4.4": [], "4.6a": []}, "was": ["test_file::test_name", ...]}`

`was` names the old tests that held the promise, 387 different ones (c; the 367 of section 5, some tests that live on and hold a second half, and 5 Dart files). They can be read at the tag `before-old-recovery-goes`. `tests` has one empty place for each package that owes a part, 56 places together (4.3: 1, 4.4: 25, 4.5: 16, 4.5b: 5, 4.6a: 5, 4.6b: 4).

**How it holds.** `tests/test_owed_after_a_loss.py`, about 40 lines (e): (1) ids unique, packages known; (2) each test named under `tests` exists; (3) `OPEN = 56` is the number of empty places and may only fall; (4) `DONE = []` lists the packages that are joined, and a package in it may have no empty place. The last commit of 4.3, 4.4, 4.5, 4.5b, 4.6a and 4.6b adds its name to `DONE`; the reviewer reads the named new test beside the old ones. **4.7 cannot begin while a place is empty:** its first commit is the script of the rehearsal, and the script's first line stops unless `OPEN` is 0 and `not_yet.json` is an empty list. The same check stands in the CI job that makes a release.

| # | Promise, in short | Owed by |
|---|---|---|
| 1 | The whole server is gone; the laptop and the code from the console bring everything back, same ids, older keys, audit log | 4.6b |
| 2 | Only the owner of a key opens a waiting server; wrong key, other challenge, second use change nothing | 4.4 |
| 3 | A device that saw what was lost goes on with one click and keeps its own; page-only people get it on the sign-in screen | 4.5 |
| 4 | A healthy server lets nobody make a start | 4.4 |
| 5 | Cut anywhere, the same again finishes it; half a start is none; two computers end in one | 4.4, 4.5 |
| 6 | A stranger was first on the empty server: nothing is sent to him; without the code nobody is first | 4.6b |
| 7 | A start gives nobody more than an ordinary request (random test); bad ones are refused within a second | 4.4, 4.5b |
| 8 | Whatever an honest team did, its admin gets in after a loss (random test) | 4.4 |
| 9 | The signed log says who is admin, never the table; a former admin does not come back through a loss | 4.4, 4.5 |
| 10 | Newer keys and passwords count, made twice too, on an older computer too; the right password works on new and late devices | 4.4, 4.5, 4.5b |
| 11 | A recovery key cannot block the start; the newest printed shares open the account, with no device left too | 4.4, 4.6a |
| 12 | No device leaves its team unless its owner says so; then it can, with personal items and unsent text | 4.5, 4.6a |
| 13 | What was sent and lost, typed or set aside comes back by name with one click, on all three programs | 4.3, 4.5 |
| 14 | A stranger cannot make the server work hard | 4.4, 4.5b |
| 15 | A former admin's computer goes on working; his private folder stays his | 4.5 |
| 16 | Every folder opens and takes writes, the trash too; a bad item stops nothing and is named; the server's note of the log's end moves | 4.4, 4.6a |
| 17 | Who was removed is out, is told so (not "wrong password") and can take his own things | 4.4, 4.5 |
| 18 | A removal or lowered right after the backup is not forgotten; the newest news wins both ways; "Remove again" is enough | 4.4, 4.5, 4.6a |
| 19 | A member cannot make somebody look removed | 4.4 |
| 20 | A stolen old key opens nothing and leads nobody | 4.4, 4.5 |
| 21 | The role went to Boris on the server that was put back: one admin in the end | 4.5 |
| 22 | What was given after the backup is still given, or named and given with one click | 4.4, 4.6a |
| 23 | Who joined after the backup comes back as himself, phone-only and page-only too, name taken too | 4.4, 4.5b |
| 24 | Somebody who stays away stops nobody | 4.5 |
| 25 | The founder gave the role away and is gone; the start works without him | 4.4 |
| 26 | The backup does not know the admin; he makes the start all the same | 4.4 |
| 27 | Deleted stays deleted; nothing waits for ever for what only the lost server had | 4.5 |
| 28 | "AI off" works on the bad day; the switch belongs to the new server at once | 4.4, 4.5, 4.6b |
| 29 | A forged move does not get into the start | 4.4 |
| 30 | What a removed person wrote before is in the start | 4.4 |
| 31 | What he writes on the restored server does not get in, and is shown by name | 4.4 |
| 32 | No false alarm "two texts under one number" after the start; a real one still comes | 4.5 |
| 33 | A session that was ended stays dead | 4.4, 4.5b, 4.6b |
| 34 | The record of events stays readable and stops no sign-in | 4.4 |
| 35 | **New:** an old browser that said "yes" in kind B sees its shared folders again after the start | 4.5 |
| 36 | **New:** the server refuses an audit record whose parent it lacks | 4.4 |

---

## 7. What falls away in the designs
**p33 (3.3a to 3.4)**
- 1.2, both paragraphs "Exceptions that end with 4.6": void.
- 1.1, the pair: **not** gone. 3.4 ends it in core, server, desktop, page, with W6 as its guard.
- 6, the three extra sources of question 1: void, except the one line of 4.1.
- 8.3, rows `lost_log_key`, `lost_rekey_record`, `unnamed_removal`, `lost_grant_keys`, the audit record `rekey`, `webLostKeyRekey`, `webLostSuccessors`, `webRemovedAndBack`: gone. The queue and the set-aside list end in 3.4, not 4.6.
- 12.8, "check on `POST /api/team-log`": comes with the last commit of 3.4; until then the devices' own stop holds.
- 8.3, `_rebase_local`, `_losing_sibling_rekey`: until 4.2b (`rekey_trash` calls the first), not 4.6.
- *Not lighter:* `reseal_plan`, `rekey_trash` until 4.2b; `forget_superseded_own_keys` in 3.3b.

**p41 (4.1 parts 2 to 5)**
- 5.1, "Until 4.6 one branch stays", and `_send_lost_rotation_again` in the size table: void. 6, rows `key_resend`, `resync_went_back`, `_requeue_lost_by_restore`: gone.
- 5 and 6, "server rejoin" and "server reseed" as ways out: there is none until 4.5b and 4.6b; the texts say so. 7: the list is shorter by L1. Its two tests of a lost change of keys must be checked anew.

**p42 (4.2a, 4.2b)**
- 8.2, the moves into `resync_went_back.py`, for `reseed.py` and `bring_team_folders_home`: void.
- *New duty:* "Send mine again" must cover a forged move (it replaces `resend_refused`).

**p43 (4.3)**
- 3.2, row "Old recovery", and 6.3 whole (`until_the_start.py`, `_put_back_lost_team_log`, `_push_checked`): void. 8, "must stay until 4.6a/4.6b" with its sizes: void.
- 2, the callers `V/reseed.py` 317, `V/sync_client.py` 667 and the phone's rejoin: gone; only `V/org_recovery_server.py` 281 is left.
- *New duty:* it ends `accepted_copies`, `keep_of_a_writer_out`, `kept_sent`, each with its guard.

**p44 (4.4, 4.5, 4.5b)**
- 2.9 `WAIT_AFTER_LOSS`; 2.5 step 2 "today's restore rules"; 6.4 `/api/auth/rejoin`; 8.2 reseed, rejoin, bootstrap half; 10.1 last two points; 13.15 second half; 13.16: void. 8.1: left are `sync_own_keys` and `local.rs`.
- *New duties:* the keys a member accepts after a start (~30 lines; the pattern is `_send_lost_rotation_again` at the tag) and its note are written new in 4.5; the rules of 1.4 no. 8 go in part s2; four gaps, see 9.

---

## 8. Sizes, honestly
| | Goes | New | How sure |
|---|---|---|---|
| L1, program | ~500 | ~13 | (e) |
| X desktop | ~3,970 | ~60 | 2,885 (c), the rest (e) |
| X page / phone | ~1,150 / ~2,075 | ~20 / ~5 | whole functions (c), parts inside others (e) |
| X core / server | ~830 / ~590, and ~210 for E3 | ~5 | (e) |
| **Program together** | **~9,300** | **~105** | the plan said 6,200 for both; the phone alone is 1,600 more than it thought |
| Python test files whole | 12,635 | - | (c) |
| Dart test files whole | 1,683 | - | (c) |
| Random test | ~1,250 | ~60 | (e) |
| Guards and W1 to W6 | - | 903 (c) + ~600 | |
| Diary | 3,634 | 223 | (c) |

Of the 9,300 about 750 would have gone later anyway (e). **Not smaller:** 27 commits to review, and the new start itself, which gets no shorter by this. **Smaller:** each later review looks at one recovery and not at two, and the random test loses about a dozen permissions "this may fail".
**Where it can go wrong, worst first:** D3 (new devices locked out), L1-6 (a forgotten caller: a program that no longer syncs), D5 and P3 (cuts inside live re-keys), a promise deleted together with its test (section 6 is for that).

---

## 9. Questions
**For the user: none.** His yes, the PLAN and the SPEC answer everything that came up.
**For the coordinator, before 4.4 is built** (nothing in L1 or X waits for it):
1. *Anna printed new shares after the backup and lost every device.* p44 section 7 seems to shut her out: the waiting server has only the older sealed part. **Recommended:** the server reads the sealed part from its information file or from a log somebody hands in while it waits. Owed line 11.
2. *What becomes of old lines in the record of events at a start?* p44 is silent. **Recommended:** they stay as they are, readable, and stop no sign-in. Owed line 34.
3. *p44 names neither the trash nor a right given after the backup.* **Recommended:** one sentence each: the trash goes along under the new keys; a lost right is named and given with one click. Owed 16 and 22.
4. *Until F is built, a page or phone with a damaged invitation needs a new one under another user name* (P2). A cure of about six lines (e): the registration compares the log's name in the invitation with the server's. **Recommended:** in F, not in X.
5. *Two faults found beside the way, not part of L1 or X:* the phone often refuses a change of the password after an ordinary lock and unlock (`auth_service.dart` 3447, run); the page says "wrong password" to a member the backup does not know. **Recommended:** the first at once, as a small repair of its own; the second with owed line 17.
