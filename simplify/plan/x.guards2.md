# Package X, step C1 (and the rest of L1-2): the rest of the guards

29 December 2026. Worktree `/tmp/claude-0/s/307991339862/scratchpad/wp/xg`, on fbd4601. Three commits and, after the review, two more (last section), no line of the program changed:

| Commit | Belongs to | What |
|---|---|---|
| `8e1c350` | L1-2 | W2, W3, W4; mutant AO1 points at a test that stays |
| `5f10a8d` | C1 | W1, W5, W6, the removed writer, the public link, G4, G5, R5, EH2/EH3, TE1 |
| `8a07223` | C1 | `tests/model/owed.json` and `tests/test_owed_after_a_loss.py` |

- **The base first:** the three guard files that were there already are green on fbd4601: 27 passed in 173 s. Nothing had to be put right.
- **The new set:** 29 cases in 5 files, all green, **105 s** (limit 180 s). The phone needs 28 s of it.
- **In the trial deletion of L1 and X:** the 26 guard cases pass (123 s). The trial script had to follow the plan first, see "The trial".
- **No guard was impossible.** One is missing on purpose: "admin for a while", see "Not written".

## The guards, one line each
Files: H = `tests/test_guard_held_back.py`, R = `tests/test_guard_removals.py`, S = `tests/test_guard_on_the_server.py`, B = `tests/test_guard_after_a_backup.py`. `V/` = `src/sezam/vault/`. Seconds are with set-up, all cases of the test together.

| Guard | Test | Promise | The break that made it red | s |
|---|---|---|---|---|
| W3 | H `test_a_share_whose_key_is_kept_back_stops_no_pull` | A share comes without its key: the pull goes through, the next one brings the share | `V/sync_apply.py`: do not ask whether the key is here | 2 |
| W4 | H `test_a_folder_that_comes_before_the_log_names_its_key_shows_by_itself` (desktop, page, phone) | Items that come before the log names their key show by themselves after the next sync | desktop `V/sync_writers.py`: a refused item is not judged again; page `refusedCopies` not judged again; phone `_keyNowKnown` out | 18 |
| W2 | H `test_a_folder_left_out_of_the_whole_list_starts_nothing` | The server's whole list leaves a folder out: nothing is sealed or sent, the status says so | `V/sync_rekey.py`: `or row["id"] in not_served` out | 5 |
| W6 | R `test_an_account_the_log_never_named_stays_out` (desktop, page) | Somebody the log never named is removed; another computer's late "add" does not bring him back | desktop: `_remove_unnamed` replaced by the bare request; page: the plan with "add and remove" out | 7 |
| EH2, EH3 | R `test_her_other_computer_finishes_the_removal` (it was off; the log's end was hidden from it) | Two computers of one admin, one removal: the second takes the share back and gives the new key | EH2 out: red in the second case. The kept line itself out, or its call in `V/sync_apply.py`: red in both | 6 |
| EH2, EH3 | R `test_a_share_a_stand_in_never_saw_is_taken_back` | A share the stand-in admin was never shown is taken back | EH2 out, EH3 out, the kept line out: red each time. **Only this one holds EH3** | 4 |
| Removed writer | R `test_what_a_removed_writer_sent_last_stays_with_whoever_took_it` (desktop, page) | An item sent in the last second before the removal stays with the device that took it, and comes back for everybody after that device downloads everything again | desktop: `keep_of_a_writer_out` gives nothing; page: `webHeldOfWritersOut` gives nothing | 9 |
| Let in again | S `test_somebody_let_in_again_keeps_his_public_links` | Out and in again in one step: his link still opens. Out for good: it does not | `server/app/team_log.py`: `if not step["readded"]` always true | 2 |
| TE1 | S `test_a_sign_in_older_than_its_account_is_refused` | A sign-in older than its account opens nothing, a new one works | `server/app/dependencies.py` 127: never asked | 1 |
| G4 | B `test_a_removal_that_was_not_finished_is_finished_after_the_loss` (2 cases) | A removal cut before the new key is finished after the loss | two defences: `V/rekey_abandon.py` *and* `queue_revoked_holders` out. Only the case "drops the re-key" turns red | 7 |
| G5 | B `test_connect_after_a_lost_change_of_keys_shuts_nobody_out` (6 cases: two people, three passwords) | "Connect" after a lost change of keys leaves nobody without his texts, also after a restart | `keep_all_openable` out: red in 2 cases of Bob | 15 |
| R5 | B `test_a_copy_saved_after_the_loss_can_be_restored` (2 cases) | A copy saved after the loss can be restored and goes out; a new computer signs in | `V/snapshots.py`: the note "send again" out | 6 |
| W5 | B `test_what_waited_on_the_page_under_the_old_password_is_sent_after_the_loss` | Typed on the page, password changed elsewhere, server put back, old password given: the text is sent | mutants SA3 and SA4, each alone | 6 |
| W1 | B `test_the_phones_saved_copy_has_what_an_earlier_key_signed` | The file the phone saves before "take the server's state" holds items signed with an earlier key; an import brings them back | `sync_service.dart` `_accountSigningKeys()`: only today's key | 16 |
| Owed | `tests/test_owed_after_a_loss.py` (3 tests) | No promise drops out, packages are known, a named new test exists, empty places are counted, a finished package has none | 6 breaks of the list: a promise dropped, one number twice, unknown package, place filled without lowering `OPEN`, named test missing, `DONE` too early | <1 |

Three things to know when one of them turns red:
- **R5 is red on purpose in a half-done state.** If "nothing is sent again" lands while a restored copy still starts from zero, R5 is red in both cases. D3 of the plan does both in one commit; then it is green.
- **G5 for Anna (3 cases) is only red with breaks so large that the set-up fails too.** For her they show that the promise holds, not which line holds it.
- **W4 on the page has two defences.** One of them alone out (`takenNow`): green.

## Held already: named here instead of a second test
- *A forged move and then a full resync* (G6): `tests/test_r13_desktop_member_drops_refused_change.py`, `test_the_full_resync_queues_no_refused_copy_and_ends_synced` and `test_the_admin_keeps_the_put_back_after_a_resync`. It is in no list of deleted files. With `resend_refused` out: 8 cases red. In the trial: 19 passed.
- *Two devices and one removal while somebody writes* (G6): `tests/test_r13_edit_vs_move.py`, it stays.
- *TE2, the time inside a token*: `tests/test_r13_token_issue_time.py`, it stays.
- *A removal deletes the public links*: `tests/test_review11_readmit_hand_over.py` holds it too; it imports from a file that goes.

## Not written: "admin for a while" (G6)
**`forget_superseded_own_keys` (`V/lost_log_key.py` 97) made no difference in any story without a loss.** I ran both stories of `x.desktop.md` 3.3 and more, five in all. The person who was admin for a day:
1. changes his password on a computer that was not shown his key, then uses the other computer (nothing is refused, so the function has nothing to do; run only with it);
2. the same, and downloads everything again;
3. renames a folder he made, before and after the next key;
4. renames it, and the admin gives the next key before he syncs;
5. the same, and he is lowered to "read" meanwhile.

Stories 2 to 5 I ran with the function and without it: the same results. Only in 3 does the server refuse the key, once; the next push is clean, because after the next key the old one no longer belongs to the folder. So a test would be green with the function gone, and that is no guard. **For the builder of D5:** the plan moves these 66 lines because they serve such a person. I found nobody they serve (e: there may be a way I did not think of). Either move them without a guard, or delete them with their mutants LK4 to LK6. Moving is the safe choice.

## The trial
`x.guards/trial_l1.py` and `trial_x.py` still fit the new base. `trial_x.py` takes out more than the plan does now (it was written before the critic). So a second one stands beside this report: `/tmp/claude-0/s/307991339862/scratchpad/simple/plan/x.guards2/trial_x.py`. It keeps `keep_of_a_writer_out`, `accepted_copies`, `resend_refused`, the pair "add and remove" and the one kept line, and a restored copy keeps its place (D3). Call it with `--texts-too`, or a text names a command that is gone.
The breaks are beside it: `breaks1.py` to `breaks4.py` with `red.py` (they expect a copy of the worktree in `/tmp/xgt/c1`).

## For the commits that delete
| Mutant | New killer |
|---|---|
| EH2, EH3 | `tests/test_guard_removals.py::test_a_share_a_stand_in_never_saw_is_taken_back` |
| TE1 | `tests/test_guard_on_the_server.py::test_a_sign_in_older_than_its_account_is_refused` |
| SA3, SA4 | `tests/test_guard_after_a_backup.py::test_what_waited_on_the_page_under_the_old_password_is_sent_after_the_loss` |
| RU4 | `tests/test_guard_removals.py::test_an_account_the_log_never_named_stays_out[desktop]` |

I did not change these entries now: `scripts/mutants.py` is a file the three other packages change too. EH4 out leaves everything green: it goes with `_queue_refused_grants`, as the plan says.

**How long they live.** W6 needs a change of the team that waits on a computer: it ends with 3.4. The two tests of EH2/EH3 need a removal that is cut before the new key: they end with 3.3b. W1 and W5 end with 4.3. Who ends one takes the test out in the same commit and says so.

## The list of what is owed
36 promises, 56 empty places, 404 different old tests (387 and the 17 of `x.critic.md` 3.3). All 404 exist today. The test asks for none of them. `PROMISES = 36` may only grow, `OPEN = 56` only fall. `tests/model/README.md` has one line more.

## Checked
`scripts/commit_discipline.py range fbd4601 HEAD`: nothing to say. `ruff check`: clean. `scripts/public_hygiene.py`: only the built-in checks ran, there is no private list here. `test_tooling`, `test_commit_discipline` and "every mutant still fits the code": 61 passed. No guard imports, directly or through another file, from one of the 73 files that go. The whole suite was not run.

## Not sure
- After the join with 3.1b, 3.2 and the clean start the set-ups were not tried. The most likely to need a hand: W6 and the EH tests (they cut the network in the middle of a team change), W1 (a change of the phone's file).
- The stories were run against the in-memory server, not a real MariaDB.

## After the review
The review (`/tmp/claude-0/s/307991339862/scratchpad/simple/xg.review.md`) said "revise, two small things". Both are repaired, and the notes that cost a few lines. Two new commits, the three reviewed ones are as they were. No line of the program changed. **Tip: `37dc5cb`.**

| Commit | What |
|---|---|
| `8e1d43f` | Blocking 1 and 2, note 3 (the list) |
| `37dc5cb` | Notes 1, 2, 4 and 6 (four guards) |

**Blocking 1: a part of a promise could be taken out unseen. Repaired.**
- `tests/test_owed_after_a_loss.py` counts all places now, empty and filled. I count them for each package (`PLACES = {"4.3": 1, "4.4": 25, "4.5": 16, "4.5b": 5, "4.6a": 5, "4.6b": 4}`), not only the sum of 56: a place given to another package keeps the sum and would pass.
- **Seen:** the three tricks of the review are red (line 10 without 4.5b; every line cut to one package; line 10 given to 4.3 alone), also line 10 given from 4.5b to 4.6a. The builder's six are still red. A place filled honestly with `OPEN = 55` is green, once for the desktop and twice for the phone.
- **What stays possible:** somebody lowers a number that says "may only grow". A reviewer sees that.

**Blocking 2: line 34 had lost "and no sync". Repaired.** It says "stops no sign-in and no sync", and names `test_sync_state_machine_restore_loses_another_accounts_rotation`. The names are 450 with those that stand in more than one line, still 404 different ones. The older `x.owed.json` beside this file was not changed: do not copy it again.

**The notes**

| Note | What I did | How I saw it |
|---|---|---|
| 1. G4, "syncs" cannot fail today | The test says so, and why it stays | Both defences out: today only "drops the re-key" is red. In a trial where nothing is sent again (D3) both are red. In the builder's own trial "syncs" is still green, because there the waiting key still goes out |
| 2. W2 turns red on package 3.2 | `client._push()`, with the reason beside it | On the tree b0a924f: as it was, red ("asked for no whole list"); now green; with the guarded line out, red. In this worktree: green, and red with the line out |
| 3. Smaller tricks with the list | Three of them are red now: a comment as a test, one letter as a phone test, the old names of a line emptied. The rest stands in the file as the reviewer's part: a skipped test, an old test as the new one, other words for a promise | Each tried in a copy |
| 4. Public link | Bob is let in again *later*; his old link stays closed | Links never deleted: red now, green with the test as it was. Always deleted: red |
| 5. The git tag is missing | **Not set.** It belongs on the commit before the first deletion, and that commit is not there yet | `git tag -l` |
| 6. R5 and Anna's own sync | It says nothing, or that the server went back; anything else is red | With a copy that asks for a password change nobody made: red now, green with the test as it was. Without "send again": red. In the trial deletion it says that the server went back, as the plan wants |
| 7. W2 and the page | No line. I tried it once: the page that is shown the short list shows the rest without an error. After the lie, the next sign-in in a new tab asks "the server went back?"; "yes" shows everything, "no" does not open it | One run in a copy |
| 8. W1, the order of the loss | Left as it is, the review agrees | Not run again beyond the normal run |
| 9. Time | All five files with the phone: 30 cases, 118 s at load 6 (limit 180 s; the phone was built already) | One run |
| 10. Five or six phone files | Six, also in the older `x.owed.json`. The design's "5" is a slip | Counted |

**One sentence above is too modest.** For G5 it says Anna's cases are red only with breaks so large that the set-up fails. The review found one line (the key pair is not stored under the new password, `V/crud.py`) with which two of her three cases fail at the end, where the vault has to open. I did not repeat that.

**All guards once more, desktop and page:**
- on the tree of 3.2 (b0a924f): 28 passed (24 guard cases and the 4 of the list);
- in the builder's trial deletion: 28 passed;
- in the harder trial, with D3 imitated (nothing sent again, nothing posted while "the server went back" stands): 36 passed; 24 of them are these guards, 12 are `test_guard_server_put_back` and `test_guard_an_ordinary_week`.

**For whoever repeats it:** `x.guards2/trial_d3.py` goes on top of `trial_x.py`; `breaks5.py` and `breaks_owed.py` are the new breaks. `PYTHONPATH` has to point at the copy. If it points at the worktree, the desktop's breaks look green because the unbroken program runs; that happened to me once.

**Checked:** `commit_discipline.py range fbd4601 HEAD` says nothing, `ruff check` is clean, `public_hygiene.py` found nothing (built-in checks only, no private list here). `test_tooling`, `test_commit_discipline` and the list: 55 passed. "Every mutant still fits the code": passed.

**Not done, not sure**
- The two phone cases ran only here, not on the tree of 3.2 and not in the trials. The phone's part of 3.2 is another worktree; run W1 and W4 after the join.
- Not run: the whole suite, a real MariaDB, the guards after the clean start and after 3.1b.
- D3 is only imitated. What the real step does can differ.
