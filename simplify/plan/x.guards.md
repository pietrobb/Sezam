# Guards for L1 and X: what stays true while the code is deleted

Written 29 December 2026. Commit `1c2279d` in the worktree `/tmp/claude-0/s/307991339862/scratchpad/wp/xg`, on top of 50f5213. Not pushed. It changes four test files and no program. Line numbers are those of that worktree; its program code is the same as in tree p41a (50f5213).

## The result

- **27 test cases, all green today.** They take 3 min 39 s on this machine while others were testing (load 7 to 11; 102 s of processor time). At a constant load of 10 the same set once took 5 min 8 s.
- **All 27 stay green after a trial deletion of X and L1 together** in a scratch copy (27 passed in 3 min 31 s).
- **Each guard was seen red** after something was broken in a scratch copy (table below).
- They are also green on the packages that are not joined yet: the desktop's cases on p32 (47c8b52) and p31s (cd67b1e), the page's on p32pg (1dd09b8), the phone's on p32ph (6bb0114), and the ordinary week on all four. `tests/test_marks_stay.py` was not run there: those trees are older than that file.
- **X needs two decisions about the page before it is built** (next section). The page cannot keep two of X's promises by deletion alone.

## Two decisions for X, both about the page

**1. After "No" the page goes on sending.** The page asks "the server holds older data, take it?". Whoever answers "No" reads on, but the page then sends the waiting changes and everything typed next. That is so today, and no deletion changes it. So "sends nothing" is false for the page. Either X adds a small stop, or the promise is dropped for the page.

**2. After X, one browser can no longer read anything.** This happens when the backup is older than a change of the team (a member joined, a folder was shared). Today the page puts the lost records of the team log back by itself. With that deleted, the page refuses the server's older log, and after "Yes" every item is shown as encrypted, at each later sign-in too (seen three times in a row). Nothing is lost: another browser of the same person reads everything and can import the saved file. But the person sees an empty vault.

What can be done about the second one:
- *The page takes the older team log together with the older data after "Yes".* This is what the trial does. The price: a server that lies could undo a removal this way, if the person says "Yes" and types the password. The comment in `setAsideWebCopiesForServerState` (app.js:3112) names this as the reason for today's rule.
- *The page says "open Sezam in another browser".* No risk, but a poor answer.

A trial of both changes takes about ten lines in the page: `x.guards/page_trial.diff` (all files named `x.guards/…` are in `/tmp/claude-0/s/307991339862/scratchpad/simple/plan/x.guards/`). With it all four strict tests below and the page's committed guards are green. It is a trial, not a reviewed change.

## The guards

"Break" is what was changed in a scratch copy; all of these made the guard red.

### The server is put back to last week's backup: `tests/test_guard_server_put_back.py` (15 cases)

| Test | What it promises | Breaks that turned it red |
|---|---|---|
| `test_a_device_says_it_opens_and_keeps_what_was_typed` (line 127), 3 programs, each with "items lost" and "items and a change of the team lost" | The device says that the server went back. It names no command that does not exist. Desktop and phone open without the server and send no folder and no item. Everything typed before and after is shown. The full resync leaves a saved copy that opens and holds all of it. | the check "went back" switched off (each program); the stop before sending removed (desktop, phone); no saved copy (each program); not opening without the server (desktop, phone); the page keeps nothing in the browser; commands deleted but still named in the texts (desktop, page) |
| `test_a_password_changed_since_the_backup_shuts_nobody_out` (151), 3 programs | The server knows the old password again. The device opens with the new one, and unsent text survives the change back. | the page does not find what it set aside; no saved copy (desktop); not opening without the server (desktop, phone) |
| `test_a_member_the_backup_does_not_know_keeps_what_was_typed` (175), 3 programs | A member who joined after the backup reads and types on, on the desktop and the phone. On the page she is signed out; her unsent text stays in the browser and is there when the server knows her again. | the page keeps nothing in the browser; the phone does not open without the server; `rejoin` deleted but still named (desktop) |
| `test_a_new_device_has_the_state_of_the_backup_and_goes_on` (209), 3 programs | A new device signs in, has the state of the backup, and what it writes reaches the others. An old device says that the server went back and still shows its week. | a new device refuses a team log it did not see grow (each program) |

These tests ask for what must not be lost, never for the repair. The full resync may therefore finish or be refused; in both cases nothing may be missing.

L1's second guard ("went back" is still seen by all three programs) is the first test of this table.

### Delete marks: `tests/test_marks_stay.py` (10 cases, 7 of them new or widened)

| Test | What it promises | Breaks that turned it red |
|---|---|---|
| `test_a_device_that_was_away_for_200_days_learns_of_a_delete` (69), 3 programs | An ordinary pull, no question. All deletes arrive, the unsent edit is still there and then reaches the other device. | the server leaves the marks out (all three programs); a pull takes the unsent edit out of the queue (desktop) |
| `test_a_list_from_0_that_leaves_rows_out_deletes_nothing` (99), desktop | The desktop asks for the whole list by itself after a refused push. What the list leaves out stays. | the desktop deletes what the list leaves out |
| `test_the_servers_whole_state_with_rows_left_out_loses_nothing` (125), 3 programs | The same for the full resync (desktop, phone) and for each sign-in of the page. What is missing in the list is in the saved copy, and the server is told to delete nothing. | no saved copy (desktop, phone); the page keeps nothing in the browser |

### A week without a loss: `tests/test_guard_an_ordinary_week.py` (2 cases)

| Test | What it promises | Breaks that turned it red |
|---|---|---|
| `test_an_ordinary_week` (63) | Four people on laptops, a phone and two pages: invitations, a shared folder, a removal, new passwords, lost answers, a member away for days. Nobody is told anything, nothing waits, all see the same, and new devices too. | the server does not recognise a change sent twice; text waiting under an old folder key is not sealed again; the phone cannot take over a new password |
| `test_the_admin_role_goes_to_a_colleague_for_a_week_and_comes_back` (183) | The interim admin removes somebody and makes a folder, then hands the role back. All see everything. | the first two breaks above |

The second test is there because `forget_superseded_own_keys` (`src/sezam/vault/lost_log_key.py:97`) runs on every push of keys, not only after a loss. Its own tests are in a file about a loss, which X would delete. With the function switched off, this week stays green.

`tests/three_programs.py` is the helper: it tells the desktop, the page and the phone the same things.

### One break the guard did not notice at first

Removing only the desktop's stop in `push()` (`sync_push.py:81`) changed nothing. The server refuses such a push as well (`server/app/routers/sync.py:614`). Two stops guard the same thing; the test is red only when both are gone. X must keep at least one, and better both.

## Tests for after X: beside this report, not in the commit

`x.guards/test_after_x.py`, four cases, about 40 s. Copy it into `tests/` in the commit that deletes.

| Test | Today | After the trial deletion |
|---|---|---|
| Nothing at all leaves the desktop after a loss, team log and keys included | red: it puts the team log back | green |
| The same for the phone | red, same reason | green |
| The page sends nothing after "No" | red | green only with the added stop |
| The page that took the server's state shows it | green | red without the page's second change |

## What the guards do not show

- **The trial is not the deletion.** The functions of 11 desktop modules were replaced by ones that do nothing, `/restore` and `/rejoin` were taken off the server, and page and phone no longer repair the log. For L1 the server sends no floor and no 410. The scripts are `x.guards/trial_x.py` and `x.guards/trial_l1.py`. The Rust core was not changed.
- **The phone's words are checked in the source** (`mobile/lib/screens/vault_screen.dart`), not on a screen. No test of that screen exists. Whether the phone's own texts still speak of joining again (line 222 on) is not checked.
- **The page is asked for less**, for the reasons above.
- **The server's numbers are still counters.** When 4.1 part 2 makes them times, run the set again.
- A server that leaves rows out and then shows the *same* number again makes the page say that the server went back. The test moves the server on first. Only a lying server gets there.

## Texts X must change

They name `sezam server reseed` or `sezam server rejoin`. The guard is red until they are changed:
- `FULL_RESYNC_HINT`, `src/sezam/vault/sync_common.py:46`
- `AccountLostOnServer`, `src/sezam/vault/sync_common.py:324`
- `sync.rollback_confirm`, `web/static/js/i18n.js:280` (Slovak) and `:693` (English)

## Live faults found on the way, not part of L1 or X

1. **Phone: the password can often not be changed.** After the first ordinary lock and unlock, Settings answers "Take over the password change made on another device first", although nothing was changed anywhere. The same holds for the session in which somebody joined by invitation. The check is in `auth_service.dart:3447`; the unlock without the server never sets what it asks for. Seen in a run on 50f5213; the same line is in p32ph and p31s.
2. **Page: a member the backup does not know is told "wrong password".** That is false. A new invitation gives her a new id, and her unsent text stays sealed under the old one, so it never opens. Today `rejoin` brings the old id back; after X nothing does until the new start (4.4 to 4.6).

## Existing tests that already guard parts of this

Not written again:
- "Went back" is seen, also when the numbers have caught up: `test_rollback_commit_token_sm7.py`, `test_r11_rollback_one_reply.py`, `test_web_rollback_accept_sm71.py`, `test_web_full_pull_rollback_sm75.py`, `test_review7_phone_commit_token_rollback.py`, `test_r11_phone_rollback_one_reply.py`.
- The words of `sezam push` and `sezam status`: `test_review7_rollback_shown_cli.py`.
- The saved copy: `test_server_restore_r5v5.py`, `test_r11_web_restore_export.py`, `test_r12_n7_phone_resync_crash.py`, `test_r11_phone_full_resync_password.py`.

Some of these also have cases about the 410 answer or the repair; those cases go with L1 and X. `test_marks_stay.py` borrows three helpers from `test_r13_x2_push_conflict_no_pull_explains.py`, and the week borrows two names from `test_r13_phone_member_shared_folder.py`. If X deletes one of these files, move the helpers first.

## How to run

In the worktree, one process at a time:

    python -m pytest -q tests/test_guard_server_put_back.py tests/test_guard_an_ordinary_week.py tests/test_marks_stay.py

Without the phone (`-k "not phone and not ordinary_week"`) it takes about one minute.
