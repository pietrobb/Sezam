# Package X and L1: the core, the server and the random test

Written 29 December 2026. I read p41a (50f5213); line numbers are p41a's unless another tree stands beside them. The four other trees (p31s, p32, p32ph, p32pg) change almost nothing here; section 6 says what. `V/` is `src/sezam/vault/`, `S/` is `server/app/`, `C/` is `core/src/`. Numbers without a mark are counted; "(e)" is a guess.

**L1** = delete marks are never cleared any more. **X** = the old recovery after a loss goes, before the new start is there. Between X and 4.3, a device that sees a server that went back says so, lets the person read and type, and sends nothing.

The table of all saved seeds and programs is `x.seeds.md`.

## 1. The short answer

1. **Nothing in the core or on the server that X deletes serves a healthy team, with two exceptions.** Both would be easy to delete by mistake:
   - `fork::readmitted` also decides whether a member keeps his public links when the admin removes and adds him again in one step (2.1).
   - `_refuse_superseded_recovery` on the server looks like recovery after a loss and is not (3.2).
2. **The plan misses about 380 lines that only the old recovery uses:** about 270 in `C/server.rs`, about 110 in `S/team_log.py` outside lines 713-979. Beside them stand the refill half of `/api/bootstrap` and the rules for "the log retired this account's key", which nothing can reach after X (2.2, 3.1, 3.3).
3. **After X and L1 the random test tries a restored server in no sense at all.** `server_restore` is its only step that puts a backup in, and it goes. It needs a new, smaller step (section 5). This is the most important thing to build here.
4. **Messages would tell people to run commands that no longer exist**, among them the very sentence for "the server went back" (3.5).

## 2. The core

### 2.1 X: `fork.rs` (305 lines) and `fork_follow.rs` (219 lines)

| function | who calls it | another case than a loss? | do |
|---|---|---|---|
| `fork::fork_refusal` 71, `fork_abandoned` 259 | desktop `V/team_log_fork.py` 264, 288, 320-324, 362-366; page `teamlog.js` 195-223; phone `_followFork` (`team_log_client.dart` 1043) | No. Two different records with the same number need a server that lost one | delete |
| `fork::restore_part_end` 294 | desktop `V/team_log_local.py` 516 (sends to `/restore` at 522), page `restoreWebTeamLog` (`app.js` 11959), phone `_restoreTeamLog` (`team_log_client.dart` 592, 621) | No. It cuts a lost log into parts | delete |
| `fork::change_key` 26 | the two above, and `V/pending_states.py` 682-687 | No (that place compares a queued change with a branch) | delete with its caller |
| `fork_follow::follows` 61, `split` 92, `take` 180 | the same three `follow` functions | No | delete |
| **`fork::readmitted` 272** | the functions above **and `replay.rs` 514** (`Step.readded`) | **Yes, see below** | **move** |

**The live case of `readmitted`.** `sezam team-log readmit` puts "remove Boris" and "add Boris" into one append (`cli_team_log.py` 489). On a removal the server deletes the public links that member made, unless the core says `readded` (`S/team_log.py` 536). Delete the function and set `readded` to false, and an ordinary readmission silently kills all of Boris's public links.
*Do:* move the 20 lines into `replay.rs`. Guard, green today: *Boris has a public link; the admin readmits him in one step; the link still opens.* When 3.4 removes the pair "remove and add", rule and guard go together.

Two more fields of `Step` lose their reader: `todays_rules` and `admin_policy` *per record* are read only by the restore (`S/team_log.py` 314, 320). The functions behind them stay: `admin_policy_refusal` judges every append (608, and the desktop's `team_log_local.py` 443).

**`passed_rotations`** ("which changes of keys were passed over") has only callers that follow a branch: `V/team_log_fork.py` 258, page 11343, phone 950. It goes, with `team_log_passed_rotations.json`.

`resolve.rs` and `rotated.rs` stay (`resolve` until 3.4).

### 2.2 X: `server.rs`, not in the plan

Lines 16-240 (`own_rotations`, `after`, `restored_keys_refusal`, `uploader_team_admin`, `revoked_author_refusal`) and their entries in `run` (449-496) are called from `S/team_log.py` 725, 775 and 841 only, all inside the restore. About 270 of 521 lines. In the same file stay `tree_owner` 245, `is_below` 286 and `unvouched` 316: every push uses them. Of `server_rules.json` only the cases of the first group go.

### 2.3 L1: the cleared marks

| what | where in the core | callers |
|---|---|---|
| `gone`, `Gate::FromZero` | `gate.rs` `gate()` 72 | desktop `pull_gate` (`V/sync_pull.py` 49, used at 200, `sync_state.py` 381, `saved_copy.py` 57); page `app.js` 3299, 10575; phone `pullGate` (`sync_service.dart` 195, used at 2257, 2286) |
| the floor in `next_cursor` | `gate.rs` 108 | desktop `cursor_after` (`V/sync_pull.py` 63, used at 393 and `sync_resync.py` 1032); page 3340-3358; phone `nextCursorAfter` 221, used at 3030 |
| `gc_explains`, `live_state_hash` | `gate.rs` `check_state` 159 | desktop `V/sync_state.py` 289; page 3646, 3718, 10530-10554; phone 2918-2978 |
| `collected`, `gc_floor_seq` of `against_held` | `pull.rs` 100-185 | desktop `V/sync_apply.py` 145; page 4169, 4200; phone 4137, 4245. In p32: `sync_apply.py` 172 |

**Which other case reaches them?**
- **The rules themselves: none.** Since 4.1 an honest server sends the floor 0 and never 410 for a pull. `gc_explains` asks for a floor above 0, so it is dead today. Only `tests/legacy_gc.py` still fills `collected_objects`.
- **The list from 0 stays alive.** Four ordinary things ask for it: a new device; a conflict no delta explains; a copy held for a retired key; own wrapped keys that do not open. L1 removes one reason to ask for it, not the list.
- **A list from 0 that leaves something out** can only come from a server that lost data or lies, because the honest list holds every object of everybody. So `_mark_not_served` (`V/sync_orphans.py` 26) never runs with an honest, whole server. It stays until 4.3, as the plan says; this is guard 3.

With the floor 0 the new `next_cursor` is `max(max_commit_seq, last_seq)`. It no longer reads `head_commit_seq`. **The field itself stays in the reply:** `gate()` uses it to see that a server went back.

**One commit for the core and all callers.** The core refuses unknown fields and demands `ReplyHead.gone` and `HeldIn.gc_floor_seq`; a program that still sends one, or no longer sends the other, cannot pull at all. The server alone may go first: the clients read a missing floor as 0.

Tests in the core that go: `gate.rs` 220 (`a_compacted_cursor_pulls_from_zero`), 313, 365; the fields in `json.rs` 63, 101, 171, 196 and its tests 308-472. Vectors to cut: `rollback_gate.json` (17 cases), `next_cursor.json` (9), `not_served.json` (9), `lost_by_server.json` (11). Vectors that go whole with X: `team_log_fork.json` (59), `team_log_fork_follow.json` (24), `team_log_restore_parts.json` (7). `resolve_change.json` (82) stays.

## 3. The server

### 3.1 X: `S/team_log.py`

The route: `S/routers/team_log.py` 81-87, `TeamLogRestore` in `schemas.py` 462, `S/authority.py` 207. Behind it, lines 713-979. **Also only for the restore, and not in the plan:**

| lines | what |
|---|---|
| 42 | `MAX_RECORDS_PER_WHOLE_RESTORE` |
| 262-291 | the `restore` branches in `_prepare` |
| 294-326, 328-349 | `_refuse_rules_beyond_appends`, `_append_ends` |
| 359, 376-390 | the `restore` argument of `_under_lock`; `prepare_restore` |
| 436-496 | `history=True` in `_check_against_users` |
| 551-576 | `_removals_of_unnamed`, whole (see below) |
| 679-691 | `_log_named_recovery` |

`_removals_of_unnamed` is also called by the ordinary append (597). It lets an admin add and remove, in one step, a member the log does not know. Only `V/unnamed_removal.py` makes such a pair, and only after a loss or in an organisation without a log. It goes with that module.

### 3.2 What looks like X and must stay

- **`_refuse_superseded_recovery`** (618-676). The ordinary append calls it (595). Live case: Anna prints new recovery shares on one computer while a slow request with the older shares is still on its way from another. Without the check the older shares win, and the paper in the safe opens nothing. Only the arguments `uploader` and `before` serve the restore.
- `rebuild_write_acl` (177): `main.py` 222 calls it at the start of the server.
- `core_rule` (704): `sync.py` and `personal_tree.py` use it.
- `_remember(stale)`: a server whose database is put back while it runs. That is package s1/s2.
- Everything of s1 and s2: backup, restore, information file, "the database is not whole".
- The admin's `allow-key-reset`.

### 3.3 X: rules nothing can reach any more

**"The log has retired this account's key."** The log names new keys and the account's row still has the old ones. That came about only when a lost log was put back over an older table of accounts. Since s1 log and accounts are one database and change in one transaction. After X nothing makes this state. It stands in: `dependencies.py` 95-110, 160-197, 237-251; `S/auth.py` 165-178, 231, 257; `routers/auth.py` 680-727; `routers/ai_policy.py` 139-165; `routers/sync.py` 778, 789-799, 1595-1615.
*Do:* take it out in a commit of its own, after X, not inside it. These lines decide who gets in, and a mistake here locks people out. First look whether the start of 4.4 can make the state again (e).

**`/api/auth/rejoin`** (`routers/auth.py` 379-491): one case, "the log knows the account and the table does not". Callers: `V/reseed.py` 188, page none, phone `rejoinServer` (`auth_service.dart` 3862). With it go `RejoinRequest` (`schemas.py` 333), `reseed_message(rejoin=)` and `verify_reseed_signature` (`S/auth.py` 113-133, 182), `identity_archives.restore`, `errors.py` 51, `S/authority.py` 55-59.

**The refill half of `/api/bootstrap`** (`routers/auth.py`, about 232-352: user id, epoch, proof). Its only caller is `V/reseed.py`. Not in the plan; two other readers found it too. The other half, the first start of a server, stays.

`issued_before_account` (`dependencies.py` 140-157) refuses sessions older than the account's row. Today only refill and rejoin make a row anew. **Keep it:** the new start makes rows anew, and story Y ("a session that was ended stays dead") needs exactly this.

### 3.4 L1 on the server, and the organisation without a log

- L1: `routers/sync.py` 1188-1214 (`collected`; what is left is `_number_allowed(obj.version, 0)`), 1765-1783, 1867; `schemas.py` 586; `errors.py` 44-46, 78; `database.py` 261-292, 703; `whole.py` 116-125; `unsigned_fields.py` 49, 170, 194, 203, 508, 688. `whole.py` reads the floor at every start: take it out in the same commit as the column, or the server does not start.
- **Other 410 answers stay.** They mean "this invitation or link was used or has expired": `routers/users.py` 111-122, 455; `routers/auth.py` 882-903; `share.js` 87; phone `auth_service.dart` 2525, 2626. Do not search and replace by the number.
- An organisation of several people without a log: `no_log_founder` and `team_admin` in `S/authority.py`; `dependencies.py` 116-135, 409; `routers/users.py` 29, 189, 191; `team_log.py` 256-259, 518-528; `admin_code` in `sync.py`; `personal_tree.py` 48-54. `lone_account` stays: one person alone needs no log.

### 3.5 Sentences that would be false

These stand *outside* the deleted modules, so a compiler or a test does not find them:

| where | what it says |
|---|---|
| `V/sync_common.py` 48-49 | the sentence for "the server went back" itself (`sync_pull.py` 275 prints it) names the old way out |
| `V/sync_common.py` 342, `V/pending_states.py` 856 | `reseed`, `rejoin` |
| `S/restore.py` 42 | the text after a restore on the server (package s2: only the text) |
| `S/dependencies.py` 167 | `sezam server reseed` |
| page `i18n.js` 280, 693 | `sync.rollback_confirm`, both languages |
| `V/team_log_state.py` 76, `cli_team_log.py` 165, 199 | `forget-pin` |
| `docs/EMERGENCY_KIT.md` | `sezam server reseed` |

*Do:* one sentence for all until 4.5: the server went back; you can read and type here; nothing is sent; keep this computer and tell your admin. And a search test: no text names `reseed`, `rejoin` or `forget-pin`.

### 3.6 Two places that may lose their reason (e)

- `V/crud.py` 3243 `reseal_trash`: a new folder key also seals the trash again. Its comment gives a refill as the reason. With the line switched off the program that came with it (19) stays green. **Do not delete it in X:** a former admin's key may still be the only one that opens the trash. Decide in 3.3.
- `V/sync_resync.py` 511-525 `taken_over`: for a key "which the admin sent again as theirs". Sending again is `key_resend.send_as_own`, which X deletes. No scripted test I tried catches its mutant KC43.

## 4. The random test (`tests/test_sync_state_machine.py`, 9,359 lines)

74 steps, 11 checks after each step ("invariants"), 94 scripted tests. The 44 functions named in 4.1 and 4.2 as *whole* have about 1,000 lines.

### 4.1 What serves L1

| part | lines | do |
|---|---|---|
| step `gc_tombstones` | 4137-4151 | goes |
| step `zeroed_list_after_a_410_...` | 4047-4103 | **keep the promise** ("a list from 0 deletes nothing"), reach the list by another way: a new list after a conflict, or a full download. It runs only without a team today; let it run with one |
| step `server_lies_into_full_resync`, trigger `gone` | 3733-3815 | the trigger goes, `check_token` stays |
| lie `gc_floor` | 344, 3506-3545, 3687 | goes |
| excuses for a cleared delete | 491-493, 729-734, 1113, 1250, 1790-1813, 3343, 4498-4514, 4916-4921, 5268-5345, 6414-6420 | go: each was a permission to lose something |
| scripted tests | 6484 (half), 6505, 6595, 7501, 8546 | live on without the clearing; details in `x.tests-2.md` |

### 4.2 What serves X

| part | lines | do |
|---|---|---|
| step `server_restore`, notes of what it took | 4158-4211 | replaced, section 5 |
| step `server_backup` | 4153 | **stays**; six saved programs use it and the new step needs it |
| steps `operator_loses_the_log`, `operator_loses_the_server_and_a_device_reseeds`, `user_forgets_the_pin`, `member_forges_a_restore_of_the_lost_log` | 5586-5866 | go |
| helpers of these | 5507-5584, 5868-5999 | go. `FORGERIES` (5382) stays; of the paths ("append", "restore") at 5369 only "append" |
| accounts and grants lost by a restore | 494-505, 673-760, 1331-1384 | go |
| permissions to wait for the log or for another computer | 1017, 1159-1240, 5062-5139 | go |
| page: waits and excuses | 2451-2543, 2700-2741, 2817-2835, 2917 | go, except what the new step needs (`_web_accepted_restore`, `_web_held_set_aside`, until 4.3) |
| phone: waits at sign-in | 3226-3300 | go |
| at the end: "bring back who a device waits for" | 4620-4727 | go |
| removed members and their branch | 6242-6327, 6327-6420 (`ahead`, `remade`) | the excuses go, the check stays |
| check `a_waiting_member_has_a_way_out` | 6422-6433 | goes: nobody waits any more |

**What stays and must not be thinned:** `server_lies_about_the_log`, `_serve_a_lie`, `the_server_log_follows_the_rules`, `every_device_holds_one_log`, `no_device_loses_key_material`, `ai_stays_off`, and the page's checks after a lie (3142-3215).

This is the gain: most of these lines are *permissions*. Today the random test accepts "Boris cannot read this folder" if one of about a dozen excuses fits (e). After X that is simply a fault.

`stolen admin key, second admin on the way` (5509) is tried only against a lost log. The attack is real for the new start: story 21.

### 4.3 Scripted tests in this file

27 of the 94 need a loss: 22 through a step of X, 3 empty the log by hand (8602, 8638, 8677), 2 through a saved seed (9297, 9341). `x.tests-2.md` has the verdict on each. The four to be careful with: 6971 ("AI off" stays off), 8460 (all forgeries), 8602 and 8638 (what came before the log could judge it is judged again). They are ordinary promises that only *use* a loss.

## 5. Does the random test still try a restored server?

**No.** After X and L1 it tries only a server that *lies* about its head (`check_token`) or about the log. A lying server is asked twice and then tells the truth. No random run would ever meet a server that really lost something, until 4.4. Only the small model in `tests/model` would.

That is the time in which the rule is new: *says so, sends nothing, loses nothing*. I propose this, together with X:

**Step `server_restore`, new sense.** `server_backup` stays as it is. The step puts the backup in, and then for every device that had seen more than the backup (desktop, second process, page, phone, each member):
1. Its next sync says "the server went back". It does not say "wrong password" or "conflict".
2. The server's tables are the same before and after that sync: nothing was sent.
3. The device locks, opens again without the server, and shows everything it showed before, and what is typed now.
4. A device that had seen no more than the backup just goes on.
5. A new device gets exactly the backup's state.

Then two ways:
- *The backup has the same team log:* the full download is allowed until 4.3. The saved copy written first must open and hold every text of this device that the server lacks. Then the run goes on.
- *The backup has a shorter log:* the run ends here. The devices keep refusing. 4.5 replaces this end with the new start.

`x.tests-2.md` (2.4) asks for the first of the two ways. I agree: about 30 surviving tests use such a backup.

**Why it is cheap:** the step needs no excuse. The notes about lost accounts, lost grants and waiting devices all go. About 60 lines (e) in place of the 1,000.

**What it cannot find:** whether the team gets going again. That is 4.4 to 4.6, stories 7 and 8, with the parts `Honest`, `Keys` and `Forger` of `test_inv2_restore_within_append.py`. Keep these three helpers when that file goes.

## 6. What the other trees change here

- None of the four changes `gate.rs`, `fork.rs`, `fork_follow.rs`, `server.rs` or the restore route.
- **p31s** adds three lines to `_check_against_users` (456): a new key nobody can use is refused, `... and not history and ...`. When `history` goes, drop `not history` there too. Its later functions stand three lines lower. In the random test it replaces the note about stale own wraps by `dek_mgr.unopened()` (708-714).
- **p32, p32ph, p32pg** change `C/pull.rs` (`Base`, `says_mine`, `says_base`; two deletes of one thing no longer disagree). L1 touches the same functions `against_held` and `collected`: do L1 after they are joined.
- **p32pg** rewrites the page's part of the random test (`_web_do` about 2714, `_web_write` 2880-2900, `web_delete_entry` 3045). Take its version, then cut.
- All 25 programs that live on were recorded before 3.2. Run them once after 3.2 is joined, *before* X starts; otherwise nobody can say which of the two broke one.

## 7. Order

1. **Guards first**, all green today: the public link after a readmission (2.1); W1 to W5 of `x.seeds.md`; the three guards of the plan (tablet away for 200 days; a restored server is seen by desktop, page and phone; a list from 0 deletes nothing).
2. **L1**, one commit for core and callers. The step `gc_tombstones` goes in the same commit, and with it all 60 seeds of the random test stop fitting. So empty the seed file here, not in X.
3. **The new `server_restore`** goes in as the first commit of X, beside the old steps switched off. It must be green before the first module is deleted: it is the guard for all the rest.
4. Desktop, page, phone, each its calls first and then its modules.
5. Core and the server's route last, with the 380 lines the plan does not name.
6. The rules nothing can reach (3.3), alone.

Mutants: AO1, OW1, RS19 and KC43 name a seed or program that goes; `x.seeds.md` section 6 says where each one goes.
