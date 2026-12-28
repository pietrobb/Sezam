# Clean start: what falls away because nothing from before the first release exists

28 December 2026, second version, after two critics (section 7). Tree read: `wp/p31k` (c33442f); looked into p31s, p32, p32ph, p32pg, p41a. Built on the four inventories `clean-server.md`, `clean-desktop.md`, `clean-phone.md`, `clean-page-core.md` (here **S**, **D**, **P**, **W**: "D 11" = clean-desktop, list 1, entry 11; "S F" = clean-server, part F). They hold every place with its line; this text decides what is done when. No test was run, nothing was changed.

`V/` = `src/sezam/vault/`, `S/` = `server/app/`, `C/` = `core/src/`, `M/` = `mobile/lib/services/`, page = `web/static/js/app.js`, "the random test" = `tests/test_sync_state_machine.py`. **(c)** counted, **(e)** estimated. Lines are program lines without tests.

**In short.** Four things go before 3.3a or soon after: the leftovers of old formats (package **L**, about 2,700 lines), the old recovery after a loss (package **X**, about 5,700, *only if the user says yes, question 3*), the many ways in which a first account can exist without a team log (package **F**, about 750), and old scripts (3,699). The largest gain is not lines: **4.7 as an upgrade disappears**, the only step that would have rewritten every existing vault; and with X the packages 3.3 to 4.5b are built without a second, old recovery running underneath. The new designs themselves stay nearly as large: they serve restored servers and devices that are behind.

---

## 1. The rule

1. Nothing made before the first release is read, converted, repaired or answered. No package writes an upgrade step. New columns go straight into the table definitions (`S/database.py` SCHEMA_SQL, `V/schema.py`, `M/database_service.dart`, the page's `openDB`).
2. **A package that changes a stored table or form raises that program's number by one and writes no step** (on the server it raises `FIRST`). So a test vault of last week's build gets the sentence too, never a crash. The release takes the numbers as they are then. The log's number stays 3 (L2).
3. **Not old, and it goes on working:** a backup, disk image or device of last week; a device away for months; a restored server; a device whose password or keys are behind; imports from other password managers; and, after the first release, a program one release behind. So each stored format keeps its number, the sentence "this is of a newer Sezam", and on the server the engine of numbered steps.
4. Before a line marked "old", "legacy" or "before R12" is deleted, ask: *can somebody whose vault was made by the released program get here?* If yes by any case of point 3, it stays and only the comment changes. The inventories' lists 2 name about 75 such places. **Read list 2 of your program before you delete anything.**
5. An older thing gets one sentence, and nothing in it is changed. No "convert", no "try anyway", no deletion.

### What an older thing meets: one place in each program, all exist today

| Where | Today | Change |
|---|---|---|
| **Desktop vault** `V/db.py:167-185` `check_vault_schema`; a backup or snapshot comes to the same function (`V/snapshots.py:423-427`) | number 4, lets 3 in and rewrites it | number **5**, `UPGRADABLE_FROM` goes. "This vault was made by a trial version of Sezam. This program cannot open it; nothing in it was changed. Make a new vault." |
| **Phone** `M/database_service.dart:329-345`; the page `vault_schema_refused_screen.dart:9-20` | number 11, lets 10 in | number **12**, every lower one refused, same sentence |
| **Server** `S/database.py:_bring_up_to_date` (681-690), `S/restore.py:69-79`, `S/upgrade.py:65` | `SCHEMA_VERSION = len(STEPS)` = 1 | `FIRST = 2; SCHEMA_VERSION = FIRST + len(STEPS)`, `STEPS = ()`. Lower than `FIRST`, or without the column: `NotWhole("a trial version of Sezam made this database; nothing was changed. Start with a new, empty database")`. The same line in `restore.check`, *before* a table is touched. About 8 lines (e): `run_steps` and `new_tables` count from `version - FIRST` |
| **Team log** (all programs) `C/teamlog/canonical.rs:173` | knows 1 and 2 | one number, **3** (L2). Another number: refused, the log held here is unchanged |
| **Desktop, the saved sync state** `V/sync_state.py:282-287` | "Create the vault anew" | the check stays; the text becomes "made by another version of Sezam: update Sezam; nothing was changed" |
| **Page** `openDB`, 6454-6473 | `indexedDB.open('sezam', 3)` | **stays 3**: a browser that once opened a trial page has 3, and asking for a lower number fails for good. Only the comment goes. A trial key pair left there is harmless: `openLoginKeypair` asks `/api/auth/recover` and replaces it |

**Why not begin again at 1.** A trial vault or test database would be told "Update Sezam, this is newer": a false sentence that sends people in a circle. The log takes 3 because `p44.design.md` says 3 everywhere.
**Test for each place:** the file (database, backup) is the same byte for byte afterwards.
**Two git tags:** `last-program-for-trial-vaults` before L4 deletes the readers, `before-old-recovery-goes` before X.

---

## 2. What is taken out before the new designs

### 2.0 At once, in the trees that are being built
Not joined yet; taking it out now is cheaper than joining and deleting it.
- **p41a, one more commit:** the server's half of L1 (S F). Its tests around `tests/legacy_gc.py` (58 lines, used by 20 files, c) are new and already void. The clients read a missing `gc_floor_seq` as 0, so the server may go first.
- **p32ph:** the step for `unsent_team_keys` (P 1.11, but **the first half of `_keepKeysOfUnsent` stays**: the phone locks itself between typing and storing); `tests/test_phone_of_b896ea5.py`, `phone_b896ea5_test.dart`, `make_phone_b896ea5.py`, `fixtures/phone_b896ea5/`.
- **p32pg:** `test_web_record_of_b896ea5.py`, its maker and its 110 KB record; the two lines with `asked`; `withLegacyWebBase` (W 1).
- **p32, all:** section 8 of `p32.design.md` is void except "The page's safety file". Before the three-files tests go, look whether `test_phone_unsent_edit.py` and its page and desktop brothers also promise "each typed text goes out exactly once". If not, move that check there first.
- **p31s:** only words in tests (D, "What the builders no longer carry"). The rule itself stays: one bad public key in the log stops nobody else.

### 2.1 The parts
Always: full CI green after each part; each deleted test gets the line "old test, its promise, new test"; one person joins `authority.py` (both), `AUTHORITY_MAP.md`, `unsigned_fields.py`, `METRICS_RATCHET.json`, `CORE_CALLS.json`, `mutants.py`, `schema_double.py` and the page's built core. A part that only deletes has no red test of its own; it gets a **guard**: a test that is green before and must stay green, written first where it is missing.

| Part | What | Programs | After | Gone | New | When |
|---|---|---|---|---|---|---|
| **L1** | cleared delete marks: ledger, floor, 410 | all, one commit | 3.1b, 3.2, 4.1 part 1 joined | 500 (e) | 5 | first |
| **X** | the old recovery after a loss | all | L1, **and the user's yes** | 5,700 (3,630 c) | 60 | before 3.3a |
| **L2** | one version of the log rules; names in the first record and in every `member.add` | core, server, desktop, page | L1 | 110 (c/e) | 75 | before 3.3a: later all vectors and new tests would be made twice |
| **F** | first account, its login record and the log in one request | all | X, L2, `auth_salt` | 750 (e) | 150 | right after L2 (same two records, same tests); before 3.4 and 4.1 part 3 |
| **L3a** | the sign-in: `auth_salt`, accounts without key settings, the server's half of renamed accounts | all | 3.2 joined | 380 (e) | 15 | `auth_salt` before F, the rest at the latest before 4.1 part 3 |
| **L3b** | the server alone: old upgrade, old wire forms, second recovery route, dead routes; old scripts | server, `scripts/` | none | 350 (e) + 3,699 (c) | 20 | before 3.3a, whose first commit works in the same files |
| **L4** | the desktop's own old things | desktop | 3.1b, 3.2 joined | 735 (600 c) | 15 | entries 3, 4, 9, 13, 17, 18 before 3.3a (same files), the others any time |
| **L5** | the phone's own old things | phone | 3.2 phone joined | 500 (c/e) | 5 | beside 3.3a to 3.4 |
| **L6** | the page's own old things | page | 3.1b, 3.2 page joined | 125 (e) | 5 | beside 3.3a and b, before 3.3c |

**Side by side:** L1 alone, X alone. Then one person L2 and F, a second L3b, then L4. Never together: L1, X or F with anything that touches the core; L2 with 3.3a commit 1. With four cores and a nearly full disk, no more than two parts with full test runs at a time. *There is no L7 any more:* the spellings of a password are in 2.2.

### L1. Cleared delete marks (S F, W C, D 19, P 1.10)
- **What it was for:** old servers threw marks away after 90 days and answered 410 to a device that had been away longer. p41a ended the throwing away and kept the rest "for old databases". There are none.
- **Goes:** table `collected_objects`, `gc_floor_seq`, the clock's columns, 410 with its text; core `gone`, `Gate::FromZero`, `gc_explains`, `collected`, `live_state_hash`, the floor in `next_cursor` (becomes "the higher of the two"); desktop `V/sync_reask.py:137-156`, `V/sync_pull.py:203-219`, parts of `V/sync_push.py`; phone 202 lines (c) with `keepOverCollected`, in p32ph also `buildOnNamedCopy`; page about 50.
- **One commit for core and all callers.** The core refuses an unknown field and demands `gc_floor_seq` in `against_held`; if one caller is forgotten, every sync of that program fails.
- **Looks alike, stays:** `full_resync` with `since=0` (new device, restored server); `_mark_not_served` and `NOT_SERVED_META` (a list that leaves rows out deletes nothing) until 4.3; the other 410 answers (invitation or code used up); the marks themselves, for ever. `_RekeyRebasedOnCollected` has a wrong name: three live cases raise it. Rename it.
- **Guards first:** (1) a tablet away for 200 days with one unsent edit: ordinary pull, all deletes arrive, the edit is still there; (2) a restored server that is behind the device: "went back" is still seen by all three programs; (3) a list from 0 that leaves rows out deletes nothing.
- **Saved cases of the random test, here and not in 5.2.** A rule that disappears changes how every later step is drawn: all 60 saved seeds of the random test in `tests/property_seeds.txt` stop fitting (the 11 of `test_inv2_restore_within_append.py` do not). 45 of the 135 programs in `tests/property_programs.json` use `gc_tombstones` (c). For each seed and program read its comment: is there a scripted test for the same finding? Then delete it; if not, write the story down as a scripted test or record it again without the step. `tests/conformance/gc_collected_tombstone.json` goes with its call at `test_sync_conformance.py:403`. In the random test itself: the action (4140) and the excuses at 492, 1790/1812, 3342, 4137-4150, 4495-4516, 4915-4921, 5267-5337, 6414, 6508-6527, 7518-7519, 8563-8564 (about 110 lines, c).
- **First commit, before any code: `docs/ZNAME_OBMEDZENIA.md` from about line 653 to the end goes** (3,604 of 4,256 lines, c). It is a diary of findings; 76 of the last 122 commits had to write in it (c), and every deletion of this plan would have to again. Save first, into the technical document: "Triedenie nálezov pre vydanie" (4026-4057) and "Menšie veci z review 11" (3139-3157). Look at 861, 2992, 3018, 3192: they say "ostáva otvorené"; what is still open goes into the list "Známe otvorené". The part before, "Bežné scenáre" to "Obnova servera", stays: `tests/test_tooling.py:117-130` reads it.
- **Tests that lose their subject:** 17 small desktop and server files (1,430 lines, c), about 10 page and phone files; names in S F, W C, P 1.10. Several promise "two devices deleted the same item under one number": that stays true and needs another set-up, not the bin. About 40 mutants.

### X. The old recovery after a loss (needs question 3)
- **What it was for:** after a restore each device puts lost log records, keys and rows back by itself, follows a branch of the log, makes lost re-keys again. All of it is deleted in 4.6 anyway, because a new start (4.4 to 4.6a) replaces it. Its only purpose until then would be that 3.3 to 4.5b keep it alive: with exceptions, moved helpers and a second kind of restored server.
- **Why it may go early now:** the stop line of PLAN.md "old recovery code is deleted in the same package that brings its replacement" protects people who use the program in between. There are none, and nothing is released before the rehearsal. **It is still a stop line the user approved: without his yes it is not lifted.** Then X is not built, everything below marked "if X" does not hold, and the deletion stays in 4.6a and 4.6b as planned.
- **Goes (c, whole files):** desktop `team_log_fork` 372, `team_log_withdrawn` 132, `team_log_forget` 129, `log_put_back` 65, `lost_grant_keys` 59, `lost_rekey_record` 362, `unnamed_removal` 216, `lost_log_key` 159, `resync_went_back` 262, `key_resend` 377, `reseed` 708, together 2,841; core `fork.rs` 305, `fork_follow.rs` 219 (`replay.rs:514` uses `fork::readmitted`: move or drop it with the pair, L2); server `S/team_log.py:713-979` with the route `/restore`, 267. **(e):** page 680 (`followWebTeamLogFork` and what it calls), phone 450 (`_followFork`, `rejoin`), `team_log_local.py` and `cli_team_log.py` about 450 (the queue's part stays), `/api/auth/rejoin` 95 (callers: `V/reseed.py:188`, `M/sync_service.dart:856`), and the two rows of old teams: moving a team into the log 285 (D 11), an organisation of several people without a log 210 (S E, D 10, W 11, P list 3 no. 4).
- **What a device does after a loss until 4.3 brings the new state:** what it does today before it asks: a push stops (`SERVER_ROLLBACK_META`, `V/sync_push.py:94-107`), the log that went back is refused. It says so, reads and types on, sends nothing. X only takes away what comes after: `_restore_server_team_log`, following a branch (`V/team_log_local.py`, about 385-411), `_requeue_lost_by_restore` (`V/sync_push.py:183`). `full_resync` stays until 4.3 and no longer sends anything again; it writes the saved copy first, as today.
- **About 60 calls in 13 other files** (c, a rough script: `sync_push` 14, `sync_resync` 11, `crud` 8, `team_log_local` 6, `revocation` 6, `key_change` 5 ...). For each write one line: *which case other than a loss gets here?* If there is one, the function moves and stays until its named package. Known ones:
  - `lost_log_key.forget_superseded_own_keys` (`V/sync_collect.py:110`): somebody was admin for a while and his new folder key was refused. Can happen without a loss until 3.3b; look at it first.
  - `unnamed_removal.refuse_half_a_removal`, `goes_with_their_rekey` (`V/sync_writers.py:165`, `V/sync_apply.py:597, 631-633`, `V/revocation.py:200, 829, 932`, `V/team_migration.py:308`): exist for the pair remove + add (L2) and for restores; both go together.
  - `team_log_withdrawn` (`V/team_log_local.py:273, 442, 992, 1033`) also guards against a lying server that keeps a refused record and shows it later. p33 already names this as a known limit (its section 11, last paragraph). It goes; the limit moves into the technical document now.
- **Stays:** `rekey_trash` 372 and `reseal_plan` 309 **until 4.2b**. The first is a person's only way out of a conflict below a refused folder (`V/sync_pull.py:621, 635`), the second serves ordinary share code (`V/crud.py:61`). Also `resolve.rs` 130 (the queue uses it; 3.4), `rotated.rs` 96 (the page, `teamlog.js:341`), the pull's repair of missing envelopes (`V/sync_own_keys.py:281`) until p33's third question does its work, `team_log_identity_continuation`, `last_pushed_key_epoch` (4.1 part 4), and on the server everything of packages s1 and s2: backup, `restore`, the information file, "the database is not whole".
- **Order:** guards; desktop calls, then modules; page; phone; core and the server's route last, because the others call them; then the random test.
- **Guards first:** the server goes back to last week's backup, on all three programs: the device says it, opens offline, keeps what was typed before and after, sends nothing, and the full resync leaves a saved copy that opens. A restored server and a *new* device: it signs in and has the state of the backup.
- **Tests:** 101 files (34,321 lines, c, rough) name one of these modules; by no means all go. In the random test the steps `server_restore`, `operator_loses_the_log`, `..._reseeds`, `user_forgets_the_pin`, `member_forges_a_restore...` go with 104 of the 135 programs (c; together with L1 117), and the 11 seeds of `test_inv2_restore_within_append.py`.
- **So that no promise gets lost:** each deleted promise goes into one list, "new test owed by 4.4 to 4.6". 28 stories of a loss already stand in `tests/model/not_yet.json` under 4.4 (c); add to them. **4.7 may not begin while the list has a line.** The model keeps trying every restore in the meantime.
- **What then need not be built:** p33: "Exceptions that end with 4.6" in 1.2, the pair in 1.1, most of table 8.3; p41 5.1: the branch for missing vouchers (`V/sync_client.py:649-668`); p42 8.2: three moves; p43 6.3: `until_the_start.py`; p44 2.9: `WAIT_AFTER_LOSS`. About 250 lines (e) and, more important, the cases in every review.

### L2. One version of the log, with names from the first record on
- **Goes (W B1):** the list `RULES_VERSIONS` (`C/teamlog/mod.rs:33-37`), the branches for rules 1 (`canonical.rs:52,188`, `replay.rs:112,465,493,513`, `rejudge` 563-599), `todays_rules_refusal` (`rules.rs:203-230`), `src/sezam/teamlog.py:30-31, 265, 382-385`. On the server in `_refuse_rules_beyond_appends` **only** the loop over `todays_rules` (`S/team_log.py:313-318`) and the last paragraph of its text; the second half, one admin after each append, is live until the restore route goes (X, else 4.6a).
- **Stays:** `v` in each record, "this log follows rules this program does not know", `rules_downgrade` (its test uses a made-up number), and `S/team_log.py:279-287`: a new record must carry today's number. After the first release this is what an admin one release behind meets: his items go on, a team change says "Update Sezam". Only the comment changes.
- **New:** `data_schema` (`canonical.rs:11`) gives `genesis` and `member.add` one more field, `name`: UTF-8 in hex, 2 to 2,040 letters, valid text, without invisible signs. `State.members[..].name` holds it. Makers (c): `V/team_log_local.py:1155`, `V/revocation.py:944`, `V/team_migration.py:153, 173, 289, 493`, page `:12046`; the phone makes none. No program *shows* the name yet; that is 4.5.
- **One rule for names on the server** (`_check_against_users`, `_apply_to_users`): *refused is only a name that another active member of the log or another account bears* (`users.username` is unique anyway). Any other signed name is taken and written into the account in the same transaction. For somebody already in the log the program signs the log's name, for a new one the account's. If that name is taken meanwhile, the program offers the next free one ("Dana 2") and tells Anna to say it in the call in which she compares his fingerprint. **Do not refuse a name merely because it differs from the account's:** after a restore account and log may differ, and the admin could then admit nobody. *If X is not done first:* the rule is not asked for `history=True`, nor for the pair add + remove for an unnamed person (`S/team_log.py:550-583`); such a pair writes the log's name, else the id, and a name equal to the id counts as none.
- **The number becomes 3 here and is not touched again.** `start` comes in 4.4 as one more kind under the same number; nothing is released in between.
- **First red tests:** a first record without a name is refused; a name of another member is refused, a free name that differs from the account's is taken and stands in the account; a log with number 2 gives the sentence in all three programs and leaves the held log as it was.
- **The cost is in the tests:** all vectors with signed logs are made anew (`tests/team_log_vectors.py`; 7 of 127 scenarios go, c); 59 Python files write `"member.add"` by hand in 157 places, 36 files a `"genesis"` (c). First give them one helper `added(user, ...)` in its own commit without a change of meaning, then change the helper. F needs the same helper.

### F. The first account and its log are one step (if X; else inside 4.6b)
Today the first account is made in two requests, and its log only at the first invitation. So its key bundle names no log. That is why several forms of the bundle, the "states before the log" (`C/account.rs`), `team-log publish-anchor`, invitations and QR without `#g=`, `lone_account`, `_found_team_log_alone` and `webLoneAccountWithoutLog` exist. They look old and are written every day.
> *The program makes id, keys and the first record (with its name), computes the record's hash, seals the login record with this hash inside, and sends account, login record and log in **one** request. The answer was lost: the same request again gets the same answer. After this no account and no invitation without the log's name exists.*

- **Goes (e):** page and core 230, desktop 130, phone 280, server `S/routers/auth.py:103-196` (94, c), the bare key pair of 96 bytes (W 13, D 12; 40). One form of the bundle is left; a vault that never had a server has the field empty. In 3.4 the wish "Found the log" (p33 1.1) is then not built.
- **Not here:** `PUT /api/me/keypair` (`auth.py:1432-1538`), `/registration-resume` (610-639) and `S/routers/users.py:124-154` also serve *invited* people; they go in 4.5b part a5. The code from the console and the waiting of an empty database stay in 4.6b.
- **Why not without X:** reseed and rejoin make accounts without a log on purpose.
- **Before the release or never:** afterwards every form stays for good.
- **First red test:** killed or cut at each point of the first installation, then again: one account, one log, the password opens it on a second device. Guard: a vault used without a server for a year is connected and keeps everything. Question 2 decides whether page and phone need this request at all.

### L3a. The sign-in has one way (S B, C, D `auth_salt`; list 3 no. 1; D 6; P 1.2; W 9, 19)
- **`auth_salt`** is sent by all and read by nobody (25 lines server, 10 programs). It must go before F and 4.1 part 3, else it gets into the login record for good.
- **Accounts with keys but without key settings** (`users.argon2_params` empty): `PUT /api/me/kdf-params`, the two 426, the adopting in `/recover`, `STORED_MAX_MEMORY` and the flag `stored` in `C/kdf.rs`, `V/sync_client.py:229-268`, `_accountKdfFor` on the phone.
- **Renamed accounts, the server's half only:** `trim_stored_usernames` (`S/database.py:536-583`), `users.renamed_from`, `_login_renamed_account` (`auth.py:565-607`). The clean-up of old names is the only thing that ever renamed anybody (checked). p44 wanted this door for "Dana 2"; with names in the log there is a shorter answer (section 3, p44 item 8). The programs' loops over two names go in 4.1 (2.2).
- **Lock-out traps:** an account *without* key material rightly has empty settings: `/api/meta` and `_kdf_spread` must not fail on it. Damaged settings must give a server error, never the default (a wrong key looks like "wrong password"). The phone's fixed settings in `auth_service.dart:766-768, 3809-3811` **stay**: the salt is written before the settings, and a phone killed in between opens only through them; no test for it was found, so write it. `server_account_kdf` (`V/crud.py:219-257`) stays, only its comment changes.
- **First tests:** first account, invitation, password change, new keys, printed shares and `recover` on all three programs, first red (without `auth_salt` the server answers 422), then green. Lost: `test_legacy_account_kdf_review_n2` (keep "the settings of this vault beat the server's for the same salt"), `test_old_client_kdf_params_n2b`, and with the names `test_renamed_account_login`, `test_renamed_account_rotated_n8`, phone `inv3_account_name_test`, `r17_l_rotated_name_test`.

### L3b. The server alone, and old scripts (S A, C second half, D, G, H)
- **Goes:** step 1 of `upgrade.py`; "a log that goes on after its recorded end was written by an older Sezam" (then such a database is not whole: `S/whole.py:111-113, 151`); 426 for a base without a hash (`sync.py:104-123`); route `POST /api/org-recovery/store` (no program calls it, c; point its seven test files at `/api/sync`); `rotate-keys`; `rebuild_write_acl` (`team_log.py:177-198`); a short `SEZAM_HMAC_SECRET`; list H.
- **Two more routes no program calls:** `PATCH /api/users/:id/reactivate` (`users.py:521-565`) and `PATCH /api/share/:id` (`share.py:365-394`). Tests that name the first: `test_review9_server_reactivate`, `test_r17_s6_no_log_lone_account`, `test_r11_p1_9_team_log_required`, `test_revoke_admins_review12`.
- **The string form of the entries in the trusted log** (`_trusted_entries`, `auth.py:937-957`): three places *write* it today (`auth.py:341`, about 475, `users.py:164`). First let them write the other form, in their own commit; then the four reading lines go.
- **Scripts nobody runs, own commit** (c): `scripts/deploy_shamir` 100, `deploy_audit_rebuild` 101, `deploy_files` 32, `setup_demo` 271, `test_e2e_real` 840, `test_multiuser_e2e` 1,139, `test_stress` 1,063, `e2e_environment` 84, and `tests/test_e2e_server.py` 69. `setup_demo` writes `auth_salt` by SQL and empties tables. With them: `tests/test_deployment.py` 132-190 and 426-511 (194-425 and 512 onward stay), `test_review_gui_import_medium.py:171-217`, `test_spec_compliance.py` about 2066-2110, the marker in `pyproject.toml:105`. **`paramiko` stays:** the AI service uses it.
- **NOT NULL** for the columns S names, only after each INSERT was read: S list 3 no. 8 did not follow them all.
- **Stays:** the engine of steps with *its tests*, the only proof that the first real upgrade will not eat a database. Move them from the old databases onto one made-up step before the fixture `schema_9a7b17a.sql` goes. Also `_create_tables` (a first start that was killed); the recovery routes until 4.6; the branches for a damaged PIN hash (`share.py:159-163, 326-331`): they lock a broken row safely.
- **First tests:** a trial database and a trial backup get the sentence and stay as they were (red); a half-made new database is finished; killed in the middle of the made-up step, it goes on (guards).

### L4. Desktop (D 1, 2, 3, 4, 7, 8, 9, 13, 14, 15, 16, 17, 18, uncalled code)
Largest: import of an older vault 308, filling the key store 90, vault format 3 to 4 63. Each entry its own commit. D 14 goes together with W 10 (shares of version 1; **the second candidate stays**: it opens shares made on the page).
- **Not D 20: passwords with control characters stay** (`V/crud.py:2453-2456`, `V/key_change.py:198-199`). They look old and are not: page (`meetsNewPasswordPolicy`, 6264) and phone (`auth_service.dart:87, 3452`) accept such a password today, and "stronger settings" (`gui/main_window.py:1005-1043`) and "new keys" keep it. Without these lines their owner could do neither. Keep `tests/test_existing_control_char_password.py`. Optional: the rule for *new* passwords on page and phone too.
- **Traps:** `last_pushed_key_epoch` stands in the middle of entry 13 and **stays** until 4.1 part 4. `fold_personal_tree_keys` goes at unlock; whole only when reseed is gone. Entry 18: a new vault must then be marked "checked".
- **Red first:** formats 3 and 4 as vault and as backup, one sentence, file unchanged. **Before entry 17,** two tests: the answer of a push is lost, then new keys without a pull; and a row that is not queued and has no `held_signed` at its number (`V/sync_apply.py:240-253`). If one is red without those 40 lines, they stay. After entry 13 run SM14, after 2 and 3 "last week's backup with the password of then".
- **Tests that go:** `test_r13_older_vault_import`, `test_r11_part3_old_vault` (one stays), `test_old_key_change_left`, `test_r17_n1_rotation_legacy_copy`, `test_review11_personal_root_old_server`, parts of six others (D).

### L5. Phone (P 1.3, 1.4, 1.5, 1.7, 1.9, and of 1.8 the fingerprint key, "Legacy format", the wrong fingerprint)
Traps: **`_keepAsideDb` stays**, and files put aside are never deleted or overwritten. A row that is not sealed counts like any row that does not open: kept, not shown, stops nothing. `isOwnRow` and all rules for "no log yet" stay until F. Two tests set the database number back to 10 to get an empty key store and must do it another way. First red: a phone database 10 and 11 gets the sentence, file unchanged. Then: an unsealed row from the server shows nothing and stops nothing.

### L6. Page (W 1, 2, 4, 5, 6, 7 only its comment, 10, 14, 16, 17, 18)
Traps: `stale_kek:` records and `kdf_states` **stay**: the password was changed on another device while this page had unsent texts. The text "an older version set it aside" is wrong, the case is live: correct the text, or better fill `state.kdf` after a recovery (14427). First guard: exactly this case, with the previous password. Entry 7: the storage number stays 3 (section 1).

### 2.2 What is left to later packages, because they open the place anyway

| What | Lines | Goes with | Why there |
|---|---|---|---|
| The programs' loops over two account names: desktop 50 (D list 3 no. 1), phone 105 (P 1.6), page (W B2) | 155 | first commit of **4.1 part 4** (desktop) and **part 5** (phone, page) | they stand inside functions these parts write anew (`adopt_rotated_key_material`, `V/sync_client.py:530-672`; `adoptPasswordChangedElsewhere`, `auth_service.dart:3198-3292`) |
| **One spelling of a password:** the second and third try "as typed" and "decomposed" (W 8, D 5, P 1.1) | 280 | the same two parts, own commit, own reviewer | same functions. Traps below |
| The page's re-key journals of before S3 (W 3) | 99 | 3.3c | deletes the journal itself |
| Page: "queued item too large" (W 12); phone: rest of 1.8 | 70 | 4.3 | one way into the queue has no size check until the import goes |
| Archived keys without a certificate (`C/keyring.rs:93-95`); QR with a bare code | 15 | 4.5b | until then such an archive is **skipped**, never refused: one of them would shut the whole key ring |
| Queue of log records, set-aside list, `team-log queue / retry / discard`, `resolve.rs` 130 | in p44 8.1 | **3.4** (if X), else 4.6a | nothing sends lost records again |

**Spelling, the traps.** `canonical_password` stays for ever: the same letter typed on a Mac and on Windows must open the same vault. *Must be true first, in its own commit:* the core's Unicode table (`unicode-normalization` 0.1.26 in `core/Cargo.lock`) never changes a spelling silently. `tests/vectors/password_forms.json` gets cases with signs of the newest Unicode and with unassigned ones, and a test in all four languages, so an update of the crate that changes one spelling turns red. **Without this test the tries stay:** somebody could be shut out of his vault by an update. First tests: the two-sign spelling opens a new vault on desktop, page and phone, offline and at the server; a backup file and the printed shares' new password too. Keep from `test_password_nfc_review_m8` "both forms give the same key".

---

## 3. The designs still to be built: what falls away

Where a design says "4.7 must", "until 4.7" or "old", the lines below decide. Everything not named stays. **"if X"**: only with the user's yes to question 3.

### 3.2e (`p32.design.md` section 7, part E)
"An item deleted and cleared away" falls with L1. Left: "no place", "Recovered", "Unsent changes". New 140 -> about 110 lines (e). Its second first test becomes: *an item a colleague deleted while my device was away does not come back by itself*.

### p33 (3.3a, 3.3b, 3.3c, 3.4)
1. **Section 7 falls whole:** no lines in `old_change_unfinished` (L4 deletes the function), no five old vaults, no table for 4.7. Section 10: **test 16 falls**; section 12: **rule 12 falls** (no queued removal can exist after commit 3); rule 13 (no release in between) stays.
2. **Section 13:** first red test of 3.3a commit 3 is **12** alone. 3.3b "the clearing" has as its guard, in place of 16: *`rekey_batch`, `queued_for_removal` and the notes of 8.1 are named nowhere in `src`* (a search test), and the random test. "Demands on 4.7" falls.
3. **Section 2, "What an old program sees":** delete the second sentence and the answer "Update Sezam on this device". The page of the same branch names in `left` what it leaves out until 3.3c. `POST /api/team-log` stays unchecked until 4.6a; **if X**, it gets the check of `/api/sync` in the last commit of 3.4, once 3.3c is joined (the page sends a lone removal there, 5403).
4. **`needs_new_key`, second half,** and test 27 stay. New reason in the comment: *the outgoing admin's program made the handover, and it could have left the visible right out; also a folder that came back from a restored log.*
5. **1.1, "Found the log":** the record carries `name`; *Admit* signs `name` from its first day. **If X and F:** this wish and the pair are not built.
6. **If X:** in 1.2 the two "Exceptions that end with 4.6" fall (every new key has a plain archive id, no `{"revoked_user": ...}` record). In section 6 the three extra sources for question 1 ("Until 4.6 old recovery can name folders ...") are not built. Of table 8.3 only these rows are left: `sync_own_keys`, `reseal_plan`, `rekey_trash` with `_rebase_local` (until 4.2b), the repair of missing envelopes, `STAY_META`, the routes. The queue ends in 3.4. `_reseal_under_successors` (own rows), `_grant_again_on_successors` and `_successor_*` (about 260 lines beside the first) also run at every ordinary pull and push (`V/sync_pull.py:427-428`, `V/sync_push.py:362`): X leaves them alone, 3.4 asks whether a case without a loss is left, and deletes them if not.
7. **Section 8.2 (page):** the older journal forms, `legacyKept` and `adoptLegacyWebRekeyJournals` are simply deleted.
8. **3.4** may use the table `asks` of p44 6.1 at once.

### p41 (4.1 parts 2 to 5)
1. **Section 8, "4.7 has to", points 1 to 5, and rule 11 of section 10 fall.** Section 3.2: the last two sentences of the first paragraph fall. Section 1.3: `last` = the stored number, else 0.
2. **256 tries become two:** the mark's own number, then one less. Cut in the *last* of 2a, 2b, 2c, in all three programs in one commit; before that an unchanged program still makes marks of the other kind. **First test:** a mark whose text could not be opened here is sent again above a second conflict; it must still open in the trash on the other device.
3. **Thinning out the information file moves from 4.7 into part 3** (about 20 lines, e): each line is a whole record there. *Keep each person's newest line for each pair of personal keys, and all lines of the last 30 days counted from the newest line in the file; write a new file, then rename. Signed log records are never removed.* Question 4 falls. Test: killed during the renaming, old or new file, never a part.
4. **Section 4 gets shorter:** no `auth_salt`, no empty key settings, no lines without `sum`.
5. **Section 5.2, last sentence:** "A password he types is tried once, in its one spelling, everywhere." Table 5.3 is tested with one name, one spelling, one source of settings. Parts 4 and 5 begin with the commits of 2.2.
6. **5.1, "Until 4.6 one branch stays":** falls **if X**. **Section 7:** strike "the rotated name, `old_change`, `collected_objects`, `gc_floor_seq`, 410, the 256 tries (4.7)".
7. Section 9: test 5 stays ("away 200 days") without the words "without 410".

### p42 (4.2a, 4.2b)
1. **Section 8.3 falls whole:** no format step (the column goes into `V/schema.py`, the number up by one), none of the six duties of 4.7. Section 10, rule 11 stays.
2. **Line a of 1.1 gets shorter.** It exists because today a shared folder's name lies under the key of the folder *above* it. Do instead, as the first commit of **a3**: `create_node` (`V/crud.py:940-956`) seals the name of a folder that gets its own key **with that key**. About 10 lines; rename and move already keep a name that lies under its own key (`_node_meta_dek` 3643-3647, `move_node` 1783-1785), and the core takes such a row (`C/teamlog/rules.rs`, `item_refusal`: `key_folder != obj_id`), all read in the code, not run. Not earlier: before a2 the server would let every writer rename the shared folder.
   > *a: its **id** is a shared folder in the log. Then it must be sealed with one of that folder's keys, and its writer must be the admin, a former admin the log still notes there, or the author of one of its keys; else it is not taken ("only the admin may name this folder").*

   With it fall "Line a is an exception ... ends in 4.7", "add 'and the row whose id is the folder'" and, in 2.1, "not asked for the folder's own row until 4.7"; in 8.2 the row "line a; `write_acl`". The part "names under the own key" of a4 is then done.
3. **`write_acl`:** no program asks it after a2, so the **table goes in a4** with all that writes it. `admin_code` and the founder's branch of `personal_tree` go with the file.
4. **1.3, private rows inside a shared folder:** they stand at the top of their owner's place, final. Strike the bracket "4.7 puts such rows into ... Ops (only me)" and in section 12 no. 5 "until 4.7".
5. **Rows without encryption** are gone with L5: strike 8.3 no. 5. `REFUSED_COPIES` and the 14 other lists are deleted, nothing is taken over.
6. **If X, table 8.2:** the moves into `resync_went_back.py`, for `reseed.py` (`bring_team_folders_home`) and "the lists `reseed`, `sync_resync` read" fall; `reseal_plan` and `rekey_trash` end in **4.2b**, not in 4.6.

### p43 (4.3)
1. **The 410 falls:** rows at lines 25 and 37, "a 410" in 3.1 step 1, "410" in section 8, the last sentence of test 3, tests 4 (first half) and 10. New test 4: **away for a year with one unsent edit: the ordinary pull, then the ordinary question, no list.**
2. **"Collected" falls everywhere:** the server's change (4) of 2.2, the third fact of 4.2 (**two facts:** *knew* and the server's time), the parameter `collected` in 5.1, the row in 5.2, the example "old mail", 5.6 whole, "or a collected row" in rule 7 of section 11 and in the mutants. In section 13 "`collected_objects` survives a start" and the whole line for 4.7.
3. **Third name of a copy** (`...-unsent-before-full-resync.db`): not read. `is_saved_copy` knows **two** names, the mutant "one of the three" too. A copy whose facts are *damaged* counts as "knew: no, nothing ticked".
4. **Readers for `sezam_unsent_*.json`** and the page's file: not built. The files' makers and readers go in ph2 and pg.
5. **Table 3.2:** strike `rotated_username`, `kdf_params_reported_salt`, `key_store_backfill_due`; `pre_anchor_history` goes with F.
6. **If X, 6.3:** `V/until_the_start.py` is not built and nothing is handed in; the switch only drops envelopes that are neither in the download nor queued. The line "Old recovery" of table 3.2 is empty.
7. **4.8 before the release** (question 4) changes nothing in the order of 4.3. What must stay "until 4.8" for a page that forgets its rows (lines 264, 318) then really ends before the release; build the page's pieces so that 4.8 can keep them.

### p44 (4.4, 4.5, 4.5b)
1. **One rules version.** In 1.1 the paragraph "Version" becomes: *A start is one more kind of record. There is one rules number, 3, since L2.* `record_version`, `RULES_VERSIONS = [1,2,3]` and `data_schema` by version are not built. Part k loses about 50 lines. Test 1 begins "A start on an ordinary log"; rule 15 of section 13 keeps its second half only.
2. **`start` = `{number, records}`,** without `name`: every person ever in the log has a signed name. The first record of a log a member founds [Q11] names him too.
3. **Names, 5.3:** strike "before the first start this is so for everybody" and "my log has no name for him: ... key ...". What stays: a name that stands only in the *other* log is shown as "calls himself ...". Test 17: strike "my log has no names". 6.2: "Her log has none" stays (a newcomer).
4. **2.1:** the four columns and `log_ends` stand in SCHEMA_SQL, `FIRST` up by one; "step 2 in `S/upgrade.py`" falls, and so does "an older backup lacks the columns".
5. **2.5 step 6** (`rebuild_write_acl`) falls.
6. **Section 4 becomes:** *Every program sends `Sezam-Rules: <highest number it knows>` from the first release on. At `/api/auth/challenge` and `/api/auth/recover` the server compares it with the number `v` of the **last record in its log**. Lower, or no header at all: 426, "This app is too old for this team. Update the Sezam app. What you typed stays on this device." No log yet: let in.* The last record is enough because numbers never go down (`C/teamlog/replay.rs:170-174`). **Never compare with the server's own number:** else the day Peter updates the server locks out everybody whose app is not updated yet, although the log holds nothing new; that is the "one release behind" of section 1. About 10 lines in s2. The same check at `/api/auth/refresh` (`S/routers/auth.py:752`), which p44 does not name: a session lasts an hour (`S/config.py:59`), but a refresh would carry an old program past the check for ever, since after the release a higher number can come without a start that ends the sessions. Test 15, a program with a made-up lower number, two halves: the log has no higher record: it gets in and works; it has one: 426, vault unchanged.
7. **Section 7** (a recovery key only together with its blob) holds, from **4.6a** on, in *every* log. Until then it is bound to a start, because the honest rescue of today needs the other way (`tests/test_org_recovery_in_one_request.py:263`).
8. **2.5 step 4, the name.** `renamed_from` is gone (L3a). Replacement, the same rule as in L2:
   > *The name belongs to the person the log has in the team. If another account bears it, that account gets the next free name ("Dana 2"); it is not in the team and cannot sign in anyway. `POST /api/log-ends` finds a person by id and key and also answers `name`; a program whose own name differs takes this one and says so. Anna reads the changed names at the end.*
9. **`WAIT_AFTER_LOSS`** (2.9): **if X** it is not built; `restore`, the start-up and a handed-in end begin the waiting in s2 at once. Else it stays until 4.6a, for the tests of the old recovery only.
10. **8.1, the button "Tick everybody in the team today" stays exactly as it stands there** (step 4): only with `waits = free` *and no loss known*. The user approved it on 28 December. A tick gives only what Anna's own log says; if any log known here, the information file or a handed-in end knows of a later removal, that is a known loss and there is no button. Nothing of it changes; only its first occasion, the upgrade, is gone.
11. **8.1, what 4.6a deletes:** **if X** only what X and 3.4 left: `sync_own_keys`, `rotated.rs`, `local.rs`. From `V/team_migration.py` *keep* only `same_fingerprint` and `confirm_founder`. **8.2, the paragraph on 4.7** falls whole; in section 9 nothing is kept "for reading old logs".
12. Sizes: k 380 -> about 320, s2 510 -> about 490, texts in d2, p, f about 20 less (e).

### 4.6a and 4.6b
**4.6a:** the admin's window, "Remove again", printed shares while the server waits, a member's start [Q11], section 7 in every log. New about 700 as planned; gone about 900 if X, else 6,000. **4.6b:** the code on the console and the waiting of an empty database; the information file goes in first; the door becomes `POST /api/start`. The request of F stays as it is, only its door changes. If X or F was not done, their lists come here.

### Texts of the coordinator that need a sentence
SPEC line 50 (ids of collected items), 145 (strike "as at the upgrade"; the button stays), 171 ("log rules version 3" is the only one), 173 (whole paragraph), 248 [Q13], and 287 (the page has no rows) if 4.8 comes before the release. PLAN: stop line 4 (if X: "until the first release this does not bind; the owed tests do"), R7 no longer a candidate. PACKAGES: sections 2, 3 (order; 3.3, 4.1, 4.6a, 4.6b, 4.7, 4.8), 5 no. 9, 12, 13, 6 G. MODEL section 7 (the upgrade is no gap any more).

---

## 4. What is left of 4.7, and 4.8, 5.2, 5.3

### 4.7 is now: the rehearsal and the first release
No conversion, no copy of old vaults, no way back to old programs, no upgrade world in the model. The protections of PACKAGES section 2 begin with the *second* release. **It may begin only when the list "new test owed" (X) and `not_yet.json` are empty.**

**A. The rehearsal, on a fresh installation** (the server from `compose.yaml` on an empty machine, desktop on Windows and Linux, the page in a browser, the app on a real phone). By name, as in p44 0.1: Peter runs the machine, Anna is the admin, Boris has a laptop and a tablet, Dana only a browser, Carol is removed, Mallory once was the admin.

| Day | What happens | What must be true afterwards |
|---|---|---|
| 1 | Peter installs. Anna types the code from the console, invites Boris, Carol, Dana; shares Finance and Ops; everybody types | each reads only what is his; a second device of each opens with name and password alone |
| 2 | Anna prints shares; Boris tries to change his password without a line (refused, nothing changed), then with one; a KeePass file is imported | his tablet asks once for the new password; the shares open Anna's desktop |
| 3 | Sunday's backup; Monday: Carol removed, Boris' new password, Dana joins; Tuesday the disk is dead. **(F)** with the information file, **(N)** without | the table of p44 0.1, line by line; Carol opens nothing new |
| 4 | the restore was a mistake: `cancel`. Then a second loss. Then the empty machine | the evening before is back; one start, one click each |
| 5 | Anna hands over to Boris; Anna's laptop is lost; the tablet was off for the whole time (clock 200 days on) | nobody is locked out; the tablet comes in with one click and lists its unsent text |
| each | the program, the server, the line is killed at every step (a script; by hand once on phone and page) | old or new, never between; every typed text is on the server, in the list or in a saved copy |

The first *failing* version of day 3 is test 26 of p44 and belongs to 4.6a. Here it is played with real programs, and somebody who has not built it follows the handbook, nothing else. What he cannot find in the handbook is an error of the release.

**B. What a first release needs besides** (checked in the tree)
- **Numbers of the formats:** those each program has then (section 1, rule 2); the log 3, the page's storage 3 or what 4.8 made of it. Names stay (`SEZAMK02`, `-v1`, `device-v2`): renaming gains nothing.
- **Number of the program:** today `pyproject.toml` and `src/sezam/__init__.py` 0.1.0, `mobile/pubspec.yaml` 1.0.0+1, core 0.3.0, and the server has "0.1.0" written twice in `S/main.py:383, 535`. One number for all programs, one place in the server, and a test that they agree.
- **How a person installs it:** `README.md:34` says there are no packages, a Rust compiler is needed. For the server `compose.yaml` is enough if the image is built once and published. For the desktop at least a wheel with the core inside, better an installer for Windows. The app: `mobile/android/app/build.gradle.kts` has a signing block; the key must exist and **be kept in two places**, else no update of the app is ever possible. None of this is in any package: a small package of its own, "R".
- **`compose.yaml`:** `SEZAM_BOOTSTRAP_DISABLED` goes with 4.6b (the console code replaces it).
- **On the day of the release** make one file of each kind with the released program (vault, vault backup, phone database, server backup with information file, page record) and keep them as test files. From then on every later program must open them. This replaces everything L throws away, and it is what the first real upgrade will be tested with.
- **Rule for the second release, one paragraph in TECHNICKA:** exact copy before the first change of a format; the step itself; a test that the program of before plus the copy give the evening before; server first, then programs: until somebody writes a record with a new number, the old programs work on.

### 4.8 The page keeps its rows [Q12]: before 4.7, not after (question 4)
Unchanged, and free of any old form. **After the release** it would be the first real upgrade step of a store in every browser, and the page's special rules (SPEC 287: it lists only its unsent edits; what it had sent is gone after a loss, SPEC 247) would be released only to be taken back. Before the release it is one more package with no step.

### 5.2 Tests and judge
Smaller by what L and X take out; the saved cases of the random test are done by then. Its hard part (212 files to be read one by one, a mutant that blinds each check for leaks and losses) stays exactly as large. **Before the release**, the judge first: afterwards a leak costs real passwords.

### 5.3 Documents and CI, before the release
"What a team user sees at the upgrade" falls; the page for the admin after a loss is part of the way out and must be there. Each document is named, "goes" or "written again":

| Document | Lines (c) | What |
|---|---|---|
| `docs/index.html` | 1,284 | goes; nothing refers to it, and it describes `auth_salt` |
| `docs/SYNC_SINGLE_SOURCE.md`, `docs/CORE_UNIFICATION.md` | 495, 482 | go; comments in about 80 files name them: one mechanical commit |
| `docs/ROOT_CAUSE_PLAN.md` | 440 | goes; its section 6, the checklist for each change, moves into the technical document first |
| `docs/DESIGN_TEAM_LOG.md` 683-865 (moving an organisation, order of building) | 183 | goes, the rest written again with names and `start` |
| `SEZAM_SPEC_v15_FINAL.md` | 1,345 | written again from `simple/SPEC.md`; `tests/test_spec_compliance.py` reads it |
| `docs/AKO_TO_FUNGUJE.md` | 767 | written again (README:29 links it) |
| handbook 189-202 "Upgrading Sezam", `EMERGENCY_KIT.md` 47, TECHNICKA 16.5b, 2594, 2607 | - | go; `EMERGENCY_KIT.md` 25 see question 9; new: the two pages of step5.md, for Peter and for Anna |

---

## 5. The packages in their new order

| # | Package | New / gone (e) | Beside it |
|---|---|---|---|
| 1 | 3.1b, 3.2, 4.1 part 1: finish and join, with 2.0 | as planned | each other |
| 2 | **L1**, first commit the diary | 5 / 500 | nothing |
| 3 | **X**, if the user says yes | 60 / 5,700 | nothing |
| 4 | **L2**, `auth_salt`, **F** (one person) | 230 / 885 | **L3b** (20 / 350 and the scripts), then L4 entries 3, 4, 9, 13, 17, 18 |
| 5 | **3.3a** | 500 / 1,370 | L5 (5 / 500), L6 (5 / 125), 3.2e (110 / 75), rest of L4 (15 / 735 in all) |
| 6 | **3.3b**; 3.3c beside it | 500 / 3,000 | 4.2 a1, p44 k; L3a's rest (15 / 355) |
| 7 | **3.4**, the queue of log records ends here if X | 260 / 1,400 | 4.1 part 3 (115 / 45) after L3a |
| 8 | 4.1 parts 2a-c, 4, 5, with names and spellings | 395 / 790 | 4.2 a2 |
| 9 | 4.2a, then 4.2b (if X also `reseal_plan`, `rekey_trash`) | 1,490 / 6,000 | 4.3 c1; 4.4 s1, s2 after a2, a4, b1 and c1 |
| 10 | 4.3 | 1,600 / 4,300 | phone and page beside the desktop |
| 11 | 4.4, 4.5, 4.5b | 2,100 / 825 | d2, p, f side by side |
| 12 | **4.6a** | 700 / 900 (without X 6,000) | nothing |
| 13 | **4.6b** | 200 / 300 (without X 2,200) | nothing |
| 14 | 4.8; 5.2 (judge first); 5.3; R (packaging) | 4.8 as planned | each other |
| 15 | **4.7: rehearsal, then the first release** | about 40 / 0 | nothing |

**If the user says no to X:** row 3 falls, F goes back into 4.6b, rows 12 and 13 have their old size, everything marked "if X" is void; the rest of the order stays. The middle way, X right after 3.4, is possible too: it still saves 4.2 to 4.5b the exceptions, but 3.3 is then built with them.

**How much smaller does the rest get? Honestly:**
- **More goes than the old plan had:** L 2,700, in later packages about 620, old teams 495 (in X), F and the rest of 4.6b 940: about 4,800 lines, of which 750 would have gone later anyway. So about **4,000 lines more**. The other 5,200 of X go *earlier*, not in addition. The scripts, 3,699, come on top.
- **Less is written:** about 1,350 lines (4.7's copy, steps and screens about 850 by my guess, since 4.7 was never sized; about 250 in 3.2e and p33 to p44; about 250 exceptions if X), against about 350 new ones for L, X and F. **A little more than a tenth** of the roughly 9,000 new lines still to come.
- **Together the finished program is about 5,000 lines smaller** than it would have been, of the 125,594 that step5.md counted.
- **Tests:** without X about 5,000 lines lose their subject. X moves its test files from step 12 to step 3. Against that stand 157 places for names and all log vectors.
- **The number of steps does not fall.** What falls is the risk: the old 4.7 touched every vault of every person once, with no second try; and between X and 4.6a each review looks at one recovery instead of two.
- **Not smaller:** the four big blocks. The bulk of Sezam's difficulty is a restored server and devices that are behind, and both stay.

**Greatest risks:** (1) a deleted line served a live case: for that are lists 2, the guards and, in X, the line for each call; (2) L1 forgets one caller of the core and a program no longer syncs; (3) the spellings go without the Unicode test; (4) tests deleted together with a promise that stays, most of all in X: the list "owed" is checked by the reviewer against the deleted files, name by name. A part that fails two reviews is made smaller or left out: nothing later *needs* L4 to L6.

---

## 6. Questions

**For the user**
1. **Is there anything worth keeping in a trial vault of your own, or on a test server that is still switched on?** After L4 no Sezam opens it. *Recommended: look once; if there is something, export it now with today's program (`sezam export --format csv` or `bitwarden`; the file is plain text, so delete it after the import), and switch the test server off.* A tag in git keeps the last program that can.
2. **The very first account of a new server is made only on a computer with the desktop program,** not in the browser and not on the phone (invited people may use whatever they like). *Recommended: yes.* The admin needs the desktop after a loss anyway, and about 200 lines on the page go. If no: F is built on page and phone too.
3. **May the old way of recovering after a loss be deleted before the new one is there?** You approved the rule "deleted only together with its replacement". It protects people who use Sezam in between, and there are none. *Recommended: yes.* Until the new start is built a test server that was put back would only say "the server lost data" and send nothing; nothing is released in that time. It makes the next packages simpler. If no: as planned, only slower.
4. **The page in the browser keeps its rows, as you approved, but before the first release instead of after it.** *Recommended: yes:* one package later to the release, but no conversion in every browser afterwards.

*To be told, not asked:* Sezam is not released before the rehearsal, the judge (5.2) and the two pages for the day after a loss (5.3) are done.

**For the coordinator**

5. **Order and texts:** F and X written into PACKAGES now; after the first release F can never be done.
6. **p41a takes the ledger, the floor and 410 out itself** (2.0). *Recommended: yes, before its review;* else reviewers read 20 test files that are deleted the week after.
7. **`user_key_material_archive`** (server, about 140 lines, no program calls it, S list 3 no. 3). *Recommended: delete it in 4.1 part 3, when the information file holds every login record by number and `restore --old-password` works;* until then keep it.
8. **One own key for each person instead of one for each private folder** (p42 question 7). Since Share always makes a new folder key (b4), it would do. But items of AI level 2 have keys of their own as well. Only possible before the release. *Recommended: one person looks at it after b4, for an hour, with the count of lines; no promise.* I have not checked it.
9. **"A backup opens only in the Sezam version that made it"** (`EMERGENCY_KIT.md` 25). *Recommended: the first release says instead: a newer Sezam opens it, an older one does not.* This binds the second release to bring a step for each changed format.

**Not checked:** nothing was run. That a name under its own key passes the page and the phone as well (p42 item 2) is read in the core and on the desktop only. The 60 calls of X come from a rough script, its page and phone lines from p44. Whether `forget_superseded_own_keys` can be reached without a loss was seen in its text, not tried. Most tests were judged by name and header; each must be read before it is deleted. The trees p31s, p32, p32ph, p32pg and p41a are still moving: look for names there, not for line numbers. Estimated sizes can be off by a fifth, my guess for the old 4.7 by a half.

---

## 7. Hits of the two critics that were not taken, or only in part
- **`rekey_trash` and `reseal_plan` go in 3.3b:** no; until 4.2b the first is a person's only way out of a conflict below a refused folder, the second serves ordinary share code.
- **`resolve.rs` and `rotated.rs` go with X:** no; the queue of log records uses the first until 3.4, the page the second.
- **X without asking:** no; the user approved the stop line, so only he lifts it.
- **All of today's sign-up in two requests goes early:** only the first account's part; the rest serves invited people until 4.5b.
- **The second half of `needs_new_key` and test 27 fall:** no; it saves nearly nothing, and a core that refuses such a handover instead would be a new way to get stuck.
- **The branches for a damaged PIN hash go:** no; they lock a broken row safely, whatever its age.
- **The string form of the trusted entries simply goes:** not before its three writers are changed; they write it today.
- **`paramiko` goes with the scripts:** no; the AI service uses it.
