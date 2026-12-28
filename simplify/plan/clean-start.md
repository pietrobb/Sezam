# Clean start: what falls away because nothing from before the first release exists

28 December 2026. Tree read: `wp/p31k` (c33442f); looked into p31s, p32, p32ph (4104cb0), p32pg, p41a (30e00a9). Built on the four inventories `clean-server.md`, `clean-desktop.md`, `clean-phone.md`, `clean-page-core.md` (here **S**, **D**, **P**, **W**: "D 11" = clean-desktop, list 1, entry 11; "S F" = clean-server, part F). They hold every place with its line; this text decides what is done when. No test was run, nothing was changed.

`V/` = `src/sezam/vault/`, `S/` = `server/app/`, `C/` = `core/src/`, `M/` = `mobile/lib/services/`, page = `web/static/js/app.js`. **(c)** counted, **(e)** estimated. Lines are program lines without tests.

**In short.** About 3,050 lines go in one package "L" of eight small parts, most of it before 3.3a. About 700 more go inside packages that open those places anyway, and about 950 more in 4.6b, if the log is founded together with the first account. The largest gain is not lines: **4.7 as an upgrade disappears**, and with it the only step in which every existing vault would have been rewritten. The big packages (3.3, 4.2, 4.3, 4.4 to 4.6) stay nearly as large as they were, because they serve restored servers and devices that are behind.

---

## 1. The rule

1. Nothing made before the first release is read, converted, repaired or answered. No package writes an upgrade step. New columns go straight into the table definitions (`S/database.py` SCHEMA_SQL, `V/schema.py`, `M/database_service.dart`, the page's `openDB`).
2. **Not old, and it goes on working:** a backup, disk image or device of last week; a device away for months; a restored server; a device whose password or keys are behind; imports from other password managers; and, after the first release, a program one release behind. So each stored format keeps its number, the sentence "this is of a newer Sezam", and on the server the engine of numbered steps.
3. Before a line marked "old", "legacy" or "before R12" is deleted, ask: *can somebody whose vault was made by the released program get here?* If yes by any case of point 2, it stays and only the comment changes. The inventories' lists 2 name about 75 such places. **They are part of this order: read list 2 of your program before you delete anything.**
4. An older thing gets one sentence, and nothing in it is changed. No "convert", no "try anyway", no deletion.

### What an older thing meets: one place in each program, all exist today

| Where | Today | Change |
|---|---|---|
| **Desktop vault** `V/db.py:167-185` `check_vault_schema`; a backup or snapshot comes to the same function (`V/snapshots.py:423-427`) | number 4, lets 3 in and rewrites it | number **5**, `UPGRADABLE_FROM` goes. "This vault was made by a trial version of Sezam. This program cannot open it; nothing in it was changed. Make a new vault." |
| **Phone** `M/database_service.dart:329-345`; the page `vault_schema_refused_screen.dart:9-20` | number 11, lets 10 in | number **12**, every lower one refused, same sentence |
| **Server** `S/database.py:_bring_up_to_date` (681-690), `S/restore.py:69-79`, `S/upgrade.py:65` | `SCHEMA_VERSION = len(STEPS)` = 1 | `FIRST = 2; SCHEMA_VERSION = FIRST + len(STEPS)`, `STEPS = ()`. Lower than `FIRST`, or without the column: `NotWhole("a trial version of Sezam made this database; nothing was changed. Start with a new, empty database")`. The same line in `restore.check`, *before* a table is touched. About 8 lines (e): `run_steps` and `new_tables` count from `version - FIRST` |
| **Team log** (all programs) `C/teamlog/canonical.rs:173` | knows 1 and 2 | one number, **3** (L2). Another number: refused, the log held here is unchanged |
| **Page** | its storage belongs to one address that was never used | nothing |

**Why not begin again at 1.** With 1 (or, on the server, 0 as S list 3 no. 6 proposes) a trial vault or test database of today would be told "Update Sezam, this is newer": a false sentence that sends people in a circle. The higher number costs nothing. The log takes 3 because `p44.design.md` already says 3 everywhere (`Sezam-Rules: 3`), so no text of it has to be changed.
**Test for each place:** the file (database, backup) is the same byte for byte afterwards.
**Before L4 deletes the readers of old vaults, put a git tag** (`last-program-for-trial-vaults`) on the commit before. It is the way back for anybody who did try it (question 1).

---

## 2. The package L, "the old goes"

### 2.0 At once, in the trees that are being built

These things are not joined yet. Taking them out now is cheaper than joining and deleting them.
- **p41a, a fourth commit:** the server's half of L1 (S, part F). Its tests around `tests/legacy_gc.py` (58 lines, used by 20 files, c) have just been written and are void. The clients read a missing `gc_floor_seq` as 0, so the server may go first.
- **p32ph:** the step for `unsent_team_keys` (P 1.11, but **the first half of `_keepKeysOfUnsent` stays**: the phone locks itself between typing and storing); `tests/test_phone_of_b896ea5.py`, `phone_b896ea5_test.dart`, `make_phone_b896ea5.py`, `fixtures/phone_b896ea5/`. It is also the only step of 3.2 that deletes something stored.
- **p32pg:** `test_web_record_of_b896ea5.py`, its maker and its 110 KB record; the two lines with `asked`; `withLegacyWebBase` (W 1).
- **p32, all:** section 8 of `p32.design.md` is void except "The page's safety file". Before the three-files tests go, look whether `test_phone_unsent_edit.py` and its page and desktop brothers also promise "each typed text goes out exactly once". If not, move that check there first.
- **p31s:** only words in tests (D, "What the builders no longer carry"). The rule itself stays: one bad public key in the log stops nobody else.

### 2.1 The parts

Always: full CI green after each part; each deleted test gets the line "old test, its promise, new test"; one person joins `authority.py` (both), `AUTHORITY_MAP.md`, `unsigned_fields.py`, `METRICS_RATCHET.json`, `CORE_CALLS.json`, `mutants.py`, `schema_double.py` and the page's built core. A part that only deletes has no red test of its own; it gets a **guard**: a test that is green before and must stay green, written first where it is missing.

| Part | What | Programs | After | Gone | New | Before 3.3a? |
|---|---|---|---|---|---|---|
| **L1** | cleared delete marks: ledger, floor, 410 | all, one commit | 4.1 part 1, 3.1b and 3.2 joined | 500 (e) | 5 | **yes**: 3.2e then has one case less, 4.3 a door, a fact and four tests less |
| **L2** | one version of the log rules; names in the first record and in every `member.add` | core, server, desktop, page | L1 | 110 (c/e) | 75 | **yes**: 3.3a changes `rules.rs` and adds vectors, 3.4 writes `member.add`. Later all vectors and new tests would be made twice |
| **L3a** | the sign-in: `auth_salt`, accounts without key settings, renamed accounts | all, one commit | 3.2 joined | 535 (e) | 15 | **yes**, at the latest before 4.1 part 3 |
| **L3b** | the server alone: old upgrade, old wire forms, second recovery route, `write_acl` made anew, short secret, dead things | server | L3a | 275 (e) | 20 | **yes**: 3.3a commit 1 works in the same files |
| **L4** | the desktop's own old things | desktop | entries 1, 2, 7, 14 now; the rest after 3.1b and 3.2 | 750 (610 c) | 15 | **yes** for 3, 4, 9, 13, 17, 18 (same files as 3.3a); the others any time |
| **L5** | the phone's own old things | phone | 3.2 phone joined | 500 (c/e) | 5 | no need: beside 3.3a to 3.4, which do not touch the phone |
| **L6** | the page's own old things | page | 3.1b, 3.2 page joined | 125 (e) | 5 | no need: beside 3.3a and b, but before 3.3c |
| **L7** | one spelling of a password | core, all programs, one commit, **its own reviewer** | L3a | 280 (e) | 10 | no need: before 4.1 part 4 |
| | **Sum** | | | **about 3,070** | **about 150** | |

**Side by side:** L1 alone. Then one person L2, L3a, L3b (server and core), a second person L4. L5, L6, L7 fill the time beside 3.3a to 3.4. Never together: L1 or L7 with anything that touches the core; L2 with 3.3a commit 1. With four cores and a nearly full disk, no more than two parts with full test runs at a time.

### L1. Cleared delete marks (S F, W C, D 19, P 1.10)
- **What it was for:** old servers threw marks away after 90 days and answered 410 to a device that had been away longer. p41a ended the throwing away and kept the rest "for old databases". There are none.
- **Goes:** table `collected_objects`, `gc_floor_seq`, the clock's columns, 410 with its text; core `gone`, `Gate::FromZero`, `gc_explains`, `collected`, `live_state_hash`, the floor in `next_cursor` (becomes "the higher of the two"); desktop `V/sync_reask.py:137-156`, `V/sync_pull.py:203-219`, parts of `V/sync_push.py`; phone 202 lines (c) with `keepOverCollected`, in p32ph also `buildOnNamedCopy`; page about 50.
- **One commit for core and all callers.** The core refuses an unknown field and demands `gc_floor_seq` in `against_held`; if one caller is forgotten, every sync of that program fails.
- **Looks alike, stays:** `full_resync` with `since=0` (new device, restored server); `_mark_not_served` and `NOT_SERVED_META` (a list that leaves rows out deletes nothing) until 4.3; the other 410 answers (invitation or code used up); the marks themselves, for ever. `_RekeyRebasedOnCollected` has a wrong name: three live cases raise it. Rename it.
- **Guards first:** (1) a tablet away for 200 days with one unsent edit: ordinary pull, all deletes arrive, the edit is still there; (2) a restored server that is behind the device: "went back" is still seen by all three programs; (3) a list from 0 that leaves rows out deletes nothing.
- **Tests that lose their subject:** 17 small desktop and server files (1,430 lines, c), about 10 page and phone files; names in S F, W C, P 1.10. Several promise "two devices deleted the same item under one number": that stays true and needs another set-up, not the bin. In `test_sync_state_machine` only the action (4140) goes. About 40 mutants.

### L2. One version of the log, with names from the first record on
- **Goes (W B1, S D last line):** the list `RULES_VERSIONS` (`C/teamlog/mod.rs:33-37`), the branches for rules 1 (`canonical.rs:52,188`, `replay.rs:112,465,493,513`, `rejudge` 563-599), `todays_rules_refusal` (`rules.rs:203-230`), `S/team_log.py:279-318` in part, `src/sezam/teamlog.py:30-31, 265, 382-385`.
- **Stays:** `v` in each record, "this log follows rules this program does not know", `rules_downgrade` (its test uses a made-up number). A program one release behind lives on these three.
- **New:** `data_schema` (`canonical.rs:11`) gives `genesis` and `member.add` one more field, `name`: UTF-8 in hex, 2 to 2,040 letters, valid text, without invisible signs. `State.members[..].name` holds it. All makers give it (c): `V/team_log_local.py:1155`, `V/revocation.py:944`, `V/team_migration.py:153, 173, 289, 493`, page `:12046`; the phone makes none. For somebody who is in the log already the name comes from the log, for a new one from the account the admin has just compared. **The server refuses** a `member.add` whose name is not the account's name, or is the name of another active member (`_check_against_users`, `S/team_log.py`). No program *shows* the name yet; that is 4.5.
- **The number becomes 3 here and is not touched again.** `start` comes in 4.4 as one more kind under the same number; nothing is released in between.
- **First red tests:** a first record without a name is refused; a wrong name is refused by the server; a log with number 2 gives the sentence in all three programs and leaves the held log as it was.
- **The cost is in the tests:** all vectors with signed logs are made anew (`tests/team_log_vectors.py`; 7 of 127 scenarios go, c); 59 Python files write `"member.add"` by hand in 157 places, 36 files a `"genesis"` (c). First give them one helper `added(user, ...)` in its own commit without a change of meaning, then change the helper.

### L3a. The sign-in has one way (S B, C, D `auth_salt`; list 3 no. 1; D 6, 20, list 3 no. 1; P 1.2, 1.6; W 9, 19, B2)
- **`auth_salt`** is sent by all and read by nobody (25 lines server, 10 programs). It must go before 4.1 part 3, else it gets into the numbered login record for good.
- **Accounts with keys but without key settings** (`users.argon2_params` empty): `PUT /api/me/kdf-params`, the two 426, the adopting in `/recover`, `STORED_MAX_MEMORY` and the flag `stored` in `C/kdf.rs`, `V/sync_client.py:229-268`, `_accountKdfFor` on the phone.
- **Renamed accounts:** `trim_stored_usernames` (`S/database.py:536-583`), `users.renamed_from`, `_login_renamed_account` (`S/routers/auth.py:565-607`), the loops over two names on desktop (50, e) and phone (105, c). The clean-up of old names is the only thing that ever renamed anybody (checked). S, D and P wanted to wait because p44 uses this door for "Dana 2"; with names in the log there is a shorter answer, section 3, p44 item 8. So all three go now.
- **Lock-out traps:** an account *without* key material rightly has empty settings: `/api/meta` and `_kdf_spread` must not fail on it. Damaged settings must give a server error, never the default (a wrong key looks like "wrong password"). The phone's fixed settings in `auth_service.dart:766-768, 3809-3811` **stay**: the salt is written before the settings, and a phone killed in between opens only through them; no test for it was found, so write it. `server_account_kdf` (`V/crud.py:219-257`) stays, only its comment changes.
- **First tests:** first account, invitation, password change, new keys, printed shares and `recover` on all three programs, first red (without `auth_salt` the server answers 422), then green. Lost: `test_legacy_account_kdf_review_n2` (keep "the settings of this vault beat the server's for the same salt"), `test_old_client_kdf_params_n2b`, `test_renamed_account_login`, `test_renamed_account_rotated_n8`, phone `inv3_account_name_test`, `r17_l_rotated_name_test`.

### L3b. The server alone (S A, C second half, D, G, H)
- **Goes:** step 1 of `upgrade.py`; "a log that goes on after its recorded end was written by an older Sezam" (then such a database is not whole: `S/whole.py:111-113, 151`); 426 for a base without a hash (`sync.py:104-123`); route `POST /api/org-recovery/store` (no program calls it, c; point its seven test files at `/api/sync`); `rotate-keys`; `rebuild_write_acl` (`team_log.py:177-198`); a short `SEZAM_HMAC_SECRET`; list H.
- **NOT NULL** for the columns S names, only after each INSERT was read: S list 3 no. 8 did not follow them all.
- **Stays:** the engine of steps with *its tests*. They are the only proof that the first real upgrade will not eat a database. Move them from the old databases onto one made-up step before the fixture `schema_9a7b17a.sql` goes. Also `_create_tables` (a first start that was killed), the string form of the log entries (new accounts still write it), the recovery routes until 4.6.
- **First tests:** a trial database and a trial backup get the sentence and stay as they were (red); a half-made new database is finished; killed in the middle of the made-up step, it goes on (guards).

### L4. Desktop (D 1, 2, 3, 4, 7, 8, 9, 13, 14, 15, 16, 17, 18, control characters in 20, uncalled code)
Largest: import of an older vault 308, filling the key store 90, vault format 3 to 4 63. Each entry its own commit. D 14 goes together with W 10 (shares of version 1; **the second candidate stays**: it opens shares made on the page).
- **Traps:** `last_pushed_key_epoch` stands in the middle of entry 13 and **stays** until 4.6 (a restored server that knows only the old password). `fold_personal_tree_keys` stays for the reseed, only the call at unlock goes. Entry 18: a new vault must then be marked "checked".
- **Red first:** formats 3 and 4 as vault and as backup, one sentence, file unchanged. **Then, before entry 17:** the answer of a push is lost, then new keys without a pull. If this is red without those 40 lines, they stay. After entry 13 run SM14, after 2 and 3 "last week's backup with the password of then".
- **Tests:** `test_r13_older_vault_import`, `test_r11_part3_old_vault` (one stays), `test_old_key_change_left`, `test_r17_n1_rotation_legacy_copy`, `test_review11_personal_root_old_server`, parts of six others (D).

### L5. Phone (P 1.3, 1.4, 1.5, 1.7, 1.9, and of 1.8 the fingerprint key, "Legacy format", the wrong fingerprint)
Traps: **`_keepAsideDb` stays**, and files put aside are never deleted or overwritten. A row that is not sealed counts like any row that does not open: kept, not shown, stops nothing. `isOwnRow` and all rules for "no log yet" stay. Two tests set the database number back to 10 to get an empty key store and must do it another way. First red: a phone database 10 and 11 gets the sentence, file unchanged. Then: an unsealed row from the server shows nothing and stops nothing.

### L6. Page (W 1, 2, 4, 5, 6, 7, 10, 14, 16, 17, 18)
Traps: `stale_kek:` records and `kdf_states` **stay**: the password was changed on another device while this page had unsent texts. The text "an older version set it aside" is wrong, the case is live: correct the text, or better fill `state.kdf` after a recovery (14427). First guard: exactly this case, with the previous password. Not here: entry 3 (99 lines, journals of before S3) goes with 3.3c, entry 12 (53) with the import in 4.3, entry 15 is rewritten by 4.2.

### L7. One spelling of a password (W 8, D 5, P 1.1)
- **Goes:** the second and third try "as typed" and "decomposed", in all programs. A wrong password is then derived once instead of three times.
- **Stays for ever: `canonical_password`.** The same letter typed on a Mac and on Windows must open the same vault.
- **Must be true first:** the core's Unicode table (`unicode-normalization` 0.1.26 in `core/Cargo.lock`) never changes a spelling silently. `tests/vectors/password_forms.json` gets cases with signs of the newest Unicode and with unassigned ones, and a test that runs in all four languages: so an update of the crate that changes one spelling turns red. Without this test do not remove the tries: somebody could be shut out of his vault by an update.
- **First tests:** the two-sign spelling opens a new vault on desktop, page and phone, offline and at the server; it opens a backup file and the printed shares' new password too.
- Keep from `test_password_nfc_review_m8` "both forms give the same key" and "a new vault opens with either form".

### 2.2 What L leaves to later packages, because they open the place anyway

| What | Lines | Goes with | Why there |
|---|---|---|---|
| Moving an old team into the log: `plan_team_log`, `found_team_log`, `_hidden_by_founding`, long halves of `team-log init` and of the button (D 11) | 285 | **3.4** | 3.4 makes "Found the log" one wish and touches exactly this. **`sezam team-log init` and the button must keep working until 4.6a:** after a restore and `forget-pin` the admin alone must be able to found a new log, and `create_invitation` cannot do it for him. Both call the new wish with the flag `_founding_team_log`. First test: D 11 |
| The page's re-key journals of before S3 (W 3) | 99 | 3.3c | deletes the journal itself |
| Page: "queued item too large" (W 12); phone: rest of 1.8 | 70 | 4.3 | one way into the queue has no size check until the import goes |
| An organisation of several people without a log (S E, D 10, W 11, P list 3 no. 4) | 210 | **4.6a** | cannot arise on an honest server, but `forget-pin` and the random model's `operator_loses_the_log` (5766) still make it until then. 4.6a deletes both |
| Bare key pair of 96 bytes (W 13, D 12) | 40 | 4.6b | the page writes this form today. In the wrong order a new account opens nowhere |
| Archived keys without a certificate (`C/keyring.rs`); QR with a bare code | 15 | 4.5b | the files go or change there |

---

## 3. The designs still to be built: what falls away

Where a design says "4.7 must", "until 4.7" or "old", the lines below decide. Everything not named stays as it is written.

### 3.2e (`p32.design.md` section 7, part E)
"An item deleted and cleared away" falls with L1. Left: "no place", "Recovered", "Unsent changes". New 140 -> about 110 lines (e). Its second first test ("a collected item does not come back by itself") becomes: *an item a colleague deleted while my device was away does not come back by itself*.

### p33 (3.3a, 3.3b, 3.3c, 3.4)
1. **Section 7 falls whole:** no lines in `old_change_unfinished` (L4 deletes the function), no five old vaults made with 273534d, no table for 4.7. Section 10: **test 16 falls**; section 12: **rule 12 falls** (no queued removal can exist after commit 3); rule 13 (no release in between) stays.
2. **Section 13:** first red test of 3.3a commit 3 is **12** alone. 3.3b "the clearing" has as its guard, in place of 16: *`rekey_batch`, `queued_for_removal` and the notes of 8.1 are named nowhere in `src`* (a search test), and the state machine. "Demands on 4.7" falls.
3. **Section 2, "What an old program sees":** delete the second sentence and the answer "Update Sezam on this device". Left: `POST /api/team-log` is unchecked until 4.6a (old recovery), and the page of the same branch names in `left` what it leaves out until 3.3c.
4. **`needs_new_key`, second half** (a former admin still noted for a folder) and test 27: not for "a handover by an old version". It stays, with this reason: *the outgoing admin's program made the handover, and it could have left the visible right out; also a folder that came back from a restored log.* Same code, other comment.
5. **Section 1.1, "Found the log":** the record carries `name`; *Admit* signs `name` from its first day. Add: the wish also serves `team-log init` after `forget-pin`, table 2.2.
6. **Section 8.2 (page):** the older journal forms, `legacyKept` and `adoptLegacyWebRekeyJournals` are simply deleted; nothing reads them.
7. **3.4** may use the table `asks` of p44 6.1 at once. New columns and tables go into SCHEMA_SQL, no step.

### p41 (4.1 parts 2 to 5)
1. **Section 8, "4.7 has to", points 1 to 5, and rule 11 of section 10 fall.** Section 3.2: the last two sentences of the first paragraph fall (all of it goes, L1). Section 1.3: `last` = the stored number, else 0.
2. **256 tries become two:** the mark's own number, then one less. Cut in the *last* of 2a, 2b, 2c, in all three programs in one commit; before that an unchanged program still makes marks of the other kind.
3. **Thinning out the information file moves from 4.7 into part 3** (about 20 lines, e): each line is a whole record there. *Keep each person's newest line for each pair of personal keys, and all lines of the last 30 days counted from the newest line in the file; write a new file, then rename. Signed log records are never removed.* Question 4 falls. Test: killed during the renaming, old or new file, never a part.
4. **Section 4 gets shorter:** no `auth_salt`, no empty key settings, no lines without `sum`, no rule for "the last line counts" in files of old servers.
5. **Section 5.2, last sentence:** "A password he types is tried once, in its one spelling, everywhere." The table 5.3 is tested with one name, one spelling, one source of settings.
6. **Section 7, "What stays, and until when":** strike "the rotated name, `old_change`, `collected_objects`, `gc_floor_seq`, 410, the 256 tries (4.7)". `last_pushed_key_epoch` stays until **4.6**.
7. Section 9: test 5 stays ("away 200 days") without the words "without 410". "The function moves into a helper of the tests" is void.

### p42 (4.2a, 4.2b)
1. **Section 8.3 falls whole:** no vault format 5 as a step (the column goes into `V/schema.py`), and none of the six duties of 4.7. In part a3 strike "format 5". Section 10, rule 11 stays.
2. **Line a of 1.1 gets shorter.** It exists because today a shared folder's name lies under the key of the folder *above* it. Do instead, as the first commit of **a3**: `create_node` (`V/crud.py:940-956`) seals the name of a folder that gets its own key **with that key**. About 10 lines; rename and move already keep a name that lies under its own key (`_node_meta_dek` 3643-3647, `move_node` 1783-1785), and the core takes such a row (`C/teamlog/rules.rs`, `item_refusal`: `key_folder != obj_id`), all read in the code, not run. Not earlier: before a2 the server would let every writer rename the shared folder.
   > *a: its **id** is a shared folder in the log. Then it must be sealed with one of that folder's keys, and its writer must be the admin, a former admin the log still notes there, or the author of one of its keys; else it is not taken ("only the admin may name this folder").*

   With it fall the sentences "Line a is an exception ... ends in 4.7", "add 'and the row whose id is the folder'" (such a row goes along by its key) and, in 2.1, "not asked for the folder's own row until 4.7". In 8.2 the row "line a; `write_acl`" falls. The part "names under the own key" of a4 is then done.
3. **`write_acl`:** no program asks it after a2, so the **table goes in a4** with all that writes it. `admin_code` and the founder's branch of `personal_tree` go with the file.
4. **1.3, private rows inside a shared folder:** they stand at the top of their owner's place, final. Strike the bracket "4.7 puts such rows into ... Ops (only me)" and in section 12 no. 5 "until 4.7". From b4 on no program makes such a row (by reading), and before that nobody has one.
5. **Rows without encryption** are gone with L5: strike 8.3 no. 5; "names no key we know" serves only a lying or broken server.
6. `REFUSED_COPIES` and the 14 other lists: nothing is taken over from them; they are deleted.

### p43 (4.3)
1. **The 410 falls:** rows at lines 25 and 37, "a 410" in 3.1 step 1, "410" in section 8, the last sentence of test 3, tests 4 (first half) and 10. New test 4: **away for a year with one unsent edit: the ordinary pull, then the ordinary question, no list.**
2. **"Collected" falls everywhere:** the server's change (4) of 2.2 (four changes are left), the third fact of 4.2 (**two facts:** *knew* and the server's time), the parameter `collected` and three lines of `again_lines` in 5.1, the row in 5.2, the example "old mail", 5.6 whole, "or a collected row" in rule 7 of section 11 and in the mutants, "the correction to p41 1.6". In section 13 "`collected_objects` survives a start" and the whole line for 4.7.
3. **Third name of a copy** (`...-unsent-before-full-resync.db`): not read. `is_saved_copy` knows **two** names, the mutant "one of the three" too. "A copy under the old name has no facts" falls; a copy whose facts are *damaged* counts as "knew: no, nothing ticked".
4. **Readers for `sezam_unsent_*.json`** and the page's file: not built. The files' makers and readers go in ph2 and pg.
5. **Table 3.2:** strike `rotated_username`, `kdf_params_reported_salt`, `key_store_backfill_due`. `pre_anchor_history` stays until 4.6b.
6. Sizes: c1 220 -> about 190, the three programs together about 30 less (e).

### p44 (4.4, 4.5, 4.5b)
1. **One rules version.** In 1.1 the paragraph "Version" becomes: *A start is one more kind of record. There is one rules number, 3, since L2.* `record_version`, `RULES_VERSIONS = [1,2,3]` and `data_schema` by version are not built. Part k loses about 50 lines. Sentence 12 of section 0: only "`restore` behaves as today (one constant, removed in 4.6a)" is left. Test 1 begins "A start on an ordinary log"; rule 15 of section 13 keeps its second half only.
2. **`start` = `{number, records}`,** without `name`: every person ever in the log has a signed name from the first record on. The first record of a log a member founds [Q11] names him too.
3. **Names, 5.3:** strike "before the first start this is so for everybody" and "my log has no name for him: ... key ...". What stays: a name that stands only in the *other* log is shown as "calls himself ...". Test 17: strike "my log has no names". 6.2: "Her log has none" stays (a newcomer).
4. **2.1:** the four columns and `log_ends` stand in SCHEMA_SQL; "step 2 in `S/upgrade.py`" falls, and so does "an older backup lacks the columns, so the restore adds them". After the release that is again the task of the ordinary steps.
5. **2.5 step 6** (`rebuild_write_acl`) falls.
6. **Section 4 becomes:** *Every program sends `Sezam-Rules: <its number>` from the first release on. At `/api/auth/challenge` and `/api/auth/recover` the server compares it with its own number. Lower or missing: 426, "This app is too old for this team. Update the Sezam app. What you typed stays on this device." An open tab is told to reload.* About 8 lines in s2. Test 15 uses a program with a made-up lower number and looks at all three. No order of a release, no "only if its log holds a start".
7. **Section 7** (a recovery key only together with its blob) holds, from **4.6a** on, in *every* log. Until then it is bound to a start, because the honest rescue of today needs the other way (`tests/test_org_recovery_in_one_request.py:263`).
8. **2.5 step 4, the name.** `renamed_from` is gone (L3a). Replacement:
   > *The name belongs to the person the log has in the team. If another account bears it, that account gets the next free name ("Dana 2"); it is not in the team and cannot sign in anyway. `POST /api/log-ends` finds a person by id and key and also answers `name`; a program whose own name differs takes this one and says so. Anna reads the changed names at the end.*

   When Anna admits somebody under another name (6.3), she tells him the name in the call in which she compares his fingerprint.
9. **`WAIT_AFTER_LOSS` stays,** but for one reason only: until 4.6a the tests of the old recovery and the random model need a restored server that serves at once. Nobody is released into this state. If the coordinator joins 4.4 to 4.6a on a branch of their own, the constant is not needed at all; I would not do that, the branch would live too long.
10. **8.1:** *keep* only `same_fingerprint` and `confirm_founder` from `V/team_migration.py`; `plan_team_log` and `found_team_log` went in 3.4. **8.2, the paragraph on 4.7** falls whole, and in section 9 nothing is kept "for reading old logs".
11. Sizes: k 380 -> about 320, s2 510 -> about 490, texts in d2, p, f about 20 less (e).

### The button "Tick everybody": not needed, leave it out
Its reason was the upgrade: a first start with nothing lost. That start no longer exists. The only other case with "nothing known to be lost" is `new-start` typed by hand, and somebody types it because something *was* lost that no log can show, for example after a disk image was put back and the information file is gone too. Exactly there the button would let Carol, removed on Monday, in again. So: **nobody is ticked, always**, and the line "1 person is not ticked: Boris" stays. Not built: the button in 8.1 step 4; `waits = free` stays, `cancel` needs it. This is stricter than what the user approved on 28 December, so he must be told (section 6).

### 4.6a
Unchanged in size. In addition: the 210 lines "organisation without a log" of table 2.2; section 7 in every log; `team-log init` and its button end here.

### 4.6b: the first account and its log are one step (the largest gain still open)
Today the first account is made in two requests, and its log only at the first invitation. So its key bundle names no log. That is why four forms of the bundle, the "states before the log" (`C/account.rs`), `team-log publish-anchor`, invitations and QR without `#g=`, `lone_account`, `_found_team_log_alone` and `webLoneAccountWithoutLog` exist. They look old and are written every day. 4.6b makes the first installation a start, and a start has a log. **Say it in 4.6b in this order:**
> *The program makes id, keys and the first record (with its name), computes the record's hash, seals the login record with this hash inside, and sends account, login record and log in **one** request with the code from the console. The answer was lost: the same request again gets the same answer. After this no account and no invitation without the log's name exists.*

Then go (all e): page and core 230, desktop 130, phone 280, the server's sign-up in two requests 300 (S list 3 no. 2, whatever 4.5b has left of it), the 96-byte form. One form of the bundle is left; a vault that never had a server has the field empty. **This can be done only before the first release; afterwards every form stays for good.** Not earlier than 4.6b: until 4.6a the old recovery makes accounts without a log on purpose. First red test: killed or cut at each point of the first installation, then again: one account, one log, the password opens it on a second device.

### Texts of the coordinator that need a sentence
SPEC line 50 (ids of collected items), 145 (button), 171 ("log rules version 3" is the only one), 173 (whole paragraph), 248 [Q13]; PLAN R4 (the bracket on the button) and R7 (no longer a candidate); PACKAGES sections 2, 3 (3.3, 4.1, 4.6b, 4.7), 5 no. 9, 12, 13, 6 C and G; MODEL section 7 (the upgrade is no gap any more).

---

## 4. What is left of 4.7, and 4.8, 5.2, 5.3

### 4.7 is now: the rehearsal and the first release
No conversion, no copy of old vaults, no way back to old programs, no upgrade world in the model. The protections of PACKAGES section 2 begin with the *second* release.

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
- **Numbers of the formats:** desktop 5, phone 12, server 2, log 3, page's storage 1 (section 1). Everything else keeps its name (`SEZAMK02`, `-v1`, `device-v2`): renaming gains nothing.
- **Number of the program:** today `pyproject.toml` and `src/sezam/__init__.py` 0.1.0, `mobile/pubspec.yaml` 1.0.0+1, core 0.3.0, and the server has "0.1.0" written twice in `S/main.py:383, 535`. One number for all programs, one place in the server, and a test that they agree.
- **How a person installs it:** `README.md:34` says there are no packages, a Rust compiler is needed. For the server `compose.yaml` is enough if the image is built once and published. For the desktop at least a wheel with the core inside, better an installer for Windows. The app: `mobile/android/app/build.gradle.kts` has a signing block; the key must exist and **be kept in two places**, else no update of the app is ever possible. None of this is in any package: a small package of its own, "R".
- **`compose.yaml`:** `SEZAM_BOOTSTRAP_DISABLED` goes with 4.6b (the console code replaces it).
- **Documents:** out: handbook 189-202 "Upgrading Sezam", `EMERGENCY_KIT.md` 47, TECHNICKA 16.5b, 2594, 2607. Changed: `EMERGENCY_KIT.md` 25 (see question 8). New: the two pages of step5.md, for Peter and for Anna.
- **On the day of the release** make one file of each kind with the released program (vault, vault backup, phone database, server backup with information file, page record) and keep them as test files. From then on every later program must open them. This replaces everything L throws away, and it is what the first real upgrade will be tested with.
- **Rule for the second release, one paragraph in TECHNICKA:** exact copy before the first change of a format; the step itself; a test that the program of before plus the copy give the evening before; server first, then programs.

### 4.8 The page keeps its rows
Unchanged, and free of any old form. It changes nothing on the server, so it may also come after the first release.

### 5.2 Tests and judge
Smaller by what L takes out: about 35 test files and about 60 mutants (e). `gc_tombstones` and `operator_loses_the_log` are gone when it begins. step5.md's row "Collected delete marks, 410: 25 files" is done by then. Its hard part (212 files to be read one by one, a mutant that blinds each check for leaks and losses) stays exactly as large. **I would do it before the release**, the judge first: after the release a leak costs real passwords.

### 5.3 Documents and CI
The text "What a team user sees at the upgrade" falls. The rest stays, and it belongs *before* the release: the page for the admin after a loss is part of the way out.

---

## 5. The packages in their new order

| # | Package | New / gone (e) | Beside it |
|---|---|---|---|
| 1 | 3.1b, 3.2, 4.1 part 1: finish and join, with 2.0 | as planned | each other |
| 2 | **L1** | 5 / 500 | nothing |
| 3 | **L2, L3a, L3b** (one person) | 110 / 920 | **L4** (15 / 750); 3.2e (110 / 75) after L1 |
| 4 | **3.3a** | 510 / 1,370 | L5 (5 / 500), L6 (5 / 125) |
| 5 | **3.3b**; 3.3c beside it | 530 / 3,020 | L7 (10 / 280), 4.1 part 3 (115 / 45), 4.2 a1, p44 k |
| 6 | **3.4**, with the founding of table 2.2 | 280 / 1,085 | the same |
| 7 | 4.1 parts 2a-c, 4, 5 | 395 / 355 | 4.2 a2 |
| 8 | 4.2a, then 4.2b | 1,510 / 6,000 | 4.3 c1; 4.4 s1, s2 after a2, a4, b1 and c1 |
| 9 | 4.3 | 1,640 / 4,340 | phone and page beside the desktop |
| 10 | 4.4, 4.5, 4.5b | 2,100 / 825 | d2, p, f side by side |
| 11 | **4.6a** | 700 / 6,000 | nothing |
| 12 | **4.6b**, with "account and log in one step" | 350 / 2,200 | nothing |
| 13 | 5.2 (judge first), 5.3, R (packaging) | - | each other; 4.8 |
| 14 | **4.7: rehearsal, then the first release** | about 40 / 0 | nothing |

**Until 4.6a the order inside 3.3 to 4.5b is that of the designs.** The steps 4 to 6 are the only ones in which L may still wait; nothing of L should be left after step 6, except L7, which must be in before 4.1 part 4.

**How much smaller does the rest get? Honestly:**
- **More goes:** L 3,070, in later packages 720, in 4.6b 940: about 4,700 lines. About 750 of these the old plan would have removed later anyway. So about **4,000 lines more** than planned leave the program.
- **Less is written:** about 1,100 lines that are not built (4.7's copy, steps, screens for old queues, folders to the top, signing of names: about 850 by my guess, since 4.7 was never sized; about 250 in 3.2e and p33 to p44), against about 300 new ones for L and for the one-step first installation. **A little less than a tenth** of the roughly 9,000 new lines that were still to come.
- **Together the finished program is about 4,800 lines smaller** than it would have been, of the 125,594 that step5.md counted.
- **Tests:** about 5,000 lines lose their subject (S 2,500, D and W in part the same files, P 1,150 and 400 in p32ph). Against that stand 157 places for names and all log vectors.
- **Parts:** eight small ones more, one large one less. **The number of steps does not fall.** What falls is the risk: the old 4.7 touched every vault of every person, on every program, once, with no second try.
- **Not smaller:** the four big blocks. The bulk of Sezam's difficulty is a restored server and devices that are behind, and both stay.

**Greatest risks of L itself:** (1) a deleted line served a live case: that is what lists 2 and the guards are for; (2) L1 forgets one caller of the core and a program no longer syncs; (3) L7 without the Unicode test; (4) tests deleted together with a promise that stays. A part that fails two reviews is made smaller or left out: nothing in the later packages *needs* L4 to L7.

---

## 6. Questions

**For the user**
1. **Is there really nothing worth keeping in a trial vault of your own?** After L4 no Sezam opens it. *Recommended: look once; if there is something, export it now with today's program (`sezam export --format csv` or `bitwarden`; the file is plain text, so delete it after the import).* A tag in git keeps the last program that can.
2. **The very first account of a new server is made only on a computer with the desktop program,** not in the browser and not on the phone (invited people may use whatever they like). *Recommended: yes.* The admin needs the desktop after a loss anyway, and about 200 lines on the page go. If no: 4.6b must build the first start on the page as well.
3. **To be told, not asked:** the button "Tick everybody in the team today", which he approved on 28 December, is not built, because the only occasion for it (the upgrade) does not exist any more. Nobody is ever ticked in advance. And: Sezam is not released before the rehearsal, the judge (5.2) and the handbook pages (5.3) are done.

**For the coordinator**
4. **The first account, its login record and the log in one request (4.6b).** *Recommended: yes, in 4.6b, not earlier, and written into PACKAGES now.* No package names it today, and after the first release it can never be done.
5. **p41a takes the ledger, the floor and 410 out itself, as a fourth commit** (2.0). *Recommended: yes, before its review;* else reviewers read 20 test files that are deleted the week after.
6. **`user_key_material_archive`** (server, about 140 lines, no program calls it, S list 3 no. 3). *Recommended: delete it in 4.1 part 3, when the information file holds every login record by number and `restore --old-password` works;* until then keep it.
7. **One own key for each person instead of one for each private folder** (p42 question 7). Since Share always makes a new folder key (b4), it would do, and "the key of a private folder made later is lost" could not happen at all. But items of AI level 2 have keys of their own as well. It can only be done before the release. *Recommended: one person looks at it after b4, for an hour, with the count of lines; no promise.* I have not checked it.
8. **"A backup opens only in the Sezam version that made it"** (`EMERGENCY_KIT.md` 25). *Recommended: the first release says instead: a newer Sezam opens it, an older one does not.* This binds the second release to bring a step for each changed format, which rule 2 of section 1 demands anyway.

**Not checked:** nothing was run. That a name under its own key passes the page and the phone as well (p42 item 2) is read in the core and on the desktop only. Most tests were judged by name and header, by the inventories and by me; each must be read before it is deleted. The trees p31s, p32, p32ph and p32pg are still moving, so look for names there, not for line numbers. Estimated sizes can be off by a fifth, my guess for the old 4.7 by a half.
