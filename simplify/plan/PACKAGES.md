# The one list of packages for steps 3 to 5

28 December 2026. It replaces the lists in step3.md, step4.md and step5.md; their details stay valid unless this text differs. Code read: `wp/s12` (b896ea5). `V/` = `src/sezam/vault/`, `S/` = `server/app/`, page = `web/static/js/app.js`, phone = `mobile/lib/services/`. I only read and counted; I ran no test. Sizes of new code are the plans' estimates. All of [Q1] to [Q18] count as approved (SPEC.md, header). If one were reopened it would change: Q1 4.2; Q2, Q3, Q6, Q18 4.3; Q4 3.0 and 4.6b; Q5, Q13 4.7; Q7 3.4; Q8 3.1; Q9 4.6b; Q10, Q14 4.4; Q11 4.6a; Q12 4.8; Q15 4.5; Q17 4.1b.

## 1. What was wrong in the three plans

1. **Old recovery sends a lone removal again.** After a restore the page (`app.js:11541`), the phone (`sync_service.dart:3320`) and the desktop's queue (`V/team_log_local.py:1142`, `:1174`) sign lost records again and send them by `POST /api/team-log`. Package 3.3 wants the server to refuse a `member.remove` that leaves a folder without a new key. From then until 4.6 a lost removal would be refused and set aside. *So:* from 3.3 the check guards `/api/sync` only; this route gets it in 4.6.
2. **Deleted before its replacement exists.** "Ask to be admitted" and the last form of "Admit" are in no package, but 4.6 deletes `/rejoin` (`S/routers/auth.py:397`). *So:* new package 4.5b, before 4.6. In 3.4 the set-aside list may not go: while the queue exists, one refused old record would stop every push. Both go in 4.6, with core `resolve.rs` (130 lines). In 3.3 `DELETE /api/users/:id` must stay: it ends accounts the log does not name (`S/routers/users.py:460-518`). `STAY_META` is still written by `V/team_folders_home.py:75` and `:182`; it goes in 4.2.
3. **Code nobody deletes.** Step 3 passes `lost_log_key` (159 lines), `lost_rekey_record` (362), `rekey_absent_accounts` (44), `sync_own_keys` (677) to step 4; step 4 does not name them. The same for the queue of log records, `reseal_plan` (309), `rekey_trash` (372) and the page's `rekeyWebOverLostKeys`. *So:* all in 4.6.
4. **Also in no package:** the login record as one piece with a number (step 4 expects it from step 3, which does not build it); new identity keys from the information file; the server comparing its log with that file; AI access off at "download again"; the new admin is asked to print shares; the page keeps its rows. Each now has a place.
5. **"Share" comes too late in 4.7.** After 4.2 a row never leaves its area, but today's Share seals the same rows under another key. Its final form must come in 4.2.
6. **Between 4.3 and 4.6 nothing would notice a loss:** 4.3 deletes the stored flag; the computed state is in no package. It belongs in 4.3.
7. **Notes and waiting states.** 72 names end in `_META` (step 4 says 70). The plans end 47; 25 are in no package. Of these, seven are lasting facts (which log is mine, last commit, confirmed fingerprints and similar), one is gone in 3.1, 17 are real notes. Of 26 waiting states the plans end 18, three may stay, **five are in no package**: `stale_own_wraps`, `key_conflict`, `lone_admin_without_recovery`, `bootstrap_upload`, `held_for_key_change` (`V/pending_states.py:649-926`).
8. **Against a stop line.** 4.2's new "table of refused rows" is a stored thing SPEC does not have; mark the row itself. And 3.1 has a new waiting state, `old_change`: "finish this with the old version first". But an old program can send nothing to a new server (handbook `docs/PRIRUCKA_POUZIVATELA.md`, upgrade, step 1): its owner would be stuck. 4.7 must replace it.
9. **No finding:** no package gives "download again" an exception. Until 4.6 its switch still calls old recovery; nothing is released in between.
10. **step4.md, F1, is not true today:** a change without rows gets no commit (`S/routers/sync.py:1286-1296`), so the server does not stop. See correction 1.

## 2. The upgrade of an existing vault: can somebody be locked out?

**Yes, as planned today.** No plan has these protections; all go into 4.7:

- **The server** makes a backup before the upgrade by itself. But the test restores it with the *new* program (`tests/test_s2_backup_mariadb.py:80`); I found none with the *old* one.
- **Devices make no copy.** Desktop (`V/db.py:289`) and phone (`database_service.dart:325`) change their file in place. Snapshots do not help: they are thinned out, and a password change deletes them.
- **Which vaults come in:** only today's desktop format and the one before it (`V/schema.py:21-22`). A vault of the public release is refused and needs "init again + import" (handbook). SPEC promises "the same click" to all.
- **What was typed but not sent** lies sealed the old way; each program must still read it after 3.2. An unsent *removal* dropped silently would leave Carol in the team; it must be shown beside her name.
- **Somebody forgotten in the first start** is blocked next morning (decision C). **`new-start` cannot be taken back** (decision B). **The model does not know the upgrade** (MODEL.md, section 7).

**Way back, tested in 4.7 before any release:** old server program + backup from before + the copy on each device = everybody works as on the evening before. What was typed after the upgrade is not in it; the manual must say so.

## 3. The packages, in this order

**Always:** first a red test. The full CI with `test_sync_state_machine.py`, `test_sync_conformance.py` and the counter stays green; "Green" names what matters besides. Each deleted test gets a line "old test, promise, new test". No release between 3.1 and 4.7. Lines are the plans' counts of whole functions or files.

### Step 3
**3.0 Passwords survive a restore. Done and accepted** (e07eb35). Left: one wrong sentence in the technical document, one limit (review 2), and joining it with 3.1, which does not contain it.

**5.1 Guard rails. Middle. Now, beside 3.1; needs nothing.** *Parts:* tests, CI, `scripts/`. *New (~900):* the model in the repository, the replay against real desktop and server, the "not yet" list, the table of numbers. The counter is already in 3.1. *Deleted:* nothing. *First test:* a planted mistake turns the replay red.

**3.1 Password, own keys, printed shares: on the server or not at all. Large. Being built** (`wp/p31`; page and phone still unchanged). *Parts:* desktop, server, core rule [Q8], page; phone only a check. *Deleted:* 561, and `rotated.rs` (96) when desktop and page no longer call it. *First test:* the reply is cut off: the old password still opens the device, and the next contact asks for the new one. *Green:* `test_key_material_needs_password`, `test_review6_org_recovery_rewrap`, `phone_publish_anchor_test.dart`. *Open:* point 8 above.

**3.2 Edits are sealed when sent. Large. After 3.1.** The design is `plan/p32.design.md` (28 Dec; it replaces the estimate that stood here: no device-only key, nothing new is stored, no conversion). *Parts and order:* 0 core and A desktop readers and C1 phone keys at once; B1 only a pull ends "unsent"; B2 the sender decides; then C2 phone and D page side by side. *Come / go:* about 710 / 595 without tests. *First tests:* the table in section 11 of the design. *Green:* its section 10. The replay's `not_yet.json` must get shorter by the "unsent edit" stories.

**3.2e "No place" and "Recovered". Small to middle. After 3.2, before 3.3a.** Part E of the same design, with its own review: the list "Unsent changes", keep in "Recovered" or discard, an item deleted and cleared away does not come back by itself. *Come / go:* about 140 / 75.

**3.1b Three small lockouts of today's program. Small. Right after 3.1.** (a) One own key that opens nowhere on this device keeps the whole vault shut (review A of 3.1, note 8). (b) One member whose public key cannot be sealed to stops the admin's sync (`V/sync_own_keys.py:281`, found by the design of 3.3): skip and name him; the server refuses such keys at registration and in the log. (c) New own keys while a folder key waits to be confirmed: that folder is skipped without a word (review A, note 1, patch 7d630bf).

**3.3a, 3.3b, 3.3c, 3.4 Every team change is one block.** The design is `plan/p33.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step3.md). *Order:* 3.3a (core and server check, the module `V/team_change.py`, removal), 3.3b (lower, take away, new folder key; everything that reads a stored re-key goes), 3.4 (share, admit, found, hand over). **3.3c (the page)** beside 3.3b or 3.4. *Come / go:* about 1,330 / 5,200 without tests. *First tests, unchanged tests, demands on 4.4, 4.5, 4.6 and 4.7:* sections 10 and 13 of the design. *One point waits for the user* (section 14, 1): a removal that cannot take the new folder keys along goes alone, and the folder can be read but not edited until it has its key.

### Step 4
**4.1 and 4.1b Numbers are times; the login record is one piece.** The design is `plan/p41.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step4.md). *Five parts:* 1 core and server, numbers (may go now, beside 3.2 to 3.4); 2a, 2b, 2c sending on desktop, phone, page (after 3.4); 3 server, the record (after 1); 4 desktop, the record; 5 phone and page, the record. *Come / go:* about 560 / 535 without tests. *Differs from the older plans:* a row that is only sealed again gets one more, not the same number; old login records in the information file are thinned out only in 4.7 (its section 8 says how); only three stored notes end here. *Added by the coordinator:* part 1 also changes the model of the rules (`tests/model/model.py`) to "one more" and runs its worlds again, so that the replay and the program follow the same rule.

**4.2a The key decides the area: judging. Large. After 4.1.** *Parts:* core, server, then the pull of each program. *New:* judging by key; a tree drawing that survives a circle. *Deleted:* 1,218 desktop, 424 phone, ~190 server, `key_conflict` (becomes "does not open"). *First test:* A under B and B under A, made offline: both stand at the top everywhere. *Green:* the `authority` test data; each changed result is listed with its reason.

**4.2b Move and share make new rows. Middle. After 4.2a.** *Parts:* desktop, page. *New:* new row + delete mark in one request; **final form of Share**; older versions follow to the new id. *Deleted:* 224 page. *First test:* a private item goes to "Finance", cut at every point: never both, never neither, and nobody there can open the old row. *Green:* history and trash.

**4.3 Download again. Large. After 4.2b.** *Parts:* core functions first; then desktop, phone, page by three people. *New (~1,300):* download in pieces, saved copy, switch in one step, the list, computed state "Server lost data", AI access off, ids collected long ago come as "deleted on the server". *Deleted:* ~1,600. *First test:* killed after page two of five: only three to five are asked for, and the old vault is untouched. *Last part (from the design of 4.1, question 3):* a locked device that is still on the old password can be opened by somebody who knows only the new one: it signs in like a new device and downloads again; the old vault stays as a saved copy. *Green:* every test that only uses `full_resync` as a tool.

**4.4 Server and core can take a start. Large. After 4.1b; may run beside 4.2b and 4.3.** *Parts:* server, core. *New (~900):* log version 3, waiting, code and its cancelling (B), three calls for large changes (also own new keys and passwords), new server id, 426 for old programs, log and identity keys from the information file, no sign-in for the person whose removal is being uploaded [Q14]. *Deleted:* today's staging. `restore` does not wait yet. *First test:* open, three parts, cut, the rest, finish; a crash in finish changes nothing. *Green:* `test_s2_backup*`, `test_staged_epoch_advance_r5k3`.

**4.5 Every program accepts a start. Middle. After 4.3 and 4.4.** *Parts:* desktop, page (stores the whole log), phone: three people. *New (~500):* one click, *my* admin's name otherwise, R8 [Q15], "Not in the team". *Ends:* `held_for_key_change`. *First test:* my admin's start: one click; Mallory's: no. *Green:* old recovery still works.

**4.5b Ask and admit. Middle. New. After 4.5.** *Parts:* server, desktop, page, phone. *New:* the request from an existing account, name and fingerprint, former rights shown but not ticked, the page signs `member.add`; a login record taken by the server ends the request. *Deleted:* nothing. *First test:* Bob joined after the backup; he asks, is admitted from the page, and works. *Green:* invitation tests.

**4.6a Restore leads to a start; old recovery goes. Large. After 4.5b, and only when the "not yet" list is empty.** *Parts:* all. *New (~700):* the admin's screen (desktop only), "Remove again", waiting after `restore`, printed shares work while the server waits, a member's start [Q11]. *Deleted:* fork, forget, put back, withdrawn, `key_resend`, the restore route, the queue with set-aside and `resolve.rs`, everything of section 1 number 3, the kit's word "reseed". `POST /api/team-log` gets the check of 3.3. `lone_admin_without_recovery` becomes a plain hint. *First test:* backup Monday, Carol removed Tuesday, restore Wednesday: the screen says "removed on Tuesday" and ticks nobody; one click each; Carol opens nothing new. *Green:* each old leak finding, told again with a start.

**4.6b Empty database and first installation. Middle. After 4.6a.** *Parts:* server, desktop, phone. *New (~200):* code on the console [Q9], accounts from the start. *Deleted:* `reseed` (725), `/rejoin` (95), phone `rejoin`. *First test:* database gone, information file there: one start, one click each. *Green:* first registration. (4.6a and b together: ~4,050 as counted by step4.md, plus ~1,900 of number 3.)

**4.7 The upgrade. Large. After 4.6b.** *Parts:* all. *New:* an exact copy of the old vault on every device before the first write, never thinned out; format steps; old queues shown; folders to the top; names signed; a world for the upgrade in the model; in front of an old server the program says "update the server first" and changes nothing. *Also:* the five points of section 8 of `plan/p41.design.md` (numbers of old login records, `collected_objects`, old delete marks, thinning out the information file). *Deleted:* the 410 answer, `old_change`, notes that only serve old formats. *First test:* rehearsal with real vaults of 06c2adf (desktop, phone, page), of b896ea5, of the public release, and one without a server; killed at every step; then the way back with the old programs. *Green:* everything.

### After that
**4.8 The page keeps its rows [Q12]. Middle. After 4.7.** *First test:* Dana types at noon, the server goes back: her item is in her list. **5.2 Tests and judge. Large. After 4.7**, the judge first and alone. *First test:* every check for leaks and losses has a mutant that blinds it. **5.3 Documents and CI. Small. Last.** *First test:* every command named in them exists.

## 4. Who can work at the same time

- 3.1 with 5.1 (tests and CI only; the counter lives in 3.1).
- 3.2, 4.3, 4.5: one person each for desktop, page and phone, once the shared form or core function is fixed.
- 4.1b with 4.2a (login code, row code); both touch `S/routers/sync.py`.
- 4.4 with 4.2b, then with 4.3 (server and core, programs); both touch `sync.py`, `schemas.py`, core `gate.rs`.
- 4.8 with 5.2.

Never together: 3.3a, 3.3b, 3.4 (same desktop files; 3.3c is JavaScript only and may go beside 3.3b or 3.4); 4.6a with anything. After each core change `web/static/js/vendor/sezam-sync-core.js` and `docs/CORE_CALLS.json` are built again, never merged by hand. `docs/METRICS_RATCHET.json`, `docs/AUTHORITY_MAP.md`, `src/sezam/authority.py` and `scripts/mutants.py` conflict in nearly every package.

## 5. Corrections to SPEC.md

"+" means: add this sentence after the one quoted.

1. Line 11, "**Commit**: one accepted change of any kind." -> "**Commit**: one accepted change that carries rows. A change without rows shows in the log's end or in the login record."
2. Line 10, "**the keys of his own private folders, sealed with the same password**" -> "**every folder key of his own that the server has, sealed with the same password** (for an admin also those of shared folders)".
3. Line 10, "(The key of a private folder made later ... from then on.)" + MODEL.md, section 3, number 2, word for word. Line 52: "After each team, key or password change it gets" -> "After each team, key or password change and each new private folder it gets".
4. Line 26, "The server takes no number later than tomorrow, except one more than the last number it has for that thing; so a clock that was wrong for an hour blocks nobody." -> "The server takes no number above 2,000,000,000, except one more than the last number it has for that thing. No check looks at the clock."
5. Line 26 + "A delete mark is sealed again at its own number."
6. Line 104, "...or the printed shares; if it has none, the account's key is enough." + MODEL.md, section 3, number 1, word for word.
7. Line 100, "for an admin with printed shares a fresh wrap (also at "New keys")" -> "an admin with printed shares is told to print them again (also at "New keys")". Otherwise it contradicts line 166, "Stay: all sealed and signed formats" (decision A).
8. Line 110, "This table must be complete before package 3 is built." -> the table of step3.md, section 3, and "A start is made only on the desktop."
9. Line 116 + "A copy whose number is later than the server's time now is never ticked in advance over another one; both are shown. Items collected before the upgrade count as deleted on the server." Line 257 -> "A wrong clock can tick an older text when the list is opened much later, and an older password can come back when the person types it. Every text stays among the older versions."
10. Line 137 + "If nothing was lost, the operator can cancel `new-start` until a start is made" (decision B).
11. Line 166, "and the core's checks on who may write or hold a key" + ", except that the folder above no longer counts (G7)".
12. Line 168, "older ones refuse version 3." -> "the server tells older ones: update the app."
13. Line 168, "A device with an unfinished old operation, or one that was away longer than the old 90 days, comes in by the same click." -> "Each device first keeps an exact copy of its old vault. What an old version had not sent is shown: edits in the list, team changes beside the name. A vault of the public release is made again and imported."
14. Line 172, "Today's staging serves both large removals and starts" -> "Three calls serve removals, starts, own new keys and password changes".
15. Line 52, "It only grows." -> "Signed records are never removed; of the login records it keeps the last of each account and those of 30 days" (decision D).
16. Section 8: the log-restore route moves from row R1 to R3-R6; `lost_*`, `unnamed_removal`, `team_log_withdrawn`, `rekey_absent_accounts`, `sync_own_keys` from R2 too. Line 267: "70" -> "72".
17. PLAN.md, promise 3, "ONE confirmation on each other device" + "who joined or changed his keys after the backup, or was not ticked, asks once to be admitted" (MODEL.md, line 13).

## 6. Decisions only the user can make

*Decided on 28 December by the coordinator, as recommended: A, B, D, E, F, G (the user had left such points to him, is told, and may object). C is put to the user.*

- **A. Printed recovery shares after a password change.** Anna changes her password; the five papers in the safe no longer open anything. *Recommended:* the program says so at once and prints new ones, as today. Else: one more sealed format in every program.
- **B. Cancelling the first start.** The operator prints the code, Anna falls ill, forty people can only read. *Recommended:* yes, as long as nothing was lost; after a real restore never.
- **C. Nobody ticked, also at the upgrade?** Anna ticks 39 of 40 people; on Monday Boris is blocked. *Recommended:* if nothing was lost, a button "Tick everybody in the team today"; always the line "1 person is not ticked: Boris". This loosens R4 of PLAN.md.
- **D. Old passwords in the information file.** Whoever steals the file and knows Bob's password of 2024 opens his old keys. *Recommended:* thin it out as in correction 15.
- **E. One release for steps 3 and 4,** after the rehearsal of 4.7? *Recommended:* yes; 3.0 alone may go out before.
- **F. Changing the password in page and phone.** Dana has only the browser, and her password leaked. *Recommended:* yes, a small screen in 4.1b.
- **G. Devices still on the public release.** Peter's old laptop refuses its vault. *Recommended:* make it again and import; the old folder is kept.

**To be told, not asked:** [Q7] reverses an earlier finding (`test_review14_handover_m1`: the next admin keeps no folder nobody shared with him). The program gets only about 3,000 lines shorter (step5.md). `restore` has a new option `--old-password` (3.0).

## 7. Not checked

Callers of the phone functions to be deleted; screens; the content of most tests named here (the files exist); speed and memory; whether page and phone can hold a second whole copy of the vault; whether a phone app updates itself before the server. Of 3.1 I read the commit list, the size of the change and `pending_states.py` only.

## Notes from the reviews of 3.1 (28 Dec) for later packages

- **4.5 / 4.6a, a decision:** an admin who never printed shares can lose his account to a thief of his signing key: the thief writes a recovery key of his own into the log without its blob, then signs a new password with it (old, the same on b896ea5; probe `test_p31r2_planted.py`). "No recovery key without its blob" breaks an honest rescue (`test_a_reset_after_the_server_went_back[alone-before the setup]`). A start puts the recovery record in anew: close it there.
- **4.3 / 4.6a, a test:** a server that pretends to have gone back must not get a thief's writes taken as Bob's (`test_p31r2_launder.py`).
- **4.1b, a note:** the page does not compare what the shares open with the log; an old wrap with its old bundle signs in to the old state. Numbers (G6) end it.
