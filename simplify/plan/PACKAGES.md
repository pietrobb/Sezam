# The one list of packages for steps 3 to 5

> **Clean start (the user, 28 December, evening).** Sezam is installed nowhere and nobody uses it. No vault, database, log, backup or program from before the first release has to be read, converted or answered. Everything in this text that exists only for them falls away; `plan/clean-start.md` says what, package by package. Not "old" in this sense: a backup or a device of last week made by the same program, a device offline for months, a program one release behind after the first release.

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

## 2. The upgrade of an existing vault: does not exist (28 December, evening)

Nothing was ever installed, so nothing is upgraded; see `plan/clean-start.md`, section 1. What stood here (a copy on each device before the first change of a format, a tested way back) becomes the rule for the SECOND release and goes into the technical document (clean-start, section 4, B).

## 3. The packages, in this order

**Always:** first a red test. The full CI with `test_sync_state_machine.py`, `test_sync_conformance.py` and the counter stays green; "Green" names what matters besides. Each deleted test gets a line "old test, promise, new test". No release before 4.7. Lines are the plans' counts of whole functions or files.

### Step 3
**3.0 Passwords survive a restore. Done and accepted** (e07eb35). Left: one wrong sentence in the technical document, one limit (review 2), and joining it with 3.1, which does not contain it.

**5.1 Guard rails. Middle. Now, beside 3.1; needs nothing.** *Parts:* tests, CI, `scripts/`. *New (~900):* the model in the repository, the replay against real desktop and server, the "not yet" list, the table of numbers. The counter is already in 3.1. *Deleted:* nothing. *First test:* a planted mistake turns the replay red.

**3.1 Password, own keys, printed shares: on the server or not at all. Large. Being built** (`wp/p31`; page and phone still unchanged). *Parts:* desktop, server, core rule [Q8], page; phone only a check. *Deleted:* 561, and `rotated.rs` (96) when desktop and page no longer call it. *First test:* the reply is cut off: the old password still opens the device, and the next contact asks for the new one. *Green:* `test_key_material_needs_password`, `test_review6_org_recovery_rewrap`, `phone_publish_anchor_test.dart`. *Open:* point 8 above.

**3.2 Edits are sealed when sent. Large. After 3.1.** The design is `plan/p32.design.md` (28 Dec; it replaces the estimate that stood here: no device-only key, nothing new is stored, no conversion). *Parts and order:* 0 core and A desktop readers and C1 phone keys at once; B1 only a pull ends "unsent"; B2 the sender decides; then C2 phone and D page side by side. *Come / go:* about 710 / 595 without tests. *First tests:* the table in section 11 of the design. *Green:* its section 10. The replay's `not_yet.json` must get shorter by the "unsent edit" stories.

**3.2e "No place" and "Recovered". Small to middle. After 3.2, before 3.3a.** Part E of the same design, with its own review: the list "Unsent changes", keep in "Recovered" or discard, an item deleted and cleared away does not come back by itself. *Come / go:* about 140 / 75.

**3.1b Three small lockouts of today's program. Small. Right after 3.1.** (a) One own key that opens nowhere on this device keeps the whole vault shut (review A of 3.1, note 8). (b) One member whose public key cannot be sealed to stops the admin's sync (`V/sync_own_keys.py:281`, found by the design of 3.3): skip and name him; the server refuses such keys at registration and in the log. (c) New own keys while a folder key waits to be confirmed: that folder is skipped without a word (review A, note 1, patch 7d630bf).

**3.3a, 3.3b, 3.3c, 3.4 Every team change is one block.** The design is `plan/p33.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step3.md). *Order:* 3.3a (core and server check, the module `V/team_change.py`, removal), 3.3b (lower, take away, new folder key; everything that reads a stored re-key goes), 3.4 (share, admit, found, hand over). **3.3c (the page)** beside 3.3b or 3.4. *Come / go:* about 1,330 / 5,200 without tests. *First tests, unchanged tests, demands on 4.4, 4.5, 4.6 and 4.7:* sections 10 and 13 of the design. *Approved by the user on 28 December* (section 14, 1): a removal that cannot take the new folder keys along goes alone, and the folder can be read but not edited until it has its key.

**Clean start: L1, X, L2, F, L3a, L3b, L4, L5, L6.** The design is `plan/clean-start.md` (28 Dec, accepted by the coordinator; read its section 2 for the parts and section 3 for what falls away in EVERY design below, before you build from one). *Order after 3.1b, 3.2 and 4.1 part 1 are joined:* L1 alone; X alone (the user said yes on 29 December); L2 with `auth_salt` and F by one person, beside it L3b and then L4 (entries 3, 4, 9, 13, 17, 18); then 3.3a with L5, L6, 3.2e and the rest of L4 beside it. Everything marked "if X" holds.

### Step 4
**4.1 and 4.1b Numbers are times; the login record is one piece.** The design is `plan/p41.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step4.md). *Five parts:* 1 core and server, numbers (may go now, beside 3.2 to 3.4); 2a, 2b, 2c sending on desktop, phone, page (after 3.4); 3 server, the record (after 1); 4 desktop, the record; 5 phone and page, the record. *Come / go:* about 560 / 535 without tests. *Differs from the older plans:* a row that is only sealed again gets one more, not the same number; old login records in the information file are thinned out only in 4.7 (its section 8 says how); only three stored notes end here. *Added by the coordinator:* part 1 also changes the model of the rules (`tests/model/model.py`) to "one more" and runs its worlds again, so that the replay and the program follow the same rule.

**4.2a and 4.2b The key decides the area; move and share make new rows.** The design is `plan/p42.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step4.md). *Parts, in order:* a1 core (after 4.1 part 1, beside everything), a2 server, a3 desktop pull with a5 phone and a6 page beside it, a4 desktop tree and the server lets go, a7 clean up; b1 model and server, b2 desktop move with b3 page beside it, b4 share, b5 "a row stays in its area". *Come / go:* about 1,550 / 6,000 without tests. *First tests, the list of changed answers, demands on 4.7:* sections 8.3, 9 and 11 of the design. a2, a4's server lines and b1 are joined before the server part of 4.4 begins. *Greatest risk:* a3.

**4.3 Download again.** The design is `plan/p43.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step4.md). *Parts, in order:* c1 core, model, server (after 4.1 part 1; joined before 4.4 touches `sync.py`), d1 desktop pieces, d2 with d3 desktop switch and list (after 4.2b, delivered together), d4 no stored flag, ph1 and ph2 phone, pg page (both beside d), e the locked device with a forgotten old password, z clean up. *Come / go:* about 1,700 / 4,270 without tests. *What 4.4 to 4.8 may rely on and must do:* its section 13. *Greatest risk:* d2.

**4.4, 4.5 and 4.5b A new start, accepting it, asking to be admitted.** The design is `plan/p44.design.md` (28 Dec, accepted by the coordinator; it replaces the estimates that stood here and in step4.md; its section 8 is the outline of 4.6a, 4.6b and 4.7). *Parts, in order:* k core and model (after 4.1 part 1, beside everything), s1 server parts, s2 the server waits (both one person, after 4.2 a2, a4, b1 and 4.3 c1 are joined), d1 the desktop makes a start without a window, then d2 desktop, p page, f phone accept side by side; a1 server asks (after 3.4), a2 to a4 programs, a5 old joining goes. *Come / go:* about 2,190 / 810 without tests. *Greatest risk:* s2, built and reviewed alone. *It decides the planted recovery key* (section 7).

**4.6a Restore leads to a start; old recovery goes. Large. Outline and list of deletions: `plan/p44.design.md`, section 8.1. After 4.5b, and only when the "not yet" list is empty.** *Parts:* all. *New (~700):* the admin's screen (desktop only), "Remove again", waiting after `restore`, printed shares work while the server waits, a member's start [Q11]. *Deleted:* fork, forget, put back, withdrawn, `key_resend`, the restore route, the queue with set-aside and `resolve.rs`, everything of section 1 number 3, the kit's word "reseed". `POST /api/team-log` gets the check of 3.3. `lone_admin_without_recovery` becomes a plain hint. *First test:* backup Monday, Carol removed Tuesday, restore Wednesday: the screen says "removed on Tuesday" and ticks nobody; one click each; Carol opens nothing new. *Green:* each old leak finding, told again with a start.

**4.6b Empty database and first installation. Middle. Outline: `plan/p44.design.md`, section 8.2. After 4.6a.** *Parts:* server, desktop, phone. *New (~200):* code on the console [Q9], accounts from the start. *Deleted:* `reseed` (725), `/rejoin` (95), phone `rejoin`. *First test:* database gone, information file there: one start, one click each. *Green:* first registration. (4.6a and b together: ~4,050 as counted by step4.md, plus ~1,900 of number 3.)

**4.8 The page keeps its rows [Q12]. Middle. Before the first release (28 Dec): afterwards it would be a conversion in every browser.** *First test:* Dana types at noon, the server goes back: her item is in her list.

### Before the first release
**5.2 Tests and judge. Large.** The judge first and alone. *First test:* every check for leaks and losses has a mutant that blinds it. **5.3 Documents and CI.** The list is in `plan/clean-start.md`, section 4. *First test:* every command named in them exists. **R Packaging. Small.** One version number for all programs, how a person installs server, desktop and phone, the app's signing key kept in two places.

**4.7 The rehearsal, then the first release.** No upgrade: nothing from before exists. A fresh installation with all real programs goes through the bad days of `plan/clean-start.md`, section 4, played by somebody who did not build it, with the handbook only. *It may begin only when `not_yet.json` and the list "new test owed" are empty.* On the day of the release one file of each kind is kept as a test file for every later version.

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

*Decided on 28 December by the coordinator, as recommended: A, B, D, E, F, G (the user had left such points to him, is told, and may object). C was put to the user, who said yes on 28 December.*

- **A. Printed recovery shares after a password change.** Anna changes her password; the five papers in the safe no longer open anything. *Recommended:* the program says so at once and prints new ones, as today. Else: one more sealed format in every program.
- **B. Cancelling the first start.** The operator prints the code, Anna falls ill, forty people can only read. *Recommended:* yes, as long as nothing was lost; after a real restore never.
- **C. Nobody ticked, also at the upgrade?** Anna ticks 39 of 40 people; on Monday Boris is blocked. *Recommended:* if nothing was lost, a button "Tick everybody in the team today"; always the line "1 person is not ticked: Boris". This loosens R4 of PLAN.md.
- **D. Old passwords in the information file.** Whoever steals the file and knows Bob's password of 2024 opens his old keys. *Recommended:* thin it out as in correction 15.
- **E. One release for steps 3 and 4,** after the rehearsal of 4.7? *Recommended:* yes; 3.0 alone may go out before.
- **F. Changing the password in page and phone.** Dana has only the browser, and her password leaked. *Recommended:* yes, a small screen in 4.1b.
- **G.** Falls away (28 December): there are none.

**To be told, not asked:** [Q7] reverses an earlier finding (`test_review14_handover_m1`: the next admin keeps no folder nobody shared with him). The program gets only about 3,000 lines shorter (step5.md). `restore` has a new option `--old-password` (3.0).

## 7. Not checked

Callers of the phone functions to be deleted; screens; the content of most tests named here (the files exist); speed and memory; whether page and phone can hold a second whole copy of the vault; whether a phone app updates itself before the server. Of 3.1 I read the commit list, the size of the change and `pending_states.py` only.

## Notes from the reviews of 3.1 (28 Dec) for later packages

- **4.5 / 4.6a, a decision:** an admin who never printed shares can lose his account to a thief of his signing key: the thief writes a recovery key of his own into the log without its blob, then signs a new password with it (old, the same on b896ea5; probe `test_p31r2_planted.py`). "No recovery key without its blob" breaks an honest rescue (`test_a_reset_after_the_server_went_back[alone-before the setup]`). A start puts the recovery record in anew: close it there.
- **4.3 / 4.6a, a test:** a server that pretends to have gone back must not get a thief's writes taken as Bob's (`test_p31r2_launder.py`).
- **4.1b, a note:** the page does not compare what the shares open with the log; an old wrap with its old bundle signs in to the old state. Numbers (G6) end it.

## Stories that 4.2a must play (added 30 December)
Found by the review of p32m (note 1 and 2) and by the builder of L1-6 (l16.build.md, section 7.1). All are older than those packages.
1. Laptop moves folder X into Y, a second desktop of the same person moves Y into X, Y is shared, and the second desktop removes the member. Both folders stay each other's parent on that desktop, what is typed in them waits for good, and the push names only an id.
2. The admin's desktop shows neither folder nor anything in them after four more rounds of push and pull.
3. The same circle in the other order: the owner's own folders lose their names ("(folder ...)"), though his keys are here, also after a full resync.
Each needs a test on all three programs: both folders stand at the top with all their content and their names, what was typed goes out, the removal is complete, dragging one away ends the circle.
4. (from p32m.review2.md, note 4) Both take the same shared folder home at the same time, then one gives it back. The other's waiting move wins. Six things in the folder are refused on the admin's other desktop and on every new one ("skipped: 6"); they are on the server and on his first desktop. A move has to carry what is in the folder. 4.2a.
5. (p32m.review2.md, "to decide") Items from a member's export, imported into another vault, are all closed to an AI agent; the folder cannot be shared until each rule is changed. Share must name the way out. 4.2b.

## Stories from the review of X C1/C2 (x1.review.md, 30 December), all older than X
- 4.3 (page) + 4.8, note 1: window 2 never saw the lost week and stores its state as the common one; window 1 said "No" and is reloaded: not asked again, and what it had SENT in the lost week is gone and in no file. Script x1.review/older_losses.py.
- 4.3 (page) + 4.8, note 2: after "No" another device changes the password on the put-back server; she signs in with the new one and says "Yes": the saved file names the new password's settings, so neither password opens it.
- P1, note 3: "Use the server's version" after "No" with a shorter log still puts the log back. Note 5: give `body?.team_log?.length` a test or take it out.
- P1 (recheck x1.review2.md, one-line repairs tried in x1.review2/repairs.diff, stories in x1.review2/stories.py): (a) a private top folder made offline and then a team log this browser refuses: only the folder's key goes out, folder and item vanish from the screen until the log fits (webPersonalTree); (b) a removal is in the log but its last request got lost, then the role is handed over: every Retry stops at 'Admin required' and a text typed offline never goes out (finishWebRevocation: 403 as 404).
- 3.3c (same recheck): after the role is handed over each Retry says 'the team log does not allow this change' although all texts went out.
- 3.3c, note 4: a waiting removal can go out before the page notices the loss (`/api/team-log` does not name the last change seen).
- C3, note 7: keep r13_handover_signs_the_record_a_forger_signed until E2 or let mutant FG1 go with it. Note 6: `GET /api/team-log` and `readmit_member` need a living test's name in the authority map. Note 9: six names in owed.json are in no file; say so at the tag.
- 4.3 (page), note 8: a new password that meets the loss before any download shows the server's raw sentence.

## Notes of the L1-6 review (l16.review.md, l16.review2.md), all older
- X or 5.2: the second served_again(...) call in sync_push.py is held by no test; take it out.
- 4.8: the page asks one needless question after 200 days away and a new password.
- 5.3 (or the next package at cli.py): desktop connect to a server that sends nothing prints the error and then "Pripojeny k serveru."
- 5.3: TECHNICKA_DOKUMENTACIA.md 1015, 1292; SYNC_SINGLE_SOURCE.md 48, 65, 131, 352, 481, 537 still tell of the clearing.
- L2: server/app/unsigned_fields.py says the page reads no error or code of a push result; it does.
- 5.2: test_phone_dead_own_key "an item with a key of its own" [folder] failed once in a long run, 5 of 5 alone.

## Notes of the import package (imp.md, 30 December), older faults
- **4.2a a2 (server), required test, a lost text:** a member closes an entry to AI agents (tier 2) on top of his vault or in an ordinary folder there. The server refuses it on every push ("invalid personal DEK metadata"); a new folder with such an entry is refused with everything in it. The entry never leaves the device. In a folder made with "create-personal" it arrives. Test: every place of a member x every AI rule x new and old folder: after one push a second device has it.
- 5.3 or after the release: CSV and Bitwarden exports have no empty folders, tags, AI rules or allowed actions (say so at the export). History passwords in files of other programs are neither imported nor named.
- 4.5 or 5.3: a member with 200 private folders on top waits 49 s for an import of 2,000 entries (the vault looks at each folder for every entry).

## Found on 30 December from the red CI run (the admin role goes away and comes back)
- 5.2 (random test, model): a phone and a page that belong to the FOUNDER while somebody else is admin; the role given away and back in ordinary use; the admin before shares a folder out of his private one. Both faults of 30 December (36e94f2 desktop, 91bca11 phone) lay there and no random run could meet them.
- 5.2: every tests/test_guard_*.py story also on page and phone where it runs on the desktop alone today (test_guard_an_ordinary_week: the hand-over story).
- To tell in 5.3 (documents) or solve in 3.3: an admin who hands the role over loses what he made and never shared by name, until the next admin shares it with him. The program should offer that at the hand-over.

## From the recheck of the import package (imp.review2.md, 30 December)
- **4.2a a2 (server), required test:** a member deletes a synced folder that has something in it: the deletion of the folder arrives, the server refuses the deletion of its contents ("write_acl denied") on every sync from then on. 8 of 8 cases, all without an import. Belongs with the tier-2 entry of a member that never leaves the device.
- 4.2b: "Tier 2 (Deny)" chosen in the window with overwrite leaves an entry with the same text at its lower tier: say it or do it. Overwrite can put colleagues' older text over an own entry of the same path that was never in the file (the history keeps his): put it beside his.
- 5.3: a KeePass entry over 1 MB only by its earlier versions is named and not imported: take today's. Documents: tags only an earlier version had; which folder comes first by spelling; {REF:...}; dates of 1Password as seconds.

