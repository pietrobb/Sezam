# Step 3: work packages

Read from commit b896ea5. Reading and grep only; no test was run. Paths: `V/` = `src/sezam/vault/`, `S/` = `server/app/`, `app.js` = `web/static/js/app.js`, `M/` = `mobile/lib/services/`. A number in brackets after a function is its length in lines (counted from the syntax tree for Python, by braces for JavaScript and Dart). Sizes of new code are my estimates.

## 1. Result

1. **The one request is there already.** `POST /api/sync` (`S/routers/sync.py:491`) takes log records, rows, new keys and a new login record in one transaction, and `/api/sync/stage` (:417) carries large ones. Step 3 mostly turns the clients round: today they change themselves first and send later; afterwards they send first and learn by pulling.
2. **The server lacks one check:** that a removal brings the new key block with it. Today a lone `member.remove` is accepted (`S/routers/team_log.py:46`), and the desktop sends it that way (`V/revocation.py:815`, then the re-key).
3. **Five packages, 3.0 to 3.4.** Whole functions and modules that can go: 3.1 561 lines, 3.2 199, 3.3 2,200, 3.4 about 410. This is less than SPEC section 8 hopes for, because part of its R2 row serves a server that lost data. That part must wait for step 4 (section 6, points 2 and 3).
4. **Good news for users:** an open conflict no longer blocks a removal, and page and phone can offer an ordinary password change.
5. **One thing in SPEC.md cannot be built with today's formats:** the "fresh wrap" for printed shares at a password change (section 6, point 1). It needs a decision before 3.1.

**Why a cut by kind of change, not by program.** The server's new check breaks every client that still sends the old way. Cut by program, the server would accept both ways for the whole step and the journals would go only at the end. The desktop's outbox already separates the kinds (`V/outbox.py:33-44`).

## 2. Message by message

| Message | Does it in one request today | Must be built | Goes | Tests and texts |
|---|---|---|---|---|
| **Item edit** (3.2) | Server judges version, base hash and sealing key (`sync.py:1193`, `:1846`). Desktop, page and phone send the base. | Seal, number and sign at sending. Until then the edit lies under a key only this device has, with its area and its base. "Made from" copy: `V/queued_base.py` and `sync_conflicts` exist on the desktop, `state.syncObjects` on the page. | Sealing again of *unsent* rows: the unsent half of `_reseal_under_successors` (`V/sync_rekey.py:707`, 260 in all); page `resealQueuedUnderSuccessors` :9939 (17), `renumberedAboveBase` :9116 (17); phone `_resealUnsent` `M/vault_service.dart:3714` (102), `keepKeysOfUnsent` :3579 (39) and three helpers (24). | Text "waits for a re-key" for edits goes. |
| **Invite, ask** (3.4) | Yes: invitation `S/routers/users.py:53`, page `app.js:4773`, desktop `gui/team_dialog.py:789`; registering `users.py:77`, phone `M/auth_service.dart:2394`. Asking from an existing account: no. | Nothing now; the last form belongs to step 4. | Nothing. | Unchanged. |
| **Admit** (today's form) | Two steps: approve on the server (`users.py:404`), later a signed `member.add` at the first share (`V/revocation.py:143`) or by `team-log add-member`. | Only: `member.add`, right and envelope of a first share in one request. | `readmit_member` `V/team_migration.py:422` (115) with `READMIT_META` :419; a person comes back by a normal add. | Tests of readmitting lose their subject. |
| **Remove** (3.3) | Page: yes (`pushWebRekeyBatch` `app.js:5420`), plus a journal and a separate `DELETE`. Desktop: no, two requests and a queue. | Server check (package 3.3). Desktop: one block from the rows as last pulled. | Queue, stored batch and its rebase, page journal. | "Finish Re-keys", "Revoked, but not re-keyed" go. |
| **Share, raise** (3.4, today's form) | Yes, atomic, but queued first (`V/revocation.py:162`, `V/team_log_local.py:942`). | Send, then pull; no queue. | `_push_team_grants` (82), `queue_team_grant` (11), `drop_team_grant` (2), `_grant_waits_for_rejoin` (19). | "Queued" becomes "Not done". |
| **Lower, take away, new folder key** (3.3) | No: the desktop sends `access.set` alone and re-keys later (`revocation.py:239-242`). The core knows "no right at all" (`core/src/teamlog/replay.rs:389`), no program offers it. | Same block as Remove. "Take away" as a new choice. | `_handover_rekey_before_removal` (49), `rekey_after_handover` as a later step. | New text for "take away". |
| **Hand over** (3.4) | Yes (`V/team_log_local.py:1045`). But the new admin then re-keys every folder (`revocation.py:588`). | Two records more in the request: right "write" for the old admin **[Q7]**. Core accepts an `access.set` for the admin (`replay.rs:376-410`). | The later re-key in ordinary use. | Two tests change their expectation (package 3.4). |
| **New keys** (3.1) | Record, login record and own keys: yes (`sync.py:736-752`, `:1613`). Shared folders wait for the admin. | Envelopes to oneself **[Q8]**: core `rules.rs:328`, server `sync.py:843`, `:863`, `S/team_log.py:1010`. | `_seal_to_rotated_members` `sync_rekey.py:1128` (64), the rotated half of the page's `sealToRotatedMembers` :4427. | "folders shared with you must be shared again" (`cli.py:1339 ff.`) goes. |
| **Password change** (3.1) | Server: yes. Phone: already the wanted way (`publishTeamAnchor` `M/auth_service.dart:3421`: sends, then takes over; a lost reply is found by the salt). Desktop changes itself first and keeps a journal (`V/crud.py:2654`). Page keeps a journal (`app.js:8194`). | Desktop and page as on the phone. The wrap for printed shares in the same request, **if section 6, point 1 is decided so**. | Journals of desktop and page. | "The change is kept locally and is sent by the next push" goes. |
| **Printed shares** (3.1) | No: blob by `POST /api/org-recovery/store` (`S/routers/recovery.py:48`), log record in a second request (page `:14096`, then `:12117`). | Optional field for the blob in the push; same checks as `recovery.py:180`. | `retry_org_recovery_rewrap` (19), `register_org_recovery` (25), `drop_superseded_org_recovery` (18) in `V/sync_org_recovery.py`. | `recovery.anchor_failed`, `recovery.wrap_anchor_failed` go. |

Every request should name the log's last record (SPEC section 2). A push without log records has no such field today (`S/models/schemas.py:471`). It is needed for the new key block; for an item edit the sealing key already says it.

**States that end** (of the 26 in `V/pending_states.py:631 ff.`). 3.1: `key_change`, `org_recovery_registration`, `org_recovery_rewrap`. 3.3: `rekey`, `queued_revocations`, `waits_for_key_held_elsewhere`, `items_on_an_old_key` (becomes naming under G4). 3.4: `team_changes_queued`, `team_changes_set_aside`. That is 9; the rest belongs to edits or to step 4.
**Side notes that end:** 3.1 `ROTATION_SEALED_META`; 3.3 `KEY_WAITS_META`, `STAY_META`; 3.4 `READMIT_META`. Only four, because most of the 70 serve a server loss. But the big stored things (journal, batch, two queues) carry no `_META` name, so **the counting test must also count them**. It does not exist yet: `scripts/metrics_ratchet.py:48-62` counts other things.

## 3. Which program can do what

"+" SPEC or this plan adds it. "-" it is taken away. Phone and page change nothing unless marked.

| Action | Desktop window | CLI | Page | Phone |
|---|---|---|---|---|
| Create, edit item | yes | yes | yes | yes |
| Delete item | yes | no | yes | yes |
| Move | yes (`main_window.py:580`) | no | yes | no |
| Invite, approve | yes | no | yes | no |
| Sign a member in | at the first share | `team-log add-member` | **no; SPEC says "admits" (+), step 4** | no |
| Remove | yes, **- offline** | yes, **- offline** | yes | no |
| Share, raise, lower to read | yes, **- offline** | yes, **- offline** | no | no |
| Take a right away wholly | **+** | **+** | no | no |
| Hand over | **no; SPEC says "everything" (+)** | yes | no | no |
| New keys | **no (+)** | yes | no | no |
| Change password | **no (+)**; only the stronger-derivation dialog | yes, **- offline** with a server | only inside "confirm the founder" (`app.js:11051`); **+ in Settings** | same (`settings_screen.dart:886`); **+ in Settings** |
| Print recovery shares | yes | yes | yes | no |
| Use recovery shares | **no (+)** | yes | yes | no |
| `abandon-rekey`, `abandon-` and `finish-pending-change`, `team-log queue`, `retry`, `discard`, `readmit` | "Finish Re-keys" **-** | **-** (7 commands) | "set aside" for removals **-** | - |

SPEC does not say what page and phone do in four rows: password change, new keys, printing shares, lowering. My proposal is the table above. The "+" in the desktop window are screens over commands that exist; they can be left out without harm to the step. Page (`app.js:10903`) and phone (`M/auth_service.dart:3517`) refuse a password change today when the account has printed shares; the CLI does it and says that the shares no longer work. Which of the two stays depends on section 6, point 1.

## 4. Packages

### 3.0 Login records in the information file (server only)
**Goal:** after a restore an old, leaked password stays dead and the newer one works. **[Q4]**
**Files:** `S/team_changes.py`, `S/backup.py`, `S/restore.py`, start-up in `S/`, `docs/TECHNICKA_DOKUMENTACIA.md` 16.7, `docs/ZNAME_OBMEDZENIA.md`.
**New (about 200 lines):** an account line holds the whole record, not its SHA-256: sealed keys, salts, parameters, `verify_salt`, `auth_proof_hash`, epoch, and **all own `dek` rows**. Restore puts the newest one back in the restored database before it is served; start-up does the same (SPEC.md:131). The time of the line decides, not the epoch alone: after a restore the epoch can repeat. The rows get a new commit number, so devices pull them. One line for each password change is enough: every own key the backup knows was sealed again in it.
**Limit:** only a record with the *same* identity key is put back. New identity keys also need `member.keys` in the log and the key archive; the file then only names the person, until step 4.
**Deleted:** the hash form. Old lines with only a hash stay readable and give nothing back.
**First failing test:** password changed after the backup, restore: the new password opens the vault and a private folder, the old one is refused. Then: record older than the database is ignored; half a last line; new identity key only named; file mode 0600.
**Tests deleted:** none. `tests/test_s2_backup.py`, `test_s2_backup_mariadb.py` stay green; expectations on the line's content are extended.
**Risk:** the file is now as sensitive as a backup; its header says "Nothing here is secret" (`team_changes.py:14`) and must change. A change is in the file up to 15 seconds later (`backup.py:57`); a crash in between loses it. **Depends on:** nothing.

### 3.1 Login record: password, new keys, printed shares
**Goal:** a change of password, keys or shares is done on the server or not at all, in all programs. **[Q8]**
**Files:** `V/crud.py`, `key_rotation.py`, `sync_org_recovery.py`, `sync_push.py`, `pending_states.py`, `cli.py`, `gui/argon2_upgrade_dialog.py`; `sync.py`, `team_log.py`, `schemas.py`; `core/src/teamlog/rules.rs`; `app.js`; `M/auth_service.dart`; `scripts/metrics_ratchet.py`.
**New (about 700 lines):** the desktop builds the change in memory, sends, pulls, then stores. Lost reply: it asks for the salt, as the phone does. Closed in between: at the next unlock the old password still opens the device, and the "other password on the server" way takes the new record; no journal is needed. A vault without a server keeps the purely local change. Own keys that do not open are named instead of refused (today `KEY_CHANGE_MISSES_DEKS`, `sync.py:727`). Core rule: an envelope to oneself is valid for a key one may hold. If decided: the new wrap form in all programs. First of all: the counting test.
**Deleted (561 in whole functions):** `V/pre_proof_change.py` (66), `make_journal` (42) and its readers, `_seal_to_rotated_members` (64), three functions of printed shares (62), two CLI commands (56 + 38), nine page journal functions (233, `app.js:8021-8482`); also the journal branches in `crud.py`.
**First failing test:** desktop change with the reply cut off: nothing stored before the pull, after it both sides have the new password. Then: refused = old password works everywhere; Bob's new keys open his shared folders with no admin online; a self-sealed envelope for a folder he may not read is refused by server and core; if the new wrap form is decided, the printed shares still open the vault after the change.
**Tests deleted, subject gone:** `test_review11_pre_proof_change`, `test_stuck_key_change_escape`, `test_abandon_pending_change_warning_n6`, `test_pending_key_change_guard`, `test_key_change_during_pending_rekey`, `test_org_recovery_rewrap_retry_n5`, `test_web_refused_kek_journal_dropped`, the first two cases of `test_review2_web_rotation`. **Unchanged:** `test_key_material_needs_password`, `test_review6_org_recovery_rewrap` (a stolen key must not replace the wrap), `cross_client_password_change_test.dart`, `phone_publish_anchor_test.dart`.
**Risk:** high; a mistake locks somebody out. Another device of the same person needs the rule for a lost journal at its first start. **Depends on:** 3.0 only for the promise, not for the code.

### 3.2 Item edits are sealed when they are sent
**Goal:** an unsent edit is never bound to a folder key, so no new key can strand it.
**Files:** `V/crud.py` (create, update, delete, move: :1055-1908), `outbox.py`, `queued_base.py`, `sync_push.py`, `sync_rekey.py`, `reseal_plan.py`; `app.js` (:6674, :6908, :9162, :10372); `M/vault_service.dart` (:1876, :1962), `sync_service.dart` (:1044).
**New (about 800 lines):** a device-only key; an unsent edit stores content, area and base. The sender seals with the area's current key. If the server says the key is old: pull and seal again, three tries. A folder without its key here leaves the edit unsent and names who holds it (`V/key_wait.py:33` stays).
**Deleted (199 in whole functions):** see the table; with the unsent half of `_reseal_under_successors`.
**Stays:** sealing again of rows *already sent* (page :9549, phone :3834, `V/reseal_plan.py`, core `reseal_targets`). In ordinary use its cause ends with 3.3, after a restored server only with step 4.
**From I28:** an item with a key of its own, put into a folder that was shared meanwhile, is refused for ever (commit 35522bd, not merged). Here it becomes "no place: move it to a private folder". I read only that commit's message.
**First failing test:** Bob edits offline, the admin removes Carol, Bob comes back: his edit goes out once, under the new key, and Carol's key does not open it. The same on page and phone.
**Tests deleted:** `r13_phone_unsent_delete_rekey_test.dart` and the cases about unsent rows in `test_r17_r9c_desktop_reseal_wait`; `test_review14_reseal_scale_m8` stays until step 4. **Unchanged, as the proof:** `test_web_queued_write_after_rekey_sm19`, `phone_unsent_rekey_test.dart` (statement stays, setup may change), `test_sync_conformance`.
**Risk:** the widest package; it touches every way an item is written. Search and history read the stored row and must open the new form too. **Depends on:** 3.1 (the device key is sealed with the password's key).

### 3.3 Remove, lower, take away: one block
**Goal:** a person loses a right and every folder gets its new key in the same request, or nothing happens.
**Files:** `V/revocation.py`, `crud.py:3632-4170`, `sync_rekey.py`, `sync_push.py`, `gui/team_dialog.py`, `cli.py`; `sync.py`, `team_log.py`, `schemas.py`; `app.js`. Phone: only pulling, nothing to build.
**New (about 700 lines):** *Server:* (1) after the records no folder may be newly stale; the core already marks it (`replay.rs:289`, `:401`) and clears it at `folder.key`. (2) Every live row still sealed with the replaced key is in the request or in a new list `left`. The sealing key is no column; it is read from the row's header (`_sealing_dek_id`, `sync.py:1827`). (3) The request names the log's last record. (4) `DELETE /api/users/:id` is no longer needed after it; the record ends the account. (5) While parts are open the person cannot sign in **[Q14]**; the stage request must then say who. The restore route (`team_log.py:67`) is exempt until step 4. *Desktop:* `_rekey_rows` (:3733, 415) becomes a builder of rows as last pulled. The page's builder (`app.js:4963`, 448) does this already and is the model.
**One small driver stays until step 4:** "folders the log says need a new key", computed each time and never stored (today `finish_handover_rekeys`, `revocation.py:588`). `V/reseed.py:412` and a restored server still produce such folders. It sends the same block.
**Deleted (2,200 in whole functions):** `V/rekey_abandon.py` (594; its constant `OWN_LOCAL_ENVELOPES_META` moves), `rekey_log_wait.py` (111); in `sync_rekey.py` seven functions (641, `_rebase_pending_rekey` alone 457); in `revocation.py` fifteen (476); in `crud.py` two (35); `abandon-rekey` (82); page `*WebRekeyJournal` with `finishWebRevocation` (209) and `sendItemsAfterTheirKeys` (52). Also most of `key_wait.py`, and the landed-batch half of `sync_held_edits.py`.
**First failing test:** the server refuses a lone `member.remove`, and a block with one row missing. Then: removal with an open conflict, an unsent edit and a row that does not open succeeds and names the row; reply lost, pull shows it done; a colleague's edit arrives in between, second try takes it.
**Tests deleted:** `test_abandon_rekey_tombstone_r5k2`, `test_review6_abandon_*`, `test_review8_abandon_foreign_grant`, `test_revocation_queue_not_stuck_s4`, `test_revoke_second_member_8b`, `test_rekey_rebase_*` (but the case "a delete sealed with the former admin's key opens everywhere" stays), `test_second_rekey_rebase_keeps_newer_edit`, `test_review6_rekey_rebase_nested_folder`, `test_rekey_landed_reply_lost_sm25`, `test_web_rekey_retry_review_m5`, `test_web_rekey_journal_too_large_r5s3`, `test_web_set_aside_revocation_confirmed`, `test_r17_r9c_gui_finish_rekeys`: they test a stored batch or queue. Two turn round: `test_rekey_keeps_open_conflict` (a conflict no longer stops the removal) and `test_revoke_member_review8` ("removed although the re-key failed" becomes "nothing changed"). **Unchanged:** `test_team_log_server`, `test_team_log_web_rekey`, `test_staged_epoch_advance_r5k3`, the removal checks in `test_sync_state_machine.py`.
**Risk:** highest. 74 test files name the stored batch (`grep -rlE "\brekey_batch\b|set_rekey_batch" tests mobile/test`, source files only). Step 4 modules (`lost_grant_keys`, `sync_resync`, `sync_apply`) write into the queue and must use the driver. If it fails two reviews: first server and removal, then lowering. **Depends on:** 3.2.

### 3.4 Share, add, hand over: nothing queued
**Goal:** the remaining team changes are done or not done. **[Q7]**
**Files:** `V/revocation.py`, `team_log_local.py`, `team_migration.py`, `outbox.py`, `cli_team_log.py`, `gui/team_dialog.py`, `gui/team_log_actions.py`; server only the check of [Q7].
**New (about 250 lines):** first share = `member.add`, `folder.key`, `access.set` and envelope together. Handover with the visible right; the new admin's screen asks "take it away?".
**Deleted:** `readmit_member` (115), four grant queue functions (114), six set-aside functions (80, `team_log_local.py:729-820`), four CLI commands (about 100). **The queue for log records itself stays** (`queue_team_changes`, `flush_team_log`): `team_log_fork`, `lost_rekey_record` and `sync_org_recovery` put lost records back with it. It goes in step 4.
**First failing test:** share with the reply cut off: no right shown before the pull, exactly one envelope after it. Then: refused share leaves nothing behind; after the handover the old admin still reads and writes, and after "take away" does not.
**Tests deleted:** `test_review10_readmit`, the two readmit cases of `test_review11_readmit_hand_over`, the four queue cases of `test_review10_team_queue`, `test_review13_team_queue_race`, `test_review11_drop_set_aside_removal`, `test_r18_m5_retry_drops_moot`. **Two change their expectation by [Q7]:** `test_review13_handover_rekey` and `test_review14_handover_m1`. The second says today "the next admin keeps no folder nobody shared with him"; that was a finding of its own, so the user should know that [Q7] reverses it. **Unchanged:** `test_review10_single_admin`.
**Risk:** moderate; ends with a run of the whole state machine. **Depends on:** 3.3 (taking the right away needs the block).

## 5. If a question is answered otherwise
**Q4 no:** 3.0 falls away. **Q7 no:** the driver of 3.3 stays for good, with one waiting state. **Q8 no:** no core change; 64 + 92 lines and one waiting state stay. **Q14 no:** point (5) of 3.3 falls away. **Q17:** no effect on 3.1, where the server's password is the newer one; it matters when the server went back. **Q1, Q5:** no effect here; Share, Move and Admit get their new form in step 4.

## 6. Where SPEC.md does not fit the code
1. **"A fresh wrap for the printed shares" (password change, new keys) is not possible as things are.** The wrap on the server is locked with a secret that only the shares give (`V/key_rotation.py:74`, page `handleOrgRecovery`). SPEC section 4 also says that all sealed formats stay. **Proposal:** a second form, locked with the *public* recovery key that the log already names. The desktop does this for its local copy (`V/sync_org_recovery.py:263-264`); the page's crypto library has the function, on the phone I found no use of it. *Without it:* after each password change the admin prints and hands out new shares, as today. **Recommendation: the second form.** It is one more format in core, server, page, desktop and phone.
2. **Section 8, row R2, lists code that serves a server loss.** `lost_log_key` (159), `lost_rekey_record` (362), `rekey_absent_accounts` (44), `unnamed_removal` (216), `team_log_withdrawn` (132), page `rekeyWebOverLostKeys`, and `sync_own_keys` (677; `V/key_resend.py:64` uses it). Move to step 4.
3. **The same for "edits sealed when sent":** `_reseal_under_successors` and core `reseal_targets` also repair rows after a restore (`V/reseal_plan.py:1-30`). Half goes in 3.2, the rest in step 4.
4. **"Keys of his private folders" is too narrow.** An admin's shared folder keys are own `dek` rows too, and a password change must bring all of them (`sync.py:710-727`).
5. **"A row keeps its number when only sealed again" is not needed in step 3.** One number higher works with today's server and core. Leave it to step 4.
6. **"No journal"** is true only because the old password still opens the device until the pull. SPEC should say so.
7. **The page "admits"**, but today it signs no `member.add`. Keep "Approve" until step 4.

## 7. The update itself (needs a decision)
A device may hold a half-done old change: journal, stored batch, queued removal, queued share. Each package deletes the code that finishes it. SPEC section 4 lets such a device in by the click of the first start, but that comes only with step 4. **Proposal:** steps 3 and 4 reach users as **one** release; then the click covers it and no conversion is written. In between, a new program that finds such a vault says "finish this with the old version first" and changes nothing.

## 8. Not checked
No test was run. Most test files were sorted by name and by the symbols they contain, not read; each package must open a test before deleting it. I did not read the GUI screens beyond the team dialog, the documents, or the speed of the server's check over a large folder. I28's second finding ("Decryption failed" as raw text) I did not look into.
