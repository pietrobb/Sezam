# Step 4: work packages

Code read: worktree `wp/s12`, commit b896ea5. Reading and grep only; no test was run. "SPEC n" is a section of SPEC.md. Paths without a folder: `sync.py` = `server/app/routers/sync.py`; desktop modules are in `src/sezam/vault/`; page = `web/static/js/app.js`; phone = `mobile/lib/services/`. Line counts of functions come from a small script (start to end of the function); for Dart they are approximate. Sizes of *new* code are my estimates, not measurements.

## 1. Seven packages at a glance

| No. | Goal | Goes (lines) | New (estimate) |
|---|---|---|---|
| 4.1 | A row's number is a time; a row only sealed again keeps it; delete marks stay for ever | ~125 server | 250 |
| 4.2 | The key alone says where a text belongs | 1,218 desktop, 424 phone, 224 page, ~190 server, part of the core | 600 |
| 4.3 | "Download again" with a list, on all three programs | ~1,200 desktop, ~200 page, ~200 phone | 1,300 |
| 4.4 | Server and core can take a start; large changes in three calls | today's staging path | 900 |
| 4.5 | Every program shows and accepts a start; the question R8 | nothing yet | 500 |
| 4.6 | The admin makes the start; `restore` and an empty database lead to it; **old recovery deleted** | 2,080 desktop, 524 core, ~375 server, ~490 page, ~580 phone | 900 |
| 4.7 | The upgrade is the first start | remains of the old folder form, the 410 answer | 350 |

**4.6 is the largest** by what it deletes and by risk. 4.3 is the largest by new code. Splits are in section 6.

## 2. What step 4 needs from step 3

1. **Edits are sealed when they are sent**, in one place per program. Otherwise 4.1 must change every place that adds 1 to a version: 44 lines on the desktop, 12 on the page, 9 on the phone (`grep -rnE 'version[^=<>]{0,12}\+ 1' src/sezam/vault --include=*.py | wc -l`; the same with `{0,14}` on `app.js` and `mobile/lib/services`; a few are comments or other numbers).
2. **The new-key block** as one request, from the rows as last pulled.
3. **The login record as one piece with a number**, and one server rule for it.
4. **The information file holds login records with the private folder keys [Q4].** Today it holds only a hash of them (`server/app/team_changes.py:39-50`).
5. **No queues and journals.** Then the core files `teamlog/resolve.rs` (130) and `teamlog/rotated.rs` (96) have no user and go in step 3. SPEC 8 lists them under R3 to R6, but their subject is queued changes and passed-on key changes.
6. **A commit without rows must be possible.** See finding F1.
7. `unnamed_removal` and `team_log_withdrawn` stay until 4.6 (`team_log_fork` imports both). "Share" and "Admit" keep today's form until 4.7.
8. The table "which program can do what", complete.

## 3. Findings that change the plan

- **F1. A commit without rows stops the server today.** `server/app/whole.py:125-128` demands that something of the last commit is in `vault_objects`; if not, the server does not start. The pull takes its newest place from the same table (`sync.py:1729`). A start in a team with no shared folder, or a removal without rows, makes such a commit. Both must read `commit_log`. Best done in step 3; else in 4.4.
- **F2. Delete marks do not open when numbers are times.** Deleting only raises the number; the payload stays sealed at the older one (`crud.py:1745`, phone `vault_service.dart:3271`). To open it, the desktop tries 256 numbers downwards (`sealed.py:17-29`), the phone too (`crypto_service.dart:351-366`). With times the gap is millions. Restoring from the trash, the list and the new-key block would then fail. So a delete mark must be sealed again at its own number, as the page does already (`app.js:13574-13588`). Old marks still open the old way. SPEC does not mention it.
- **F3. Marks collected before the upgrade.** The server kept only id, number and hash (`database.py:287`). A tablet away for a year still has the item; "the server lacks it" would tick it in advance, and a deleted password returns. The table must stay, and "download again" must receive its ids as "deleted on the server". They are never ticked. SPEC 6 says only that the table exists.
- **F4. The log-restore route is still there.** SPEC 8 puts it under R1. Route `routers/team_log.py:66`; rules in `server/app/team_log.py:376-972`; used by desktop, page and phone. It goes in 4.6.
- **F5. An old program does not say "update me".** A version-3 record is refused in `core/src/teamlog/canonical.rs:173`; the program reports `does_not_replay` (`follow.rs:283`) and then looks for a fork (`fork_follow.rs:35`). SPEC 4 says only "older ones refuse version 3". The server must answer 426 "update the app", as it does for another old form (`sync.py:110-122`).
- **F6. SPEC 5 forgets two users of large changes.** A person's own new keys, and a password change, also seal many rows. Today's staging leaves signatures unchecked just because of them (`sync.py:416-437`). The "open" call must name the new public key, signed by the old one.
- **F7. SPEC 4 says the core's checks "stay", but G7 changes them.** `core/src/authority.rs` (1,072 lines) walks up the folder tree: `team_folder_above` :191, `personal_owner` :257, `decide` :469, `personal_tree` :797.

**The other places you asked about**
- *Same number.* Refused three times: server `sync.py:1193` (`existing[0] < obj.version`), core `pull.rs:143-172` (`Equivocation`), and by the clients, which add 1 in a re-key. The compared hash covers the sealed bytes, so every row sealed again differs. New rule: the same number is accepted if the new copy's key is a later key of the *same* folder, and its signer made that key. `State.folders` already has key and author (`teamlog/mod.rs`, `Generation`). The device then opens both copies. If the texts differ, it reports the server as today. So the check loses nothing.
- *2^31.* Database `INTEGER` (`database.py:102` ff.), `schemas.py:416,422`, `sealed.py:19`, page `app.js:2719`, phone `sync_limits.dart:12`, `sync_service.dart:1238`; bound into the encryption as 32 bits (`crypto/aead.py:20`). Seconds since 2026 fit until 2094. Nothing to change.
- *Parent deleted, folder cycle, too deep.* `sync.py:1034-1101`; the refusal of a delete or move that buries others' folders `:1102-1127`. All go in 4.2. Then each program's tree drawing must survive a cycle.
- *A download the system stops.* The phone collects all pages in memory before it stores anything (`sync_service.dart:2315-2337`). If it is stopped, everything starts at page one. The desktop does the same (`sync_pull.py:135-178`), and so does the page.
- *What the page keeps.* IndexedDB `sezam`, stores `keys` and `known_keys` (`app.js:6482-6491`): login record, unsent edits, a checkpoint with only the *end* of the log. No rows, and the log only until the tab closes. For the log end and for R8 it must store the whole log.
- *Screens.* `web/templates/index.html`: `team-trust-modal` :286 with the forget form :318 and "follow the server" :332; sign-in with a forget form :45. The two forms go; "Start to accept" takes their place.

## 4. Rule by rule

| Rule | Exists and can be used | Must be built | Deleted |
|---|---|---|---|
| **G5** | `replay`, `apply_change` (`replay.rs:533,595`); one admin per team | core function "who may be ticked": own log gives, others only take away | restore rules on the server (F4) |
| **G6** | `_builds_on` (`sync.py:90`) | core function "next number"; server time in the replies; limit "tomorrow, or last + 1" | – |
| **G7** | key id in each payload (`sync.py:1827`); a folder name under its own key is already valid (`rules.rs:171`) | judging by key; a move to another area as new row + delete mark | six desktop files, `below_refused.dart`, server tree checks |
| **G8** | rules by version (`mod.rs:36`, `canonical.rs:188`) | record `start`, field `name`, version 3 | `fork.rs`, `fork_follow.rs` |
| **R3** | `gate` with token and end (`gate.rs:72`); a lower number is seen (`pull.rs:150`) | one computed state "Server lost data"; hand in the log end | stored flag `SERVER_ROLLBACK` |
| **R4** | `team_migration.plan_team_log` :140 and `found_team_log` :539; `backup.write`; `team_changes.lost` :134; hook in `restore.py:151` | waiting mark, code, `new-start`, new server id, the start | `reseed`, `/rejoin`, restore route |
| **R5** | `snapshots.take_snapshot` :57 (whole vault); `reapply.rs` (321, today only the phone uses it) | staged download, switch, list | `full_resync` (474) and helpers |
| **R6** | – | the start names which log it continues | `team_log_forget`, forget forms |
| **R7** | – | sending the ids of F3 | `_cleanup_tombstones` 89, `_gc_clock` 35 (`main.py:130-257`), `sync_reask` 189, 410 |
| **R8** | own log, comparison of members | one question, one button | – |
| **SPEC 5** | staging table, gate and queue (`database.py:330-366`) | open, parts, finish inside the database | `_read_staged_objects` (`sync.py:389`), which holds all rows in memory |

**Side notes (`*_META`, 70 today).** By name and comment I assign: 4.2 up to 22 (all 13 in `sync_writers`, 2 in `misplaced`, and `HOME_TRIES`, `BELOW_REFUSED_CONFLICTS`, `PERSONAL_ROOTS_WAITING`, `REFUSED_WRITES`, `UNOPENED_DELETED_FOLDERS`, `DETACHED_DEKS`, `REATTACHED`); 4.3 seven (`RESYNC_LEFT_UNSENT`, `DROPPED_HELD`, `NOT_SERVED`, `RETIRED_KEY_HELD`, `SERVER_ROLLBACK`, `PUSH_CONFLICTS`, `HELD_ASKED`); 4.6 fourteen (`WITHDRAWN_HOLDERS`, `LEAKED_GRANTS`, `ENVELOPES_WAITING_FOR_REJOIN`, `REJOIN_HELD`, `REJOIN_HELD_SAVED`, both of `team_log_withdrawn`, one of `unnamed_removal`, both of `team_log_fork`, `RESEED_ARCHIVES`, `RESEND_LOST`, `REJOINED`, `FORGOTTEN_GENESIS`). New: one, the names of saved copies not looked through.

**Waiting states (26 today).** 4.2 ends 2 (`work_in_unopened_deleted_folder`, `personal_root_waits_for_server`), 4.3 ends 3 (`server_rollback`, `held_for_retired_key`, `not_in_servers_full_list`), 4.6 ends 4 (`team_log_refused`, `team_log_fork_waits`, `server_reseed`, `envelopes_wait_for_rejoin`). In their place come the computed states of SPEC 1.

**Who still uses what must go (all five parts).** *All three programs:* core calls `team_log_fork`, `_fork_follows`, `_fork_split`, `_fork_take`, `team_log_abandoned`, `team_log_readmitted`, `team_log_restore_part_end`, `lost_by_server`, `check_state`, `next_cursor`. *Desktop and page:* `team_log_rotated_seals`. *Desktop and phone:* `not_served`. *Server only:* `server_is_below`, `server_tree_owner`, `server_restored_keys_refusal`, `server_revoked_author_refusal`, `server_uploader_team_admin`. *Desktop modules that stay but call deleted ones:*
- `sync_push`: `key_resend`, `resync_went_back.confirmed_copies`, `team_folders_home`, `bring_home`, `move_back`, `sync_reask.note_conflict`, `misplaced.take_newer_contents`.
- `sync_apply`, `crud`, `personal_root`, `reseal_plan`: functions of `misplaced`. `_keep_replaced_fields` of `sync_held_edits` moves to `sync_apply` (ordinary pulls use it).
- `pending_states`, `cli_team_log`, `team_log_local`: `team_log_fork`. `cli`: `reseed`, `log_put_back`. `reseal_plan`: `key_resend._admin`.

## 5. The packages

Every package changes all programs in the same commit, so mixed versions do not arise inside step 4. No release between 4.1 and 4.7.

### 4.1 Numbers are times; marks stay
- **Files:** new `core/src/number.rs`; `pull.rs`; `sync.py`, `main.py`, `schemas.py` (`PullResponse` :538), `unsigned_fields.py` (every reply field is registered there); the sending place of each program; `sealed.py`; `crypto_service.dart`.
- **New:** `next_number(last, server time)`; the server limit with its own error code; `server_time` in replies; the rule for "sealed again" in `against_held`; delete marks sealed at their number (F2).
- **Deleted:** collecting and its clock. The 410 answer stays until 4.7 for databases that already collected.
- **First failing test:** the admin makes a new key for "Finance" and each row keeps its number; the server takes it and all three programs apply it without "the server lies". Counter-test: the same number with *another text* is still reported.
- **Tests that lose their subject:** those on collecting: at most 33 Python and 3 Dart files name it. The 15 Python and 4 Dart files on `Equivocation` stay.
- **Risk:** middle. A wrong rule here hides a lying server. **Needs:** step 3 points 1 and 2.

### 4.2 The key decides the area
- **Files:** core `authority.rs`, `rules.rs`, `server.rs`; `sync.py:959-1127`, `_folders_above` :1899 to `_top_folder_is_own` :2267, `personal_tree.py`; desktop `sync_writers`, `sync_apply`, `crud` (`move_node` :1908, `move_entry` :1801); page; phone. `reseed` imports `team_folders_home`; what it needs moves into `reseed` until 4.6.
- **New:** judging by key in the core; a move to another area as new row + delete mark in one request; tree drawing that puts a row with a missing, foreign or circular parent at the top of its area; one table of rows "as served" that were refused, judged again after each pull (it replaces the 13 lists in `sync_writers`).
- **Deleted:** `team_folders_home` 189, `misplaced` 458, `bring_home` 167, `drop_refused` 161, `sync_orphans` 152 (its `not_served` part moves out until 4.3), `move_back` 91; `below_refused.dart` 424; page `bringWebStraysHome`, `webFoldersOfRemovedOwners`, `bringWebFoldersOfRemovedHome`, `reviveFoldersOfUnsentWork`, `restoreRefusedFoldersAbove`.
- **First failing test:** two devices offline put A under B and B under A. Today the second stays unsent ("folder cycle"). New: both are taken, both folders stand at the top everywhere.
- **Second test:** an item goes from private to "Finance"; the connection is cut at every point; never both, never neither, and nobody in Finance can open the old row.
- **Tests that lose their subject:** at most 35 Python and 4 Dart files. The `authority_*` test data gets new expected results; each changed case is listed with its reason, none is dropped silently.
- **Risk:** high. This is the core's check on who may write. Older versions of an item exist only on the device and hang on its id (`schema.py:302`); they must move to the new id in the same step, or they vanish from view. **Needs:** 4.1.

### 4.3 Download again
- **Files:** desktop `sync_resync`, `sync_pull`, `snapshots`, `cli`, GUI; phone `sync_service.dart`, `database_service.dart`, `vault_screen.dart`; page; core `reapply.rs`, `gate.rs`.
- **New:** pages stored one by one in a side table with server id, commit token and place, thrown away if one of them no longer fits; then the saved copy; then **one local transaction** that replaces the server's rows. No exchange of files: another process may hold the vault open. The list is computed in the core from both sides (F3 included). Ticked rows become ordinary edits. The page downloads fully and lists only its unsent edits [Q12].
- **Deleted:** `full_resync` 474, `resync_went_back` 262, `sync_held_edits` 204, `sync_reask` 189, `saved_copy` 77; phone `_fullResync`, `_heldThroughResync`, `_lostByServer`, `_noteNotServed`, `latestUnsentExport`, `sync_recovery.dart`; page `confirmWebServerTakeover`, `setAsideWebCopiesForServerState`, `lostByServer`, `saveWebServerTakeover`, `restore…SetAsideWebChanges`, `checkPulledStateAgainstCheckpoint`, `computeWebStateHash`; core `lost_by_server`, `not_served`, `FromZero`, `check_state`.
- **First failing test:** five pages, the program is killed after the second. After the restart only pages three to five are asked for, and until the switch the old vault is unchanged.
- **Second test (F3):** an item deleted and collected long ago, and a device that still has it: the list says "deleted on the server" and does not tick it.
- **Tests that lose their subject:** 151 Python and 28 Dart files name these functions. Many only *use* `full_resync` as a tool; they switch to the new command and keep their checks.
- **Risk:** high for the tests, middle for the code. `full_resync` today also calls `log_put_back`, `key_resend` and `lost_grant_keys` (five places, `sync_resync.py:636-909`). Until 4.6 the switch must call them too: marked in the code, deleted there. `reseed` imports `sync_reask`; what it needs moves into `reseed` until 4.6. **Needs:** 4.1; better after 4.2.

### 4.4 Server and core can take a start
- **Files:** core `canonical.rs`, `mod.rs`, `replay.rs`, `rules.rs`; `upgrade.py` (one step), `database.py`, `whole.py`, `team_log.py`, `backup.py`, `restore.py`, `sync.py`; a new router for open, parts, finish.
- **New:** record `start` and field `name`; the waiting mark in `server_instance`; code with expiry; command `new-start`; new server id, with invitations, device codes and links ended (sign-ins end by themselves, their key comes from the id: `main.py:359`); log ends handed in; 426 for old programs. Staged rows get real columns, so finish checks by SQL. Large changes of step 3 use the same three calls.
- **Deleted:** `_read_staged_objects` and the staged branch of `/sync`.
- **First failing test:** (server and a small driver) a waiting server refuses a push; open with the code; three parts; cut; the rest; finish; the log goes on after `start`. Then: wrong code, second opening, missing row, false count, crash during finish: nothing changed.
- **Tests that lose their subject:** only those on today's staging (not counted).
- **Risk:** middle. `restore` does **not** set the mark yet, or no program could go on. **Needs:** F1, F6, 4.1.

### 4.5 Every program accepts a start
- **Files:** `pending_states`, `team_log_local`, `cli_team_log`, `gui/team_log_actions.py`; page `team-trust-modal`, store for the log; phone `team_log_client.dart`, `team_follow_server_dialog.dart`.
- **New:** core function "may I accept this start" (SPEC 3); the screen; the R8 question [Q15]; "Not in the team". Then 4.3 runs.
- **Deleted:** nothing. Old recovery still serves a real restore; it goes with its replacement in 4.6.
- **First failing test:** the driver of 4.4 makes a start signed by my admin: one click on each program and it is in step. Signed by Mallory: the screen names *my* admin. Made without a removal I know of: my device sends nothing.
- **Risk:** middle; it decides whom a device trusts. **Needs:** 4.3, 4.4.

### 4.6 The admin makes the start; old recovery goes
- **Files:** desktop: new module and screen, base `team_migration.plan_team_log`; `restore.py:151` and its text :37; `routers/auth.py`; deletions on all parts.
- **New:** who may be ticked, with the information beside each name; which item is ticked; the request; "Remove again". `restore` and an empty database now set the waiting mark. On an empty server the start creates the accounts.
- **Deleted:** `reseed` 725, `key_resend` 377, `team_log_fork` 376, `unnamed_removal` 216, `team_log_withdrawn` 132, `team_log_forget` 130, `log_put_back` 65, `lost_grant_keys` 59; core `fork.rs` 305, `fork_follow.rs` 219 and three functions of `server.rs`; the restore route with 253 lines of rules, `_removals_of_unnamed` 25, `/rejoin` 95, the reseed part of `bootstrap`; page: 14 functions from `forgetTeamLogPinAtLogin` to `restoreWebTeamLog` (425 lines), `webLostSuccessors`, `webRemovedAndBack`, `webLostKeysReplaced`; phone: `rejoin`, `_teamLogRemake`, `_teamLogFollowServerOnce`, `followServerTeamLog`, `_followFork`, `_restoreTeamLog`, `teamLogForkRemovals`, `forgetTeamLogPin` and helpers.
- **First failing test:** backup on Monday, Carol removed on Tuesday, restore on Wednesday. Before the start nothing can be written. The screen says "removed on Tuesday" beside Carol and ticks nobody. After the start and one click each, everybody works and Carol opens nothing written afterwards.
- **Tests that lose their subject:** at most 83 Python and 8 Dart files name reseed or rejoin, 42 and 9 the fork, forget and withdraw functions, 22 the restore route. A test of a *finding* (a leak, a lost item) is not deleted: it is told again with the start.
- **Risk:** highest. **Needs:** 4.4, 4.5, step 3 point 4.

### 4.7 The upgrade is the first start [Q13]
- **Files:** the start of 4.6, `crud` (`create_node` :1055, `grant_folder_access` :3264), page and phone for new shared folders, `sync.py`, `gate.rs`.
- **New:** the first start puts shared folders at the top and seals their names under their own key (today the parent's: `crud.py:1104`; whoever lacks it sees a placeholder, `crud.py:457`); it signs names after the admin compares them once; "Share" and "Admit" in their final form.
- **Deleted:** 410, `gc_floor_seq` as a rule, `next_cursor`, `_hidden_by_founding`, writing onto collected ids.
- **First failing test:** a vault from the last release with "Finance" inside Anna's private folder: one start, one click each; afterwards Boris, as the new admin, reads the folder's name.
- **Tests that lose their subject:** at most 27 Python and 5 Dart files name 410 or "from zero"; many use 410 for something else.
- **Risk:** middle; every team passes here once. **Needs:** 4.6.

## 6. Order, splits, open answers

**Order:** 4.1 → 4.2 → 4.3; 4.4 may run beside 4.2 or 4.3 (it touches other places, except `sync.py`); then 4.5 → 4.6 → 4.7.

**Split of 4.6**, if a review fails twice, by cause of loss and not by program, so that every deletion stays with its replacement: **4.6a** restore by command (deletes fork, forget, put back, withdrawn, `key_resend`, the restore route); **4.6b** empty database (deletes `reseed`, `/rejoin`, phone `rejoin`). `reseed` imports `key_resend`, so the one function it needs moves into `reseed` for that time. **Split of 4.3:** one part per program, desktop first; the core functions go with the last. **Split of 4.2:** server and core first, moving between areas second.

**Answers that would change this plan:** Q1 (no top level: 4.2 keeps folder walks, 4.7 shrinks). Q2, Q3, Q18 (only what is ticked or listed). Q4 (without it `/rejoin` cannot go; people would have no way back). Q5 (no names: 4.7 smaller, an attack stays). Q6 (4.3 simpler, users lose settings). Q9 (console code out of 4.6). Q10 (4.4: links and invitations survive). Q11 (no start by a member: a case leaves 4.5). Q12 (page keeps rows: one more package after 4.3). Q13 (no: 4.7 becomes several conversions, each with its own failures). Q14 (4.4: no early block). Q15 (4.5: the device blocks one folder instead of everything). Q17 (4.6: a password is sent back without typing the old one).

**To be decided before 4.4:** (1) Does the first start need the operator's code? The server is not waiting then. My advice: yes, `new-start` as always, so there is one way. (2) May a phone make a start? The text of SPEC 2 allows any device that keeps rows. I planned the desktop only.

**Not checked:** whether the counts of tests hold real losses (they are name searches: `grep -lE <names> tests/*.py | wc -l`, `mobile/test/*.dart`; one file can be in several); how many rows a phone can switch in one transaction and how long it takes; whether the keys in the phone's export file are sealed; the size of a start for 20,000 items; GUI code beyond file names; translations; documents. Not opened: `below_refused.dart` and the page functions in full; I read their heads and callers.
