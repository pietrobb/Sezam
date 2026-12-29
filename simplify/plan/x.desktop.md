# Package X, the desktop: every call into the old recovery, what is left after a loss, and the order of deletion

Written 29 December 2026. Read in p41a (50f5213), p31s (da86ebf) and p32 (47c8b52). **Line numbers are those of p32**, unless "p31s" stands beside them: there p31s changed the function, and its version is meant. `V/` is `src/sezam/vault/`, `S/` is `server/app/`. "(e)" marks a guess.

**What I ran.** No test suite. I played package X with patches on p32 (put-back, fork and resend switched off) in six small scripts with 31 cases, each under `nice -n 15`. Where a line says "run", I saw it happen. The scripts lie in `/tmp/claude-0/s/307991339862/scratchpad/xdesk/t/` (start them with `run.sh`) and can become the guard tests. Nothing in the trees was changed.

**Words.** *Loss*: the server was restored from a backup and lacks the end of what it had. *Log*: the signed list of team changes. *Flag*: the note `SERVER_ROLLBACK_META`, "the server went back"; while it stands, a push sends nothing. *Full resync*: `sezam pull --full-resync`. It saves the whole vault to a file and takes the server's state. *Put back*: a device gives the server the log records it lost. *Resend*: a device sends again the rows the server lost.

---

## 1. The short answer

1. **There are 51 calls in 14 files**, the same 51 in all three trees. None is in the GUI, the MCP/AI service or a script. **44 go without a trace. 7 leave something:** two become a plain question (7, 34), two keep one line in place (25, 26), three functions move, 105 lines (27, 36, 43). **9 calls are reached without any loss** (marked LIVE in section 2): 7, 9, 10, 22, 25, 26, 27, 34, 43. For 9 and 10 another command must be repaired first.
2. **The plan forgot a twelfth module:** `V/rekey_absent_accounts.py` (44 lines). It also ends whole.
3. **"It sends nothing" is not true today in four places** (section 5). With the put-back gone they become visible. About 25 new lines (e) close them. I ran the repair of the first three with patches; the fourth I only read.
4. **One deletion is dangerous if it is done alone.** If the resend goes and a restored copy still begins from 0, that copy sends audit records whose parents the server no longer has. From then on **a new device cannot finish its first sync** (run, for the admin's account; the program's own comment at `V/sync_pull.py` 415-421 says the same of every device's full resync). Resend and restored copy must change in the same commit.
5. **Nobody is locked out of his vault** on any path I tried: the vault opens, reads and takes new texts, also with the changed password, also after "connect" was clicked again (run).
6. **What a person really loses until the new start:** what he typed after the loss cannot reach the server through a full resync. It is in the saved copy, and the copy may not send. So the new text must say "wait for the new start", not "run a full resync".

Size: the twelve modules 2,885 lines (counted); in files that stay about 1,300 more (1,149 counted by line range, the rest (e)). Back come 105 moved lines and about 60 new ones (e).

### Why "no other case" can be proved once for most calls
Three facts of the program after packages s1 and s2 carry most lines of the table:

- **P1. One request, all or nothing.** A log record and the rows that belong to it (new folder key, its envelopes, the archive of the old key) are stored in one transaction (`S/routers/sync.py` 608-717, 1345).
- **P2. After X the full resync only gets past `_sync_team_log` (`V/sync_resync.py` 685) if the server's log holds everything this device's log holds.** With P1 the rows of those records are there too. So "the log names a key and the server does not have it" can then only come from a server that lies.
- **P3. The server's database is whole or it is not served** (s1). A server with half of its tables does not answer at all.

A server that lies is meant wherever a line says "liar". What it can do there is refuse or hide, which it can always do. It gains no key and no right.

---

## 2. The 51 calls, one line each

"Commit" is the number in section 7.

| # | Where (p32) | What is called | Who else gets here, without a loss | Do | Commit |
|---|---|---|---|---|---|
| 1-3 | `cli.py` 872, 873, 874 `server_reseed` | `reseed_server`, `ReseedError` (2) | Somebody who moves on purpose to an empty server. His way is now a backup restored there. | Delete the command | 2 |
| 4-6 | `cli.py` 916, 917, 919 `server_rejoin` | `rejoin_server`, `ReseedError` (2) | Nobody: it needs an account the log names and the server lacks. Rows of `users` are deleted only for an account without keys that nothing names (`S/routers/auth.py` 126-136). | Delete; the group `sezam server` is then empty and goes | 2 |
| 7 | `cli.py` 3203 `pull` | `full_resync_refusal` | **LIVE:** every full resync (device away for months, damaged row). The function first puts the log back, then asks what blocks. | Replace by `client.full_resync_blocker()` | 3 |
| 8 | `cli_team_log.py` 120 | `follow_server` | Nobody: a fork needs two records with the same number, and the server appends only to its own head. | Delete the command | 2 |
| 9-10 | `cli_team_log.py` 193, 210 `forget-pin` | `pinned_genesis`, `forget_team_log_pin` | **LIVE: a wrong anchor.** See 3.1. | Delete, but only together with the repair of `confirm-genesis` | 2 |
| 11 | `V/crud.py` 3088 (p31s 3142) `_rekey_rows` | `refuse_if_removed_is_back` | Nobody. It asks for an own archive under an own key that is *not* in the log and not in the waiting batch (`_own_successors`, `lost_rekey_record.py` 120-139). By P1 a re-key and its record land together; a dropped batch deletes its archives (`rekey_abandon.py`). | Delete the call | 6 |
| 12 | `V/key_change.py` 586 (p31s 613) `_envelopes` | `removed_and_back` | Nobody, same condition as 11. | Delete the call | 6 |
| 13-14 | `V/pending_states.py` 685, 692 | `fork_wait`, `HEAD_ADMIN_CHECK` | Nobody: reads a note only `follow_fork` writes. | Delete the state `team_log_fork_waits` | 3 |
| 15 | `V/revocation.py` 200 (p31s 201) `_grant_in_team_log` | `refuse_half_a_removal` | Only a liar who shows the first half of the pair "remove, add again". The pair is one append (P1). | Delete the call | 6 |
| 16 | `V/revocation.py` 332 (p31s 333) `queue_revoked_holders` | `unnamed` | Nobody: "had a key, and the log never named him" needs a log that lost records. | Delete that half of the union | 6 |
| 17-19 | `V/revocation.py` 417, 472, 543 (p31s 418, 473, 544) | `RemovedMemberIsBack` in three `except` | Nobody: only 11 raises it. | Delete from the `except` lists | 6 |
| 20 | `V/revocation.py` 564 (p31s 565) `finish_lost_key_rekeys` | `lost_log_keys` | Nobody: the folder's current key is neither here nor on the server; P1. (A key that *is* on the server and does not open here is another state, `key_wait.py`, and stays.) | Delete the function, its three callers, and `lost=` in `crud.rekey_after_revocation` | 6 |
| 21 | `V/revocation.py` 836 (p31s 839) `revoke_member` | `note_removed_keys` | Nobody: writes a note only 25-26 and 44 read. | Delete the call | 6 |
| 22 | `V/revocation.py` 939 (p31s 942) `_remove_unnamed` | `note_removed_keys` | **LIVE around it:** an account that is approved but not yet added to the team, or that another device removed a minute ago. The admin wants it off the server. | Delete the call; the function shrinks to `client.revoke_user(user_id)` | 6 |
| 23-24 | `V/sync_apply.py` 653, 655 (p31s 628, 630) | `note_received_behind` | Nobody: an envelope on a key the log does not name, whose folder the log does name. | Delete with the note | 6 |
| 25 | `V/sync_apply.py` 619 (p31s 594) `_apply_envelope` | `goes_with_their_rekey` | **LIVE: two devices of the admin.** The laptop granted Bob something, the desktop removed Bob; the laptop's envelope arrives after the removal. | Keep one line in place (3.2) until 3.3b; drop the half with `unnamed` | 6 |
| 26 | `V/sync_writers.py` 165 `to_removed` | `goes_with_their_rekey` | **LIVE**, same case. | Same line | 6 |
| 27 | `V/sync_collect.py` 70 (p31s 110) | `forget_superseded_own_keys` | **LIVE twice**, see 3.3. | Move the function (66 lines) unchanged into `sync_collect.py`, until 3.3b | 6 |
| 28 | `V/sync_own_keys.py` 365 (p31s 366) | `puts_back` | Nobody, same condition as 11. | Delete the call. `_seal_again_what_the_log_keys_do_not_open` itself stays until p33's third question | 6 |
| 29 | `V/sync_own_keys.py` 415 (p31s 419) `_is_back_unasked` | `removed_and_back` | Nobody. | Delete the function. `_removed_before` (417-434) stays | 6 |
| 30 | `V/sync_push.py` 202 `_requeue_lost_by_restore` | `confirmed_copies` | Nobody: runs only while `resend_lost_by_restore` is set, and only a restored copy sets it. | Delete the function | 4 |
| 31 | `V/sync_push.py` 215, same | `requeue_keys_lost_by_restore` | Nobody. | Same | 4 |
| 32 | `V/sync_push.py` 238 `_resend_audit_lost_by_restore` | `drop_lost_own_keys` | Nobody: from 30, or from the server's "history changed" while a re-key waits. | Delete; "history changed" then always goes to `_after_history_changed` (`V/sync_resync.py` 44-68), which sets the flag | 4 |
| 33 | `V/sync_push.py` 343 (p31s 354) `_push_once` | `put_back_lost_own_rekeys` | Nobody, P1. | Delete the call | 6 |
| 34 | `V/sync_resync.py` 637 `full_resync` | `full_resync_refusal` | **LIVE**, as 7. | `self.full_resync_blocker()` | 3 |
| 35 | 716 | `take_over_archived_keys` | Nobody, P2. | Delete | 5 |
| 36 | 757 | `accepted_copies` | Feeds the list "the server lost these items". | **Keep** (10 lines, move into `sync_resync.py`) until 4.3 | 5 |
| 37 | 759 | `confirmed_folders` | Nobody: feeds only 40 and 44. | Delete | 5 |
| 38 | 771 | `own_chains_lost` | Nobody, P2. | Delete | 5 |
| 39 | 858 | `keep_of_a_writer_out` | Nobody (e): the server refuses a re-key made from an older copy, so a live item on a replaced key by a removed writer means the server went back. Check it with `tests/test_r13_edit_vs_move.py` before deleting. | Delete | 5 |
| 40 | 870 | `to_send_again` | Nobody: the resend itself. | Delete | 5 |
| 41 | 909 | `note_dropped_envelopes` | One: another device withdrew a grant, was away until its delete mark was cleared, and the folder came back. The ordinary pull notes the same (`V/sync_apply.py` p31s 550-563), and L1 ends the clearing. | Delete | 5 |
| 42 | 911 | `queue_removed_holders` | Nobody, P1. | Delete | 5 |
| 43 | 978 | `resend_refused` | **LIVE: a member forged a move of my item.** Every device refuses his copy; mine keeps the last good one and must send it, or a new device never sees the item. | **Keep** (29 lines, move into `V/drop_refused.py`) with `kept_sent` until 3.4 | 5 |
| 44 | 988 | `send_again` | Nobody. | Delete | 5 |
| 45 | `V/team_log_local.py` 273 `_store_team_log` | `note_stored` | Liar only. | Delete | 3 |
| 46 | 367 `_sync_team_log` | `wait_ended` | Nobody. | Delete | 3 |
| 47 | 405, same | `follow_fork` | Nobody: a record enters this device's log only after the server took it or a pull brought it. | Delete 402-411; the refusal itself stands | 3 |
| 48 | 442 `_catch_up_team_log` | `withdrawn` | **A liar** who keeps a record he said he refused and shows it later. p33 names this as a known limit. | Pass `withdrawn=[]` until the core commit; put the limit into the technical document **in this commit** | 3 |
| 49-50 | 996, 1037 | `note_not_taken` | Same liar. | Delete | 3 |
| 51 | `V/team_migration.py` 308 `_admin_member` | `refuse_half_a_removal` | Liar only, as 15. | Delete the call | 6 |

---

## 3. The live cases, told

### 3.1 The wrong anchor (calls 9-10)
Boris has no log on his computer. He types `sezam team-log confirm-genesis` with the code from an *old* invitation, or one of another organisation. The program stores it. From now on every pull says "the log is not the one you confirmed". He types the right code: `confirm-genesis` refuses, "conflicts with this device's existing pin", and names `forget-pin` as the only way out (`cli_team_log.py` 160-166). Without `forget-pin` he is stuck: he can read and type, but he never syncs again.
**Repair, about 3 lines, same commit:** `confirm-genesis` may replace a *confirmed* anchor as long as the device holds no log rows, has no `GENESIS_META`, and the account's own key bundle names no log (`ACCOUNT_ANCHOR_META`). With any of these the refusal stays: that is the protection against a changed server.

### 3.2 Two devices and one removal (calls 25-26)
The line that stays in both places: *the member is in the log, he is not active any more, and I signed this envelope myself.* Without it the laptop calls its own envelope a forgery and shows a warning for an ordinary Tuesday.

### 3.3 Admin for a while (call 27)
- *The stuck one:* device A changes the password and names a team key it cannot open, so the server keeps the old wrapping of that key. Device B can open it and sends it wrapped anew. If the account is no admin any more, the server answers "invalid personal DEK metadata" (`S/routers/sync.py` 907-918), on **every** push. The function forgets that key once the log has moved on.
- *The short one:* somebody was admin, made a folder key, is a member with write access now, and renames the folder.

The first half of `lost_log_key.py` (`lost_log_keys`, 93 lines) has no such case and goes.

### 3.4 Live functions beside the calls, in files that stay
The deletion comes close to these. They look old; they stay.

| Function | Who needs it on an ordinary day | Until |
|---|---|---|
| `_own_unsent_grants` `V/sync_resync.py` 400-432 | A grant typed offline, then a full resync. | 3.4 |
| `_writes_to_reseal_on_retired_keys` 70-150 | An item typed just before the re-key. Only its parameter `lost` goes (lines 136, 138). | 3.3b |
| `_restore_own_dek_wraps` 501, `_own_deks_still_in_use` | They keep the vault readable after a full resync. | stays |
| own root sent again, 736-742 and 799-804 | A member whose personal folder was not sent yet. | stays |
| `_not_there` `V/key_change.py` 270-288 | Another device removed the member a minute ago (`REVOKED_ENVELOPE`). Only the branch "unknown target user" ends. | 4.1 part 4 |
| `waiting_sealed_again` `V/key_change.py` 310 | A grant not sent yet while the account's keys change elsewhere. Only its comment names the rejoin. | 3.4 |
| `_drop_access_removed_since` `V/team_log_local.py` 303-314 | Two devices, one took the right away. Only the clause "made again after a fork" goes. | 3.4 |
| `_ServerLostAudit` `V/sync_pull.py` 42, 372-422 | It *notices* a loss and sets the flag. | 4.3 |
| `bring_removed_members_folders_home` `V/team_folders_home.py` | Every removal. | stays |
| `withdrawn_holder_keys`, `leaked_grant_keys` (notes) | A grant withdrawn without a re-key. | 3.3b |

---

## 4. What else ends, though it is in none of the eleven files

### 4.1 Functions
| Place (p32) | Lines | Why it has no other case |
|---|---|---|
| `V/rekey_absent_accounts.py` whole, call `V/sync_push.py` 679-680 | 44 | The server says "unknown target user" only if no account row exists (`S/routers/sync.py` 869-878). An account that was ever in a log is never deleted (row 4-6). |
| `V/sync_push.py` 925-976 `_envelopes_for_unknown_accounts` | 52 | same |
| `V/team_log_local.py` 918-936 `_grant_waits_for_rejoin` | 19 | same |
| `V/team_log_local.py` 473-484, 486-546, 381-387 put-back | 80 | the put-back itself |
| `V/sync_push.py` 540-548, 642-652 `_put_back_log_for_push` | 20 | same; `AdminWaitsForTeamLog` is raised at once |
| `V/sync_push.py` 147-172 `_push_checked`, 174-263 | 116 | the resend; `_push_checked` becomes `_push` |
| `V/sync_resync.py` 287-328, 330-365, 367-398 | 110 | P2 |
| `V/sync_resync.py` 434-499 `_own_grants`, `_grants_the_server_lost`; `cli.py` 960-973 | 80 | P2: the list "lost grants" is always empty after X |
| `V/team_folders_home.py` `bring_team_folders_home` | 39 | only `reseed.py` calls it |
| parameter `team=` of `crud.fold_personal_tree_keys` | (e) 10 | only `reseed.py` passes it |
| `V/sync_client.py` 299-306, second try in `create_invitation` | 8 | it tries again after a put-back |
| `V/sync_apply.py` 205-218, `V/sync_pull.py` 296, 357-359, 447-448, `V/sync_common.py` 458-461 | 24 | "replaced at rejoin" |
| `S/routers/auth.py` 269-352, the half of `/api/bootstrap` that answers a reseed | 84 | no caller is left. (Found by the test inventory, `x.tests-1.md`; server's commit.) |

### 4.2 Notes in the vault that end
Twelve, all rows of `vault_meta`: `team_log_given_up`, `team_log_fork_waits`, `team_log_sent`, `team_log_withdrawn`, `team_log_forgotten_genesis`, `removed_envelopes_behind`, `resend_lost_by_restore`, `reseed_archive_ids`, `rejoined_not_resynced`, `held_back_at_rejoin`, `held_back_at_rejoin_saved_to`, `envelopes_waiting_for_rejoin`.
**Queue:** the kind `reseed` of `outbox` (`V/outbox.py` 38). **States of `sezam status`:** `team_log_fork_waits` 681-694, `server_reseed` 737-748, `envelopes_wait_for_rejoin` 850-861.
**Columns and tables: none.** I looked through all tables of `V/schema.py`; `withdrawn_envelopes` sounds like it, but serves the ordinary withdrawal.
After the first release nobody can hold one of these notes, so no code cleans them up.

### 4.3 Texts that name what is gone
`FULL_RESYNC_HINT` (`V/sync_common.py` 46-55), `ADMIN_WAITS_FOR_LOG` 225-230, `NO_LOG_*` 233-240, `AccountLostOnServer` 334-343, `LOST_LOG_HINT` (`V/team_log_state.py` 73-77), `V/pending_states.py` 258-260, 339-348, 383-385, 571-578, `V/revocation.py` 111-114, 124, `cli_team_log.py` 47, 162-166, `cli.py` 947-957, 2873-2877, `V/key_change.py` 270-276, and on the server `AFTERWARDS` (`S/restore.py` 39-45: steps 1 and 2), `S/dependencies.py` 167. Papers: `README.md`, `docs/EMERGENCY_KIT.md` 50 and 63, `TECHNICKA_DOKUMENTACIA.md`, `ZNAME_OBMEDZENIA.md`, `DESIGN_TEAM_LOG.md`.
**One text for all of them** instead of the four numbered steps, until 4.6 brings the button:
> "The server lost data (it was restored from an older backup). Nothing of yours is gone: this device keeps everything, and you can go on reading and typing. It sends nothing until your admin has made a new start. Do not delete this vault."

The full resync is named only below that, as what it is: "takes the server's older state; what is only here goes into a file".

---

## 5. What a device really does after a loss, once X is done

"Lost" has three forms, and they behave differently:

| What the server lost | How often | What the device notices |
|---|---|---|
| **rows** and the log's end | the usual restore | the flag, on the first pull or push |
| **rows only** | a quiet week in the team | the flag |
| **the log's end only** | an account was added, or a role changed, and nobody typed anything | only the log. A team change without rows gets no commit number, so the check of the last commit still fits |

### 5.1 Every path
| Path | What happens after X | Good? |
|---|---|---|
| `sezam sync` / `pull`, rows lost | Says so, sets the flag, changes nothing. All later pulls: same sentence. | yes (run) |
| `sezam push`, rows lost | Sends no item. | yes (run), **but hole 3** |
| `sezam push`, only the log lost | **Sends the typed items**, then says "not confirmed: the log went back". The next push sends again. | **no, hole 1** (run: 2 rows went out) |
| remove a member, change a role, invite, while the flag stands | **The record goes out if the log is as long as before.** Then Boris is out of the log, but his folders have no new key, because the re-key waits behind the flag. | **no, hole 2** (run) |
| grant, change of the password or keys | Refused with the reason (`V/revocation.py` 106, `V/sync_client.py` 772-792). | yes |
| full resync, rows only | Works: saved copy first, then the server's state. What was only here leaves the vault and is listed. After that the device sends normally, and new devices of two accounts join (run, 3 cases with 4 devices each). | yes |
| full resync, log lost | **Refuses, but each try leaves another copy of the vault on the disk.** | **no, hole 4** (run: 2 tries, 2 files) |
| a re-key waits here, rows lost | The push reports the loss; the full resync asks for `sezam abandon-rekey`; after that it works, and the removed member is re-keyed by the next push. | yes (run) |
| a re-key waits here, log lost | Same, but the full resync stays refused. Reads and types on. | yes (run) |
| a **new device** | Knows nothing of the loss. Has the state of the backup, reads, sends. | yes (run) |
| own keys changed after the backup, new password | Opens with the new password. Every sync asks for "the current account password" and then **refuses in any case**. | opens; hole 5 |
| own keys changed, same password | Opens. Sync says "the server refuses this account's sign-in". The text names `server rejoin`. | text only |
| only the password changed | Opens with the new one; the flag stops the sync. Whoever takes the server's older password over (the program asks for it) has a vault that opens with the older one, as today. | yes (run) |
| account newer than the backup | Sign-in refused, vault opens, types on. | text only |
| **a saved copy is restored** | Depends on what is done with `_forget_server_that_went_back`: 5.3. | **danger** |
| GUI | It has **no automatic sync, no sync button, no full resync**. "Finish Re-keys" in the Team window sends and shows the warning (`push_report`). Other buttons show the refusal. | yes (read) |
| GUI/CLI "connect" clicked again on a connected vault | A member with the same password signs in with the account of the backup: **his own keys here become the older ones**; everything still opens (run). An admin gets "you have no account on this server", and is asked for an invitation. Both are so today. | nobody locked out; see 5.4 |
| MCP / AI service | Reads the AI policy and writes its anchor with `PUT`. Must go on: it is the brake for the AI. The guard below does not touch it. | yes (read) |

### 5.2 The holes and their repair (about 25 lines (e); 1 to 3 run with patches in 3 cases, 4 and 5 only read)
1. **A refused log sets the flag.** In `_sync_team_log`: if the server's log is refused as `went_back`, `differs`, `does_not_replay`, `log_gone` or `other_genesis` *and this device holds log rows*, set the flag before raising. Not for a damaged log here or a wrong anchor: then private items go on as today. A pull that finds the log whole again clears it by itself. *Left over:* the first push of all still sends one round of plain items. It harms nothing: no key or right was lost there, or the commit would not fit. In my run: 2 rows in the first push, 0 in the second and third.
2. **A guard at two doors.** `_request` refuses `POST /api/sync` and `POST /api/team-log` while the flag stands. Ten places post there; a guard in each would be forgotten once. In my run the removal then said "NOT confirmed ... stays queued", and after the full resync the member was removed *and* re-keyed.
3. The same guard closes the third hole: `bring_home` (`V/bring_home.py` 129) and `bring_removed_members_folders_home` (172) run at the end of **every** push, also after "the server went back", and post without naming the last commit (read, `V/sync_send.py` 91-92).
4. **The full resync asks the log before it writes the copy.** Move the fetch and `_sync_team_log` before `take_snapshot` (650), or delete the new file when the log refuses. The first is simpler: up to there the vault changes only as in an ordinary pull (a longer log is taken).
5. **The sentence before the password.** `_send_lost_rotation_again` (`V/sync_client.py` 605-676) cannot succeed after X: the backup lacks the change of keys *and* its log record (P1), so its first step always meets the shorter log (run: `TeamLogMismatch`). Today the put-back saves it. Ask the log first, say the text of 4.3, never ask for a password that cannot help. The function (72 lines) then has no case left and can go; clean-desktop, list 2 no. 10, says it stays.

### 5.3 The restored copy: do not half-delete this
Today a copy that was saved during a loss forgets the flag when it is restored, begins from 0 and sends again everything the server lost, audit records included. I ran the three ways:

| Way | What the copy does | A new device afterwards |
|---|---|---|
| today | sends all again | joins |
| resend gone, still begins from 0 | sends what was unsent, plus an audit record whose parents the server lost | **cannot join:** "audit DAG record references missing parent(s)", then "the server went back", for good |
| **resend gone, the copy keeps its place and its flag** | opens, reads, takes new texts, sends nothing | joins |

**So:** delete `mark_copy_before_rollback` and `_forget_server_that_went_back` (`V/snapshots.py` 493-531) and the marking in `V/saved_copy.py` (51-54, 65-77) **in the same commit as the resend**. A copy from an ordinary full resync carries no flag and still sends its unsent work.
*What it costs:* a text typed after the loss can reach the server only by hand, until 4.3 or 4.6. It is never lost: `sezam restore` keeps the vault from before as a `pre-restore` snapshot.
*Also for the server, later (4.4):* it should refuse an audit record whose parent it does not have. Then no single device can close the door for all.

### 5.4 For the new start (4.4 to 4.6a), so that it is not forgotten
- The plan says of the admin "her own keys are untouched". For a **member** who clicked "connect" again this is not so; the newer key pair is then only in the snapshot `server-connect`.
- The new start reads the admin's vault. So the text after a loss should keep the *admin* above all from running a full resync first: it takes what is only on her device out of her vault.
- An admin whose server went back to **before the log was founded** stays without sync until 4.6a. The plan accepts this.

---

## 6. Old teams (D 10 and D 11)

### D 11, moving an old team into the log: goes in commit 7
| Goes | Stays |
|---|---|
| `V/team_migration.py`: `HiddenItem`, `MigrationResult` 38-57, `plan_lines` 86-108, `plan_team_log`, `_hidden_by_founding` 140-260, `found_team_log` 539-569 (p31s 541-571) | `same_fingerprint`, `founder_fingerprints`, `confirm_founder`, `_pull_current`, `_member_keys`, `add_member`, `_admin_member`, `unsent_work`, `hand_over_admin`, `readmit_member`, `_describe` |
| `cli_team_log.py` 278-329 `init` | `status`, `confirm-founder`, `confirm-genesis` |
| `gui/team_log_actions.py` 16-86 `start_team_log`; `gui/team_dialog.py` 145-151 (button), 794, 798-805 | `confirm_founder_dialog` 89-108 |

**Nobody needs `init` any more:** one person alone gets the log with the first invitation (`create_invitation`, `V/sync_client.py` 288-322, `_found_team_log_alone`). That function stays until F.
p44 8.1 lists `plan_team_log` and `found_team_log` under "keep". That was written before the clean start and is void.
With the forgotten anchors (commit 2) also go: `V/team_log_state.py` 73-77, 183-217, 263-276; `V/team_log_local.py` 58-61, 90-92, 101-104, 1179-1180; the lines 151-159 and 168-170 of `confirm-genesis`. The core still demands the fields: pass `forgotten=[]`, `left_earlier_log=False`, `withdrawn=[]` until the core's commit.
**Tests:** 25 test files name `found_team_log`, most only to have a team. Give them one helper first ("found alone, then invite"), in its own commit without a change of meaning.

### D 10, several people without a log: goes last, together with the server's part (E)
`V/sync_common.py` 228-240 with `NO_LOG_ADMIN_WAY_OUT` and `NO_LOG_ADMIN_WAITS`; `V/revocation.py` 21, 123-125, 699 (p31s 705); `V/pending_states.py` 370-377, 555, 777-782; `V/sync_client.py` 315-321; `V/key_change.py` 600-606 (`if team is None`: seals to whoever the row names); `V/org_recovery_server.py` 325-326, 337.
**Last,** because the random test still plays "the operator loses the log" on a server that allows it. **Keep:** "no log yet" for one person alone, in each of these places.

---

## 7. The order: eight commits, each green

Before 1: tag `before-old-recovery-goes`. X begins after 3.1b, 3.2 and L1 are joined; then run `calls.py` once more (`/tmp/claude-0/s/307991339862/scratchpad/xdesk/calls.py`). 51 is the number to find again.

| # | Commit | Goes | Must be in the same commit, else red or dangerous |
|---|---|---|---|
| 1 | **Guards and one helper.** No change of the program. | nothing | Guards that are green today: section 8, G1 to G6. The test helper for founding a team. |
| 2 | **The commands go** | `reseed.py`, `team_log_forget.py`, `follow_server`; the CLI group `server`, `follow-server`, `forget-pin`; state `server_reseed`, outbox kind, `bring_team_folders_home`, `team=` | The repair of `confirm-genesis` (3.1). The new texts (4.3), or people are sent to commands that do not exist. The kit: a test checks every command in it. |
| 3 | **The log is no longer put back** | `team_log_fork.py`, `team_log_withdrawn.py`, `log_put_back.py`, the put-back in `team_log_local.py` and `sync_push.py`, state `team_log_fork_waits` | Repairs 1, 4 and 5 (section 5.2). The known limit of row 48 into the technical document. |
| 4 | **Nothing is sent again after a loss** | the resend in `sync_push.py`, `requeue_keys_lost_by_restore`, `drop_lost_own_keys`, `confirmed_copies` | **The restored copy keeps its place (5.3).** The guard at the two doors (repair 2). Not earlier: until here the old recovery itself posts while the flag stands. |
| 5 | **The full resync only takes** | `key_resend.py`, `resync_went_back.py`, `lost_grant_keys.py`, 176 lines of `sync_resync.py`, "lost grants" in the CLI | Move `accepted_copies` and `resend_refused`. |
| 6 | **A re-key is never made again** | `lost_rekey_record.py`, `lost_log_key.py`, `unnamed_removal.py`, `finish_lost_key_rekeys` | Move `forget_superseded_own_keys`; the one line of 3.2. |
| 7 | **Accounts the server does not know, and old teams** | `rekey_absent_accounts.py`, 925-976, the notes of the rejoin; D 11 | nothing |
| 8 | **D 10** with the server's part E | section 6 | The random test no longer plays that server. |

**Why this order.** `team_log_fork` uses `team_log_withdrawn` and `unnamed_removal`; `lost_rekey_record` uses `unnamed_removal`; `reseed` uses `key_resend`. So 2 before 5, and 3 before 6. The server's routes `/restore` and `/rejoin` may stand without a caller from the desktop until the phone and the page are done.
**The plan says "the random test last". On the desktop that cannot be green:** `tests/test_sync_state_machine.py` imports these modules, and 89 of its 94 tests use something of the old set. Each commit takes the steps out that call what it deletes.
**In every commit also:** `src/sezam/authority.py` (182, 282-285, 323-327, 359-368, 376, 411-412, 469-475), `docs/AUTHORITY_MAP.md`, `docs/CORE_CALLS.json`, `docs/METRICS_RATCHET.json`, and `scripts/mutants.py`: **140 entries** point at the eleven files (fork 50, lost_rekey_record 30, resync_went_back 30, key_resend 10, reseed 8, lost_grant_keys 5, lost_log_key 4, log_put_back 2, unnamed_removal 1). Those of the moved functions move with them.
**Review most carefully:** 4 (a mistake there closes the door to all new devices) and 6 (it takes conditions out of ordinary re-keys).

---

## 8. Tests

**Counted in p41a:** 138 of 943 test files mention something of the old set; 363 of their 906 tests reach it; in 36 files every test does. File by file: `x.tests-1.md` and its second half.

**Guards.** G1 to G6 are green today and must stay green:
- G1 Rows lost: the device says so, opens without a network, keeps what was typed before and after, sends no item.
- G2 Rows lost, full resync: the saved copy opens with everything; all other devices and a **new device of each account** sync afterwards.
- G3 A new device after a loss signs in and has the state of the backup.
- G4 A waiting re-key and lost rows: `abandon-rekey`, full resync, push; the removed member is out *and* re-keyed.
- G5 Own keys changed after the backup, once with the same and once with a new password, "connect" clicked again: every text still opens.
- G6 The live cases of section 3: two devices and one removal; admin for a while; a forged move and then a full resync.

**Red today, green with the commit that repairs them:**
- R1 (3) Only the log lost: the second push sends nothing, the flag stands.
- R2 (3) Only the log lost, full resync three times: not one new file.
- R3 (3) Own keys changed after the backup: the sentence comes before any question for a password.
- R4 (4) Flag stands: removal, role, invitation and what runs at the end of a push post nothing.
- R5 (4) A copy saved during the loss is restored, pushed and pulled; then a **new device** joins. *(Green today, red in the half-done state. Keep it for good.)*
- R6 (2) A wrong anchor on a device without a log can be replaced; with a log it cannot.

**Promises that go into the list "new test owed by 4.4 to 4.6"** (from the deleted code; the tests are named in `x.tests-*`):
1. What only one device still has comes back to the server.
2. A lost grant is made again, and its key reaches the member.
3. A lost removal is made again; the removed member gets no key in between.
4. A lost re-key does not leave a folder without a key that opens.
5. An account the backup does not know gets back in without losing its vault.
6. A lost change of the password or keys: the person gets in with the one he uses today.
7. An empty server gets everything back from one device.
8. Two devices that went on separately after the loss meet again.
9. What a removed member wrote before his removal stays readable.
10. What was typed after the loss reaches the server without being typed again. *(New in this list. Today the restored copy does it; after X nothing does.)*

---

## 9. Where this differs from the plan
1. **Eleven modules are twelve**, 51 calls in 14 files instead of "about 60 in 13".
2. **"It sends nothing" needs about 25 new lines (e)** (5.2). The plan says "what it does today".
3. **Resend and restored copy are one commit** (5.3). The plan does not mention the restored copy.
4. `forget-pin` and `team-log init` go **in X**, not "until 4.6a" as clean-desktop says; the first needs the repair of 3.1.
5. `goes_with_their_rekey` does not go whole; `resend_refused` and `accepted_copies` live on.
6. `_send_lost_rotation_again` (list 2, no. 10, "stays") has no case left after X.
7. The random test cannot be last on the desktop.
8. The half of `/api/bootstrap` for a reseed is missing in the server's list.

## 10. What I did not check
- I read nothing of the phone and the page beyond their headings. If a phone still puts the log back while the desktop does not, a desktop simply finds the log whole again; I did not run it.
- Row 39 `keep_of_a_writer_out` is a guess until its two tests ran without it.
- The runs used the test server in memory, not MariaDB. Repairs 4 and 5 and the repair of `confirm-genesis` (3.1) were not run, and no existing test ran against the patches.
- p32's part E and p31s's revision are not finished; lines move.
- Only the desktop is answered here for "does anybody get locked out".
