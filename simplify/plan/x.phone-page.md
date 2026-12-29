# Package X, the phone and the page: what goes, what stays, in which order

Read on 29 December in the trees **page** = `wp/p32pg` (1dd09b8, `web/static/js/app.js` has 14,547 lines), **phone** = `wp/p32ph` (6bb0114), and `wp/p31s` where it changed the same function. All paths below are inside these trees; a bare number after a page function is a line of `app.js`. "(e)" marks an estimate. Nothing in the trees was changed.

Four short probe programs were run in `p32pg` (they are in `/tmp/claude-0/s/307991339862/scratchpad/xpp/test_probe_*.py`). What they showed is marked **[run]**. Everything about the phone is **read, not run**.

Words: *log* = the signed list of team changes. *Pin* = the newest place in the log this device has seen. *Went back* = the server has less than the device saw. *Fork* = both have a record at the same place, and they differ. *Re-key* = a folder gets a new key after a removal. *Put back* = a device gives the server the log records it lost.

---

## 1. Short answer

1. **It can be done, and it is bigger than the plan thought.** Page about 1,190 lines (plan: 680), phone about 2,050 to 2,100 (plan: 450). Both (e); the whole functions were counted, the parts inside other functions were estimated.
2. **Almost every call is loss only.** Seven places are not, and must not be cut with the rest (section 2).
3. **The page does not yet "send nothing" after a loss.** An open tab still sends each saved text to the restored server, even after the user said "no". **[run]** X needs one small addition for that (section 5.3).
4. **After X, an old browser whose log is ahead of the server shows only the personal tree** once the user answers "yes". The shared folders come back there only with the new start. A new browser shows all of them at once. **[run]**
5. **The phone keeps everything readable and typed offline, but its "Full resync" leads nowhere** when the log went back. Its sentence has to change.
6. Nothing in X loses a typed text by itself. Two texts on the screen would become false and send people after commands that no longer exist (section 6.2).

| | lines that go | mutants on the deleted lines |
|---|---|---|
| Page | ~1,190 (e): app.js ~950, teamlog.js ~155, html ~40, i18n 48 | 67 of 552 in app.js, all 29 in teamlog.js |
| Phone | ~2,050-2,100 (e) | 54 (47 of them in `team_log_client.dart`) |

| Tests | go whole | lose a part |
|---|---|---|
| `mobile/test` | 13 files, 1,683 lines, 32 tests | 13 files |
| `tests/*.py`, page and phone | 15 files, 1,848 lines, 37 tests | 18 files |
| `tests/*.py`, shared with the desktop | 6 files, 1,349 lines, 48 tests | see the other parts |

---

## 2. The seven places that look like recovery and are not

Whoever deletes should read this list first.

| # | Where | Who gets there without a loss | What to do |
|---|---|---|---|
| L1 | Page `rekeyWebOverLostKeys` 11578, called on every pull at 4378 | Another device of an admin put a removal or a lowering into the log and died before it gave the folder a new key (`team.stale`, "I12"). The same function finishes it. | Delete only its branches `over` and `lostRekeys`. Keep the `team.stale` branch until 3.3c, under a new name. Without it, a team that uses only the page could never write in that folder again. |
| L2 | Page `buildWebRekeyBatch` 5066-5083, the "unnamed" branch (add + remove in one request) | **Any member approved on the page.** `handleApproveUser` 4884 only sends `PATCH /approve`; no log record is made until a desktop shares a folder with him. Removing him sends `member.add` and `member.remove`. **[run]** | See 3.4. Simple deletion works for the server, but opens one hole. |
| L3 | Phone `AccountLostOnServerException` (`sync_service.dart` 793) | A member an admin **removed** while his phone held an older copy of the log. The server refuses the sign-in and the phone's log still names him (`namedByTeamLog` 824). | Keep the recognition and the sentence. Delete only the password question and the rejoin. |
| L4 | Page and phone: the log's keys used when a member's keys cannot be fetched (page `webLogMemberSigningPks` 3288, phone `logMemberSigningKeys` 395) | An ordinary network error or a 5xx answer for one member. Written for the time after a reseed, but it also saves this pull. | Keep. Change the comment. |
| L5 | Phone `_fullResync` 2137-2222: the account's own root folder is put back | A server that lost only items, not log records; also the resync a user starts himself. Without a root the phone can write nothing. | Keep until 4.3, although the plan says "full resync sends nothing again". It is one row, or two with its key. |
| L6 | Page `kept_copies` in the note `team_ledger:<user>` | The check that a server does not contradict itself. And **4.5 is built on it** (`p44.design.md`, 5.5). | Keep. All other fields of that note go. |
| L7 | Page `webHeldOfWritersOut` 9979, called at 4384 | A write that a member sent in the second in which he was removed. | Keep until 3.3c. Only the clause "unless the server lacks one of the folder's keys" goes. |

One way out has a case without a loss, and it goes all the same. See 3.3, "a damaged invitation".

---

## 3. The page: every call

"None" means: no case other than a loss, and the condition is named. "A lying server" is not listed as an extra case where the answer stays "refused": that is what the page shall do.

### 3.1 The log itself

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| `syncWebTeamLog` 11236 | `webTeamLogPutBack` 11311 | None. Reached only when the head of the server is behind the pin and the page holds its own copy. A log on the server never gets shorter without a loss. | Delete |
| `syncWebTeamLog` 11237 | `restoreWebTeamLog` 11989 (sends to `/api/team-log/restore`) | None, same condition | Delete |
| `syncWebTeamLog` 11271 | `followWebTeamLogFork` 11343 | None. Reached only when the core answered with a cause in `TL.forkFollows` (another record at a place the page saw). Two honest devices cannot make this: the server takes one record per place, under a lock. | Delete |
| `followWebTeamLogFork` 11373-11433 | `webHeldTeamKeys` 11337, `webSettledThere` 11439, `webForkFollowServer` 11459, `remakeWebLostTeamChanges` 11491, `noteWebLostRekeys` 11543 | None: only called from the row above | Delete |
| `webTeamLogPutBack` 11324 | `webHeldTeamKeys` | None | Delete |
| `remakeWebLostTeamChanges` 11503 | `webRekeysTheServerLost` 11561 | None | Delete here |
| `rekeyWebOverLostKeys` 11600 | `webRekeysTheServerLost` | None. `named` is filled only from `lostRekeys`. | Delete with that branch (L1) |
| `remakeWebLostTeamChanges` 11538, and loading the ledger | `renderWebTeamChangesSetAside` 11782 | None: only a fork sets changes aside on the page | Delete |
| `buildWebRekeyBatch`/`pushWebRekeyBatch` 5504, 5529, and `deliverWebKeyRequest` 8106 | `sendWebTeamRecords` 11944, with `noteWebTeamRecordsSent` and `...Taken` | The **call** is live: it wraps every team change. The **notes** (`sent`, then `withdrawn`) serve only a later fork. | Replace by the inner request |
| `syncWebTeamLog` 11228 | `webKeptTeamLog` 11291 | Live (L6) | Keep |

What is left of `syncWebTeamLog` 11215-11283: ask the core for a plan; the answer is "refuse", "nothing new" or "fetch the rest". About 35 lines (e) fewer.

### 3.2 Keys the server lost

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| pull 4378 | `rekeyWebOverLostKeys` 11578 | **Yes, L1** | Keep one branch until 3.3c |
| `rekeyWebOverLostKeys` 11629, branch `over` | `webLostKeyRekey` 11642 | None. The branch needs a folder key named by the log whose row the server lacks. The log record and the key row go up in one request and are stored in one transaction, so one never exists alone. | Delete |
| `sealToRotatedMembers` 4552-4553 | `webLostSuccessors` 4978, `webRemovedAndBack` 5016 | The function is live, these lines are not: they need an archive that names a key the log does not know, that is, a re-key whose log record is gone. | Delete the three lines |
| `webGrantsWithoutKey` 4626, 4630 | `webLostSuccessors`, `webKeysPassedOver` 4651 | As above. The function itself is live until 3.3c. | Delete the two pieces, and the "I15" half of `webArchiveOf` at 4649 |
| `buildWebRekeyBatch` 5156-5159 | `webLostSuccessors`, `webRemovedAndBack`; stops with `admin.rekey_removed_is_back` | None, same condition | Delete with the text |
| `webLostKeysReplaced` 9595 (calls at 9620, 9621) | the same two | None | Delete |
| `resealContext` 9636 (p31s: 9504) | `webLostKeysReplaced` | None. Afterwards the function uses only `provenDekSuccessors()`, which is live. | Delete the part |
| `buildWebRekeyBatch` ~5186-5203 | copies the server lost, sealed again (`isLostCopy`, `lostRefused`) | None | Delete |
| `buildWebRekeyBatch` ~5400-5475 | keys "behind", and the audit record `rekey` with `revoked_user` | None on the page: only the desktop's `lost_rekey_record` reads it. | Delete **in the same step as the desktop reader**, not before |
| `pushWebRekeyBatch` 5518 | `webAccountsTheServerLacks` 5489 | None. `GET /api/users/{id}/keys` answers 404 only when the row is missing; a removed account keeps its row. | Delete |
| pull, Step 1c ~3997-4060 | a key taken from this account's own archive ("R19 #523") | None. It needs a re-key whose log record was lost. | Delete the block. **Keep the helpers** `openArchive`, `isKey`, `oneKeyFromArchives`: the next step (1d) uses them |
| pull 4384 | `sendItemsAfterTheirKeys(webHeldOfWritersOut)` | Yes, L7 | Keep until 3.3c |

### 3.3 "Forget the pinned log" and "follow the server's log"

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| sign-in 1804 | `forgetTeamLogPinAtLogin` 1869, then `forgetWebTeamLogPinLocked` 10838 | **One: a damaged invitation** (below) | Delete, one sentence |
| Team trust, button: `handleForgetTeamPin` 10920 | `forgetWebTeamLogPinLocked` | Same one | Delete |
| Team trust, button: `handleFollowServerTeamLog` 11079 | `followWebServerTeamLogLocked` 11046 | None: offered only where a fork was found | Delete |
| `forgetWebTeamLogPinLocked` 10860, `followWebServerTeamLogLocked` 11061 | `webTeamLogRefusal` 10822 | None | Delete |
| invitation retry 4870 | `webTeamLogRefusal` | A second look at the log when the first look was refused. Live only as a message. | Delete the retry, keep the message |
| pull 4442, `keepTeamAnchor` 10791, confirm founder 10721 | `loadForgottenTeamGenesis` 10742, `save...` 10756 | None: only "forget" writes the note | Delete; the argument to the core becomes an empty list, then goes |
| 10847, 6026, 11698 | `webPinnedTeamGenesis` 10815 | **6026 is live** (first account founds the log, until package F) | Keep until F |

**A damaged invitation [run].** The invitation link carries the name of the log (`#g=...`). The page (1915, 1982) and the phone (`auth_service.dart` 2455-2591) store it without a check. I registered an account with one wrong character in it: registration succeeds, the admin approves, and from then on **every** browser of that account opens the personal tree and refuses the team, for good. Today "forget" could end that. After X the way out is: the admin removes the account and invites it again. The refusal has to say so in one sentence: "If you have only just joined, the invitation was damaged: ask your admin to remove this account and invite you again." A better cure is a check at registration that the log on the server has that name, but that is not part of X.

### 3.4 A member the log does not name (L2)

What happens today on the page, with a member approved but never given a folder **[run]**:

```
log before: genesis            server says: active
remove on the page: POST /api/team-log 200, DELETE /api/users/... 200
log after:  genesis, member.add, member.remove     server says: revoked
```

The plan says that this pair is not built any more. I tried the simple way, only `DELETE`:

```
DELETE alone:       log: genesis                server says: revoked      -> works
a late member.add:  log: genesis, member.add    server says: ACTIVE       -> he is back
```

The late `member.add` is a desktop that shared a folder with him, could not reach the server, and sends its queue later. With the pair, the log shows him removed, and that queued change is set aside (`tests/test_review10_team_queue.py:207`). Without the pair he comes back with a folder.

Choose one, together with the desktop part:

- **(a) Keep the pair until 3.4**, when no team change waits in a queue any more. Nothing new to build; about 40 lines (e) stay. **I recommend this one.**
- (b) The server refuses `member.add` for an account that is revoked and was never named. One condition, but then an admin cannot let such a person in again except by a new invitation.

### 3.5 Organisation without a log (W 11)

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| pull 4344 (p31s: 4238, more arguments) | `renderWebNoTeamLog` 11685 | Its texts `team.no_log_admin` and `team.no_log_held`: none. Inviting and approving both demand a log (`server/app/routers/users.py` 65 and 422), so two accounts without a log arise only by a loss. **But p31s gave the same banner a second, live job**: a member's public key that cannot be used (`team.unusable_key`). | Delete `others`, `held`, `sharedWithMe` and the two texts (~25 lines); the banner stays, under another name |
| pull 4344, core call `team_log_none_held` 11137 | "this browser left a log" | None after "forget" is gone | Delete |

The server's answer `team_log_required` stays. It also means "this account is in the team, remove it with a log record" (`users.py` 500), so its text must not only say "start a team log".

### 3.6 Not deleted here: the page's loss state

`webPullGate` 3363, `confirmWebServerTakeover` 3132, `setAsideWebCopiesForServerState` 3176, `lostByServer` 3193, `saveWebServerTakeover` 3203, the import of the saved file, `pinBeforeTakeover`, `serverTakeover`: all stay until 4.3. They are what says "the server went back" and what puts unsent texts into a file.

### 3.7 `teamlog.js` and `index.html`

`teamlog.js` 194-336 and 345-362: `readmitted`, `restorePartEnd`, `changeKey`, `forkRefusal`, `forkAbandoned`, `forkFollows`, `forkSplit`, `forkTake`, `forkRemovals`, `withoutHalfReadmits`, `passedRotations`, `resolveChange` go. `removalKeys` 348 stays as long as the pair of 3.4 stays. `rotatedSeals` 340 stays.
`index.html`: `login-team-forget` 45, `team-forget` 345-361, `team-follow-server` 362-376.

---

## 4. The phone: every call

`TLC` = `services/team_log_client.dart`, `TL` = `services/team_log.dart`, `SY` = `services/sync_service.dart`, `VA` = `services/vault_service.dart`, `AU` = `services/auth_service.dart`, `DB` = `services/database_service.dart`.

### 4.1 The log itself

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| `syncTeamLog` TLC 704 | `_restoreTeamLog` 592 | None: the head of the server is behind the pin | Delete |
| `syncTeamLog` TLC 773 | `_followFork` 1043 (with comment 193 lines) | None: only for a cause in `forkFollows` | Delete |
| `_followFork` 1083, 1099, 1120, 1129 | `teamLogPassedRotations`, `teamLogForkRemovals`, `teamLogWithoutHalfReadmits`, `teamLogFollowServerPlan` | None | Delete |
| `_syncTeamLog` SY 3431 | `_teamLogRemake` 3446 (makes the lost changes again) | None: used by `_followFork` alone | Delete |
| `_teamLogRemake` 3498, 3506 | `_withdrawTeamRecords` 3566, `_unwithdrawTeamRecords` 3573; also `_teamLogWithdrawn` 3548, `_teamLogGivenUp` 3557 | None | Delete |
| Settings 98 | `teamLogFollowServer` SY 3622 | None: only where a fork was refused | Delete |
| Dialog `team_follow_server_dialog.dart` 41 | `followServerTeamLog` SY 3683, reached from Settings 310 | None | Delete with the whole dialog (107 lines) |
| Settings 89, 183 | `teamChangesSetAside` SY 3539 | None | Delete with its tile |
| Settings 95 | `teamLogRefusal` SY 3586 | The question "is the log refused" is live, but the only use of the answer is the two offers | Delete; `_teamLogRefusalTile` 112 shows the reason without an offer |

`nextBody` and `signRecord` (TL 282, 273) lose their last caller in the program, but three live tests build logs with them (`phone_unsent_edit`, `team_log_client`, `team_log_vectors`). Move them to `mobile/test/support`, do not just delete them.

### 4.2 Forget the pinned log

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| Settings 323, dialog `team_forget_pin_dialog.dart` 37, 42 | `pinnedTeamGenesis` SY 3792, `forgetTeamLogPin` 3858 | The damaged invitation (3.3) | Delete, same sentence |
| `forgetTeamLogPin` 3863, 3891, 3902, 3920, 3921 | `passwordOpensVault` 353, `_teamLogRefusal`, `forgetConfirmedTeamGenesis` TLC 297, `leaveTeamLog` DB 1440 | None: only "forget" uses them | Delete |
| TLC 233, 423; AU 2460, 2812; SY 3392 | `readForgottenTeamGenesis` TLC 256 | None: only "forget" writes the note | Delete; the argument becomes empty |
| `_pull` SY 2317, `_fullResync` 2188 | setting `forgotten_log_resync` | None: "forget" writes it | Delete |
| `TeamLogMismatch` TLC 468-472 | `offersForget`, `lostTeamLogHint` | None | Delete; the refusal ends after its reason |
| AU 1845, 2356 | `teamLogSignInRefusal` TLC 480 | Live: a server that hides its log at the first sign-in | Keep, new text (6.2) |

### 4.3 Rejoin

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| sign-in SY 792-793 | throws `AccountLostOnServerException` | **Yes, L3** | Keep, new text |
| `vault_screen.dart` 228, 232 | `rejoinServer` AU 3862 | A removed member lands here too, and the server's log refuses him. So nothing is lost for him without it. | Delete, show the sentence instead |
| `rejoinServer` 3900 | `rejoin` SY 841, with `rejoinMessage`, `UsernameTakenException` | None | Delete |
| `vault_screen.dart` 230 | `_askNewUsername` 375 | None | Delete |
| `rejoinServer` 3881-3939 | `outboxOperation`, `putOutboxOperation`, `dropOutboxOperation` DB 1369-1407 | None: nobody else uses them (checked over all of `lib`) | Delete |

This is the last caller of `/api/auth/rejoin` outside the desktop. The page never calls it.

### 4.4 Keys and notices

| Caller | Calls | Case other than a loss | Do |
|---|---|---|---|
| VA 670 | `_openThroughOwnArchive` 695 (87 lines) | None: the phone's twin of the page's Step 1c | Delete |
| VA 1109 | `_noTeamLogNotice` 1033, shown by Settings 124 | None: several accounts without a log (3.5) | Delete |
| VA ~1375 | the branch `team_log_none_held` | None after "forget" is gone | Delete |
| SY ~2992 | `teamLogUnknownKey` TLC 1418 and `_keyNowKnown` | None: record and key row come in one transaction | Delete. The neighbour `teamLogNoWriteAccess` is live |
| push | `_resealOwnSent` VA ~4105 | Live | Keep until 4.2b |
| Settings | full resync, `reapplyUnsentChanges`, `lostByServerRows` | Live | Keep until 4.3 |

---

## 5. After a loss, once X is done

Four losses to tell apart. **A**: the server lost only items; the log is the same. **B**: the server lost the newest log records too. **C**: the server is older than the log itself (`log_gone`). **D**: the server is older than this person's account.

### 5.1 The page

"yes" and "no" are the two answers to "The server holds older data than this browser last saw", which also asks for the password.

| | Open tab, "no" | Open tab, "yes" | Old browser, signing in again |
|---|---|---|---|
| Says it | yes **[run]** | yes | yes, asks before anything opens **[run]** |
| Reads | everything, as before **[run]** | A: everything the server has. B and C: **only the personal tree** **[run, B]** | "no": **the vault does not open** **[run]**. "yes": as the column before |
| Types on | yes; the text goes into the queue | personal tree yes. Shared folder: refused with "TEAM LOG MISMATCH ... went back" **[run]** | as "yes" |
| Sends nothing | **No. The save went to the server (200)** **[run]** | personal items are sent, which is right | "no": nothing |
| Unsent texts | in the queue | in a downloaded file `sezam_dirty_*.json`, which Settings can take back | the same |
| Offline | the page never opens offline, before or after X: it asks the server for the salt | | |

- **D:** the page cannot sign in, and has no way to come back before X either. The admin invites the person again. The new start (4.5b) cures this.
- **B, today:** the page or a desktop puts the records back and all is well after one sync. That is what X takes away. Between X and 4.4 an old browser stays at "only the personal tree". This is acceptable only because nothing is released in between.
- "yes" in case B makes things worse for the reader: before it he sees the shared folders, after it he does not. **[run]** The text of the question must say so.

### 5.2 The phone (read, not run)

| | A | B, C | D |
|---|---|---|---|
| Says it | yes: the prompt for a full resync | yes: the refusal of the log | yes: "the server refuses this account's sign-in" |
| Unlocks offline | yes | yes | yes |
| Reads | everything it has | everything it has, shared folders too | everything it has |
| Types on | yes | yes, into the queue | yes, into the queue |
| Sends nothing | right: each push carries the last commit it knows (SY 1244), and the server answers 409 `history_changed` | right, same | right, it is not signed in |
| "Full resync" | works; saves a file first | **fails**: the pull judges the log before it replaces anything (`_pull` calls `_syncTeamLog`). Nothing is lost, but every tap writes another file `sezam_unsent_*.json` | not reachable |

So the phone is the safest of the three programs after a loss: everything readable, nothing sent. Two sentences have to change (6.2).

### 5.3 The one addition X needs: the page sends nothing

`postWebObjects` 9325 sends the queue without saying what the page has seen. The server can already check it: `POST /api/sync` compares `check_seq` and `check_token` (`server/app/routers/sync.py` 602) and answers 409. The desktop and the phone send both; on the page only the re-key batch does (5514).

**Do:** add the two fields from `state.syncCheckpoint` in `postWebObjects`, in the plain request and in the several-objects request, and let the 409 `history_changed` leave the text in the queue. The pull that ends each round then asks the question. About 10 lines (e). No flag is needed, and it also covers the first save before any pull has noticed the loss. The first test to write (red today) is `test_probe_loss.py`, the line "SAVE after the no".

### 5.4 A new browser or phone on the restored server

Yes, it signs in. It has no pin, and keys, salt and log come from the same backup. It has the state of the backup, with the password of that day.
- Page, personal: **[run]**. Page, shared folder, log went back, admin and member: both read the shared item at once **[run]**.
- Phone: read only. If the account's keys were made after the backup they are not on the server, and this is case D.

One trap: the person learns "a new browser works" and clears the data of the old one. If texts wait there, they are gone. Today only the question for an older checkpoint (`sync.older_checkpoint_confirm`) warns "Do not clear the site data". Put the same sentence into `sync.rollback_confirm`.

---

## 6. Notes, texts and records that end

### 6.1 Stored notes

| Program | Ends | Stays |
|---|---|---|
| Page | `team_ledger:<user>`: the fields `sent`, `withdrawn`, `set_aside`, `given_up`, `lost_rekeys`; `forgotten_team_genesis:<user>`; in memory `loginTeamLogLost` | `team_ledger:<user>` with `kept_copies` (L6); `confirmed_team_genesis`; the checkpoint; `pinBeforeTakeover` until 4.3; in memory `keysMadeOverLost` under a new name, with L1 |
| Phone, settings | `team_log_set_aside`, `team_log_withdrawn`, `team_log_given_up`, `forgotten_log_resync` | `server_rollback_head`, `full_resync_ran`, the note of copies kept through a resync: until 4.3 |
| Phone, other | outbox kind `rejoin`; secure storage `sezam_forgotten_team_genesis:<uid>` | the pin and the confirmed name of the log |

With `withdrawn` gone, a damaged `team_ledger` no longer hides anything important. It can then simply mean "no kept copy" instead of refusing the team (`local_damaged`). Recommended, one test turned round; not required for X.

Record kinds: no kind of log record ends. The audit record `rekey` with `revoked_user` ends (page ~5422-5475). A new key's archive id no longer carries the tag of a removal (`removalArchiveId`, 5159). Both only in step with the desktop.

### 6.2 Texts

**End, in both languages** (24 keys, 48 lines of `i18n.js`): `team.follow_server_` title, help, fingerprint, button, mismatch, not_offered (6). `team.forget_` password, wrong_password, title, help, genesis, button, confirm, none, typed, unsent, not_lost, cancelled, discard_unsent, login_help (14). `team.no_log_admin`, `team.no_log_held` (2). `admin.rekey_removed_is_back`, `sync.team_changes_set_aside` (2).

**Change, because they would be false:**

| Text | Says today | Should say |
|---|---|---|
| `sync.rollback_confirm` (sk 285, en 703) | "the admin restores the team log with `sezam server reseed`, the others join again with `sezam server rejoin`" | Drop both commands. Add: "If the team's log went back too, this browser then shows only your personal folder until the team starts anew. Do not clear the site data: texts not yet sent would be lost." |
| `sync.pending.waits_for_team_log` (256, 674) | "until a device puts it back. Retry then." | "until the team starts anew. The changes stay here." |
| `sync.import_unsent_help` (279, 697) | "when it left a team log, ran a full resync ..." | drop "left a team log" |
| `teamLogMismatch` in app.js 11118 | offers "Forget the pinned team log" | the reason alone, plus the sentence on the damaged invitation for the causes `confirmed_genesis` and `anchor_conflict` |
| Phone `teamLogSignInRefusal` TLC 480 | "wait until an admin runs `sezam pull`"; `publish-anchor` | "the server does not serve the log your account names. Ask your admin." |
| Phone `AccountLostOnServerException` SY 4519 | "rejoin it with your password" | first "if you were removed, nothing syncs any more, export your own items", then "if the server was restored, your admin has to invite you again" |
| Phone, full resync after a refused log | offers a resync that cannot work | "The server's team log went back. Everything stays readable on this phone and nothing is sent." |

The phone's texts exist only in the code, mostly in Slovak without accents. Also gone: the tiles "Nasledovať denník servera", "Zabudnúť pripnutý tímový denník", "Odložené tímové zmeny", and the notice about an organisation without a log.

---

## 7. Calls into the core that end

| Core call | Page | Phone | After X still used by |
|---|---|---|---|
| `team_log_fork`, `_fork_follows`, `_fork_split`, `_fork_take`, `team_log_abandoned`, `team_log_readmitted`, `team_log_restore_part_end` | ends | ends | nobody, once the desktop is done |
| `team_log_change_key`, question `resolve_change` | ends | ends | the desktop's queue, until 3.4 |
| `team_log_none_held` | ends (11137) | ends | nobody |
| `reseed_message` with `rejoin: true` | never used | ends | nobody, once the desktop is done |
| `team_log_mismatch_causes` | stays: it checks the name of a cause; its value "may be forgotten" ends | ends | page |
| `team_log_sig_message`, `team_log_new_key_message` | stay | probably end (e): their last callers are the two test helpers of 4.1 | desktop, page |

Arguments that end: `forgotten`, `left_earlier_log`, `withdrawn` (it has a default, so it can be left out at once), `given_up`. The core refuses fields it does not know. So first every program stops sending them, then the core drops them. Never the other way round.

Files to rebuild or adjust: `web/static/js/vendor/sezam-sync-core.js`, `docs/CORE_CALLS.json`, `docs/METRICS_RATCHET.json` (its exceptions name `openArchive` in app.js and `_openThroughOwnArchive` in `vault_service.dart`), `scripts/mutants.py`, `docs/AUTHORITY_MAP.md`, `src/sezam/authority.py`, `server/app/unsigned_fields.py` (names phone functions), `tests/model/RULES.md`, `docs/ZNAME_OBMEDZENIA.md`, `docs/DESIGN_TEAM_LOG.md`, `docs/CORE_UNIFICATION.md`, `docs/SYNC_SINGLE_SOURCE.md`.

---

## 8. Tests

Lists: **OWED** = the promise goes on the list "new test owed by 4.4 to 4.6". **ENDS** = the promise ends with the function. **SET-UP** = the promise is live, the test needs another way to reach it.

### 8.1 `mobile/test`: 13 files go whole (1,683 lines, 32 tests)

| File (`..._test.dart`) | Promise | Fate |
|---|---|---|
| `phone_rejoin_after_restore` | a member who has only a phone comes back to a server older than his account | **OWED 4.5b** |
| `review11_phone_rejoin_name_taken` | the same, when somebody took his name meanwhile | **OWED 4.5b** |
| `r13_phone_follow_server`, `r13_phone_fork_way_out_named` | a phone that saw a hand-over the server lost has a way out, and is told it | **OWED 4.4** |
| `r16_fork_following` | lost changes come back only as their author meant them | **OWED 4.4** (the new start must not take a change nobody meant) |
| `review13_phone_forget_pin` | a phone can leave a log that is lost for good | **OWED 4.5** |
| `team_log_forget_acts_vectors` | forget works only where the log is lost; a lying server never makes a phone leave its log | first half ENDS; second half stays in `team_log_mismatch_vectors` |
| `r17_l_restore_parts`, `r17_n9_remake_kept`, `team_log_fork_follow_vectors`, `team_log_passed_rotations_vectors` | details of putting back and of making again | ENDS |
| `r17_l_settings_judge_no_write` | opening Settings writes nothing to the log | ENDS (Settings no longer asks) |
| `r11_team_log_required` | an organisation without a log is told what to do | ENDS |

**Parts that go or change (13 files):** `team_log_client` (the tests at 388 and 444 go; 376 "forked is refused" and 422 "shorter, missing, other name is refused" stay and are the guard). `r13_phone_first_sign_in_lost_log` (SET-UP: "a sign-in that ends without the account leaves the trust as it was" is live; let the server hide its log). `inv7_phone_way_out` (steps with "forget" go; damaged copy and confirm founder stay). `inv7_trust_records`, `inv7_unlock_never_blocked`, `inv7_fault_injection_phone`, `team_log_copy_lost_vectors`, `team_log_mismatch_vectors` (only the offer and the forgotten note go). `phone_identity_rotation_offline` (one variant). `signed_messages_vectors`, `core_differential`, `r11_old_vault_refused`, `phone_device` (the rejoin rows).

**Stay until 4.3:** the full resync and rollback tests (`phone_commit_token_rollback`, `phone_full_resync_*`, `phone_lowered_key_epoch`, `phone_resync_*`, `r11_full_resync_password`, `r11_phone_rollback_one_reply`, `r11_phone_gc_410`, `unsent_changes_m4`, the four `r13_phone_key_store*`). One of them fails with X: **`r11_phone_export_keys`** sets up case B. Its promise, "the file a full resync saves still opens after the next sync and a password change", is live: SET-UP with case A.

### 8.2 Python tests about the page or the phone

**Go whole: 15 files, 1,848 lines, 37 tests**

| File (`tests/test_...py`) | Promise | Fate |
|---|---|---|
| `review10_rejoin_phone` | as `phone_rejoin_after_restore` | **OWED 4.5b** |
| `r13_phone_follow_server_after_restore`, `r13_web_follow_server_after_restore`, `r13_web_follow_server_only_for_lost_changes` | a device that is ahead of the restored server has a way out, but not when the server merely contradicts itself | **OWED 4.4**; "not when it contradicts itself" is a guard now |
| `review13_forget_pin_web`, `review14_forget_pin_login_web`, `review13_phone_forget_pin` | a log lost for good can be left, also from the sign-in screen | **OWED 4.5** |
| `r15_web_forget_with_queue`, `r17_l_web_forget_keeps_personal` | leaving a log loses no unsent text and no personal item | **OWED 4.5**: the most important of this list |
| `r18_l9_web_invite_after_lost_log` | after leaving, inviting works again | **OWED 4.4** |
| `r13_restore_phone_next_key`, `r13_web_after_reseed_stale_folder`, `r13_d15_sa_web_lost_rekey`, `r13_int9_web_lost_rekey_refused_apart` | who was removed does not keep a key after the loss | **OWED 4.4**: "a new start gives new keys, so nobody removed before it reads what comes after" |
| `r17_l_phone_settings_judge` | as `r17_l_settings_judge_no_write` | ENDS |

**Shared with the desktop part (6 files, 1,349 lines, 48 tests):** `r16_fork_following`, `r13_passed_rotations_rule`, `r17_l_restore_parts`, `team_log_fork_follow_vectors`, `inv8_forget_acts_only_on_lost`, `r13_fork_given_up_follow_server`. They go when the last program is done.

**`review9_team_log_restore_web`** (99 lines): four tests about putting back go; the test at 62, "a fork or another name is never built on", stays as a refusal. **`r17_r9s_forget_web`**: the first test goes, the second (57) belongs to package F.

**Parts:**

| File | Goes | Stays |
|---|---|---|
| `r13_restore_page` | most (13 tests today) | 160 "a refused copy excuses no contradiction", now; 129, 136, 376 until 4.3 |
| `team_log_web_pull` | 160, 185, 205, 220, 238 | all others; 127 "a shorter log is refused" becomes the guard |
| `r13_grant_key_rules` | 106, 120, 145, 195, 213 | 69, 83, 154, 161 until 3.3c |
| `r13_web_refused_write_named` | 65, 206, 224 (text waits until the log is back: **OWED 4.4**, "the waiting text goes out after the new start") | 77, 110, 136, 175 |
| `web_phantom_refused` | 94 (its set-up is a pinned program and a lost log; covered by guard G2 below) | 128 |
| `r13_phone_own_writes_rekey` | 114, 155, 259 | 108, 198, 235 |
| `r13_phone_unsent_delete_rekey` | 199 | the rest |
| `r13_phone_sign_in_waits_for_the_log` | 113, 132 (**OWED 4.5**) and the machine's rules 208-255 | 166, SET-UP |
| `r13_phone_sign_in_waits_for_a_rotation` | the waits that end when a desktop puts the log back (**OWED 4.5b**) | the refused sign-in leaves nothing (182), SET-UP |
| `r13_i18_member_the_backup_does_not_know` | 171 (phone rejoins: **OWED 4.5b**) | 199 "removed and invited again" is now the only way: keep it |
| `inv7_forget_offer` | 120, 165, 191 | 201 "every client names the same cause", 170 without the offer |
| `inv7_web_unlock_never_blocked` | the way out by "forget"; `server_went_back` no longer posts to `/restore` | everything else: this is the guard for "opens" |
| `inv7_trust_records_web`, `r11_p1_9_team_log_required`, `r11_p2_4_...`, `r11_p2_6_web_head_from_reply` | the case of the forgotten note; 75 and 81; the use of `webTeamLogRefusal` | the rest, through another entry |

**Only the lists of function names change** (they cut functions out of app.js by name): `team_log_web_rekey`, `r15_admin_from_log`, `review6_web_rekey_names_withdrawn`, `review8_web_rekey_h4`, `review_web`, `r13_i12_...`, `r13_i13_...`, `core_differential`, `core_ratchet`. `tests/web_tab.py` loses the commands `forget_pin` 254, `follow_server` 263 and the field `noTeamLog` 421.

**Stay untouched until 4.3:** `web_checkpoint_while_refused`, `web_delta_after_restore_ci44293105454`, `web_full_pull_rollback_sm75`, `web_restore_after_key_change_sm89`, `web_rollback_accept_sm71`. `web_sender` 661 stays too: there the server went back only past something the page had not read yet, so the page sees no loss.
**All other `test_web_*`, `test_page_*`, `test_phone_*` files are untouched.**

Vectors: `team_log_fork`, `_fork_follow`, `_passed_rotations`, `_restore_parts` end. `team_log_mismatch`, `_copy_lost`, `_anchor_pin`, `_local_refusal`, `signed_messages` shrink.

---

## 9. Order of deletion

Each step is one commit, green alone.

**Before the first:** 3.1b (`p31s`), 3.2 page and phone, and L1 are joined. p31s changed `renderWebNoTeamLog` and `resealContext`; whoever deletes first gets conflicts.

| # | Commit | Contents | Why it is green |
|---|---|---|---|
| 0 | Guards | G1 page, G2 page, G3 phone, G4 new device (below) | G1, G3, G4 describe what stays. G2 is red until step 1: commit it with step 1 |
| 1 | Page: sends nothing, new sentences | 5.3 and the page rows of 6.2 | adds, deletes nothing |
| 2 | Page: "follow the server's log", fork following, put back, set-aside banner, ledger fields | 3.1, with html, texts, tests, `web_tab.follow_server` | the only entrance is `syncWebTeamLog` |
| 3 | Page: "forget", both entrances, the note `forgotten_team_genesis` | 3.3 | after step 2 nobody reads the pins but this |
| 4 | Page: keys the server lost | 3.2, without the audit record and the archive tag | after step 2 nothing fills `lostRekeys` |
| 5 | Page: organisation without a log, rest of `teamlog.js` | 3.5, 3.7 | last callers fell in 2 to 4 |
| 6 | Phone: fork, put back, making again, follow the server, both tiles and the dialog | 4.1; `nextBody`, `signRecord` to test support | entrance is `syncTeamLog` |
| 7 | Phone: "forget" | 4.2 | |
| 8 | Phone: rejoin | 4.3, keep the recognition and its new sentence | |
| 9 | Phone: notice without a log, own archive | 4.4 | |
| 10 | Page with the desktop: audit record `rekey`, archive tag, and the pair of 3.4 if (a) is not chosen | | the desktop's reader falls in the same commit |
| 11 | Core, the route `/restore`, the route `/rejoin`, vectors, rebuilt web core, `CORE_CALLS`, ratchet, mutants, documents | section 7 | nobody calls them: needs the desktop part finished |

Pages 2 to 5 and phones 6 to 9 do not touch each other and can be built side by side. The numbers in `METRICS_RATCHET.json` and the mutants belong in the commit that deletes their lines, not in the last one.

**Guards**

- **G1 page, server goes back to last week, with and without fewer log records.** Says it. "no": the tab keeps showing everything. "yes": the personal tree opens and the file holds each unsent text. Never a request to `/restore`.
- **G2 page, sends nothing.** After the loss a saved text in an open tab makes no change on the server, before and after a "no", and is still there after a reload.
- **G3 phone, the same loss.** Unlocks offline, reads the shared folder, takes a new text, the server is unchanged; a failed full resync loses nothing.
- **G4 new browser, new phone.** Sign in with the password of the backup and show the state of the backup, shared folders too.

The guard "opens offline" cannot be asked of the page.

---

## 10. Open points and risks

1. **Decision, 3.4:** keep the pair "add and remove" until 3.4 (recommended), or let the server refuse. The plan says "not built any more" without this case.
2. **Between X and 4.4 an old browser in case B has no way back to its shared folders.** Do not release in between. If a rehearsal of 4.4 slips, this is the first thing users would meet.
3. **The phone part was read, not run.** The most important claim to try first: "Full resync" fails in case B and loses nothing (G3).
4. **The hint "use a new browser" is dangerous advice** as long as texts wait in the old one. No text may give it.
5. **After X the removed member and the member the server forgot see the same phone screen.** The phone cannot tell them apart. The sentence must cover both.
6. **The page's estimate of ~950 lines** contains about 300 (e) inside functions that stay. That is where mistakes will happen, above all in `buildWebRekeyBatch` (3.3c deletes it whole). If 3.3c comes soon after X, leave its loss parts for 3.3c and save the work.
