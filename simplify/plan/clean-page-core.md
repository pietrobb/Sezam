# Clean start, part "page and shared core": what exists only for what was before the first release

Read at `wp/p31k` (r13fix, c33442f): all of `web/static` and `web/templates`, all of `core/src`, `docs/CORE_CALLS.json`; the vectors and the tests by name and by search, not line by line. Compared with p31s (e41149f), p32 (b8ed5ee), p32ph (2bc7959), p32pg (de2b241), p41a (30e00a9). Nothing was changed, no test and no build was run.

- A line number without a file is `web/static/js/app.js` at c33442f. The core's files are under `core/src/`.
- **(c)** = counted, **(e)** = estimated. `app.js` has 14,524 lines, `core/src` 10,410 with its unit tests (both c).
- **"Only now"** = no package of the plan would have removed it. **"Earlier"** = a package would, but later.

**In short.** About **710 lines** of program go: page 445 only now + 50 earlier, core 143 only now + 70 earlier. About half is counted. The large pieces: two older ways to write a password down for the key derivation, the re-key records from before S3, the warnings about an organisation without a log, items "queued by an older version", rules version 1 of the team log, everything about collected delete marks. What the packages 3.2 to 4.6 remove anyway is only named, in section "Anyway". After it 4.7 has nothing to do in the page or in the core.

Nothing in list 1 is a way back into a vault for a case that stays. Where that had to be checked it is marked **Lockout check**. Two entries (8 and 13) touch how a password opens an account: they need a reviewer of their own.

---

## List 1. Goes

### A. Page, only now — about 445 lines

| # | Where | What it is for, and why it may go | Lines |
|---|---|---|---|
| 1 | 2673–2688 `withLegacyWebBase`, its loop 2775–2777 | A queued change that an older page saved without the version it was made on. Today every way into the queue stores the base | 19 (c) |
| 2 | 8433–8444 `unfinishedOldPasswordChange`; 1852–1854 its use in the sign-in; 1808 the delete of `pending_kek_rotation:`; text `key_change.old_unfinished` (i18n 120, 533) | A password change an older page left half done (it kept a journal). Since 3.1 the change is one request and there is no journal | 19 (12 c) |
| 3 | 7300–7384 (five functions, `webRekeyJournalRecordId` … `adoptLegacyWebRekeyJournals`), call 4385; the prefix `pending_rekey:` in 7395 ff. (`setAsideRecordsOfOldKek`) and 7445–7459 (`listSetAsideRecords`) | "Before S3 the re-key waited in a record of its own." **Overlap:** 3.3c counts a part of it in its 116 lines "journal with its older forms" | 99 (85 c) |
| 4 | 4381–4383 | Deletes the record `sent_writes:` from before S3 | 3 (c) |
| 5 | 6511–6514 `syncCheckpointAAD`, first line of `syncCheckpointKey` 6522, `stored.sealed` 6560–6561, the checkpoint branch and the parameter `checkpoint` of `setAsideRecordsOfOldKek` 7394 (and 1783, 4371) | A sync position sealed under the password's key. Today it is sealed under the device key (`device-v2`). The name `device-v2` stays, it is the format's number | 8 (e) |
| 6 | 10534–10539 `OLDER CHECKPOINT`, `older` in 3734–3740, text `sync.older_checkpoint_confirm` (i18n 281, 694) | A sync position with a state hash of an older formula (`state_v` not 3). `state_v: 3` itself stays written (4168) and a number that is not 3 is refused | 12 (6 c) |
| 7 | `openDB` 6454–6473 | Database version 3 exists only to repair a database that an older iOS check had made without stores. Becomes version 1 with both stores | 5 (e) |
| 8 | 6367–6372 `passwordForms`; 1483–1532 `openLoginKeypairAnyForm` (one plain call of `openLoginKeypair` instead); options `derivedKey`, `localOnly` of `openLoginKeypair` 1356 ff.; option `exact` of `deriveKEK` 6374–6377; the loops at 487–491, 1350–1382, 2899–2901, 7523–7525, 8015–8017, 8452–8454 | "An account created before normalization derived from the password exactly as typed." Every new password is written in its NFC form on every client (`canonicalPassword`), at the start, at an invitation, at a change and at a recovery. See **8** below | 75 (56 c) |
| 9 | 6349–6357 fall-back to `argon2_web_params`; default values in `normalizeKdfParams`; `argon2_params` sent to `/recover` "for an account stored without params" (1406, 1443, 1636) | Accounts without stored KDF settings. `/api/meta` always sends `argon2_params` for a name. `argon2_web_params` stays for **new** accounts (1936, 2134, 14442). Goes together with the server's part (clean-server C) | 9 (e) |
| 10 | 8466–8491 version 1 in `orgRecoveryKeys`, the loop `[2, 1]` 8498 in `fetchOrgRecoveryBlob` | Version 1 of the organisation's recovery blob used the recovery secret itself as key; version 2 derives two keys. The number 2 stays in the labels. Desktop: `key_rotation.py` 37–90, `crud.py` 2606–2608, `org_recovery_server.py` 265 | 16 (e) |
| 11 | 11650–11693 `renderWebNoTeamLog`, call 4238, `state.noTeamLog` 2558; texts `team.no_log_admin`, `team.no_log_held` (i18n 14, 15, 427, 428) | "An organisation an older server made has members and no team log." An invitation needs a log, so this cannot arise. **3.1b gave the same function a second job** (p31s 11689–11727: it names the people whose public key takes no folder key): after 3.1b only `others`, `held`, `sharedWithMe` and the two texts go (about 25 lines), the banner stays | 51 (44 c) |
| 12 | 7065–7069 `oversizedQueuedObjects`; its uses in `retryAllWebDirtyObjects` 6902–6910, 7026, 7046–7050; in the banner 7074, 7100–7103, 7141–7155; the delete without fields 13526–13533; texts `sync.queued_too_large`, `queued_object_too_large`, `drop_too_large`, `drop_too_large_confirm` (i18n 250, 259, 264, 265, 663, 672, 677, 678) | Items queued "by an older version" above the size limit. Every way into the queue checks the size first (`assertSyncObjectFits` 9039, called 9188, 9602, 9928). **One way does not:** the import of a file with unsent changes; it ends in 4.3. Put the check there, or remove this with 4.3. `sync.object_too_large` and `sync.unit_too_large` stay | 53 (e) |
| 13 | Second form of the bare key pair: 96 bytes (secret 64 + 32) beside 64 (seed 32 + 32). 587–598, 785–803, the lists `[64, 96]` 555, default `[96]` 644; core `account.rs` `legacy96` | See **13** below | 22 + 3 core (e) |
| 14 | `argon2-worker.js` `HARD_FLOOR`, `Math.max`, default values | Raises settings silently. The core's rule is "refused, never raised": a raised setting gives a key that opens nothing. `normalizeKdfParams` has already refused | 9 (e) |
| 15 | The fall-back `signature_user_id \|\| owner_id` and `signer \|\| owner_id`, 22 places: 3465, 3528, 4435, 4546, 5252, 8186, 9698, 9724, 9794, 9799, 10585, 11661, 11742, 12168, 12251, 12269, 12847, 12904, 12995, 13001, 13010, 13035 | Rows without a signer. The server always writes one (`sync.py` 1203, 1259); the column becomes NOT NULL (clean-server D). It makes "who signed" one question with one answer. `owner_id` stays. Not urgent: 4.2 rewrites a good part of these lines | 0, only shorter |
| 16 | Defaults for fields every reply has: `data.max_commit_seq ?? sinceSeq` 3420, `data.key_epoch ?? …` 3424, `threshold \|\| 3` 14218, `parsed.ops/sent === undefined` 6643–6644, defaults of the ledger 11804–11812 | Replies and records from before the field | 6 (e) |
| 17 | Texts `common.add`, `common.error` (i18n 50, 59, 463, 472) | Used nowhere; the other 409 keys are used (checked by script) | 4 (c) |
| 18 | `teamlog.js`: `FORMAT_VERSION`, `ZERO_HASH`, `canonical` (only its export), `newKeyMessage`, `stateToJson`, `isTeamFolder`, `keyGeneration`, `tombstoneRefusal`, `moveRefusal`, `readmitted`, `forkRefusal`, `forkAbandoned` | Not old, only unused: the page calls none, some tests do | 25 (e) |
| 19 | `auth_salt` sent at 1976, 2171, 8267 with the variable that makes it; `commit_seq_range` in the audit list 13854, 13871–13873 | The server stores the first and nobody reads it; the second is always empty (clean-server D and H). Same commit as the server | 10 (e) |

Only the comment changes, the check stays (it refuses forged content, whatever its text says): "legacy plaintext DEK", "the web's format before C6", "legacy null-AAD", `authResp.username || username` 1758–1760 (follows the decision on `renamed_from` in clean-server, list 3).

**8. Password forms. Lockout check.**
- *Stays:* `canonicalPassword`. One person types the same "á" as one character on Windows and as two on a Mac; both must open the vault.
- *Goes:* the second and third try "as typed" and "decomposed". They also cost: a wrong password is derived up to three times today.
- *One corner to close first:* the core's table is Unicode 16 or later (`core/Cargo.lock`: `unicode-normalization` 0.1.26). A character that this table does not know yet may be written differently by a later table. A password with such a character, set today, would then open nothing, and only the try "as typed" would save the user. So either refuse a **new** password with a character the table does not know, or keep the crate's table fixed and let the vectors `password_forms.json` prove it at each update. The second costs no code. **Do not remove the forms without one of the two.** It is point 1 of list 3.
- *Same change elsewhere:* desktop `crypto/kdf.py` 121–147, `aead.py` 315–319, `keys.py` 233, `crud.py` 168–192, 647–672, 2415–2419, `sync_client.py` 639; phone `password_forms.dart`, `auth_service.dart` 2751, 2948–2981, `crypto_service.dart` 688. All programs in one step, or an account opens on one and not on the other.

**13. Two forms of the bare key pair. Lockout check.** This is not only old: the page **writes** the 96-byte form today, at an invitation 1959–1967, at the start 2156–2161, at a password change 8246–8250 and in the key file 704. First let the page write 64 like the desktop (`keys.py` `serialize_private`), then remove the reading of 96 in all programs (desktop `aead.py` 337–368, phone `crypto_service.dart` 715–790, `auth_service.dart` 300–316). In the other order a new account opens nowhere. If point 2 of list 3 is decided for one form of the bundle, this disappears with it and needs no step of its own.

**Tests that lose their subject**

| # | Tests |
|---|---|
| 1 | `test_review13_web_queue.py:159`; helper lists in `test_review_web.py:78, 134` |
| 2 | one half of a parameter in `test_page_printed_shares.py` 200–208; single lines in `test_page_password_change.py:94`, `test_account_anchor_bundle.py:1105`, `test_r13_web_key_store_own_password_change.py:80, 125, 199` |
| 3 | `test_web_outbox_rekey_op_s3.py:76`; three tests of `test_web_old_kek_records.py` use such a record as their example and need another; parts of `test_web_set_aside_records_272.py`; a helper in `test_review14_forget_pin_login_web.py` |
| 6 | whole `test_r13_web_older_checkpoint.py` (40 lines, 3); mentions in `test_r11_p2_6c_state_hash_type_target.py`, `test_r17_n1_web_state_hash.py`, `test_sync_state_machine.py` |
| 8 | about 8 of 12 in `test_password_nfc_review_m8.py` (330 lines); `test_password_forms_shamir_vectors.py` only "canonical"; phone `password_nfc_m8_test.dart`, `password_forms_vectors_test.dart`; one row of `test_core_differential.py`. Keep: NFC and NFD typing open the same account |
| 9 | `test_legacy_account_kdf_review_n2.py` (243 lines, 6), with the server |
| 10 | `test_r16_org_recovery_key_separation.py:126`, and `:178` for version 1 |
| 11 | none names the banner |
| 12 | `test_web_queued_too_large_r5s2.py` (97 lines, 3; p32pg changed it); nine other files only list the function as a helper |

### B. Core, only now — about 143 lines

**B1. Rules version 1 of the team log — about 95 lines (c/e mixed).** Logs written before the rules of R15 are still read by their own rules and judged a second time by today's.
- `teamlog/mod.rs` 33–37 `RULES_VERSIONS` (one number instead of a list), `teamlog/canonical.rs` 52 and 188 (`RECOVERY_TYPES` with `v < 2`), `teamlog/replay.rs` 112, 465–466, 493–496, 513, 563–599 `rejudge`, `teamlog/rules.rs` 203–230 `todays_rules_refusal` (28, c), `teamlog/ops.rs` 53–58, 292–297, 414–417.
- Callers that go with it: `server/app/team_log.py` 237, 282–289, 296–318; `src/sezam/teamlog.py` 30–31, 265, 382–385.
- **Stays:** `v` in each record, `State.rules`, the refusal of a number the program does not know, `rules_downgrade`. A program one release behind lives on them after the first release.
- Vectors: 8 of the 127 scenarios of `team_log.json` (`rules_1_rotation_swaps_its_own_keys`, `rules_1_readds_retired_keys`, `rules_1_rotates_back`, `rules_1_log_continues_under_rules_2`, `rules_2_after_rules_1_keeps_retired_keys`, `org_recovery_under_rules_1`, `org_recovery_wrap_under_rules_1`; `rules_downgrade` must be made with a made-up number instead of removed); generator `tests/team_log_vectors.py` 81–93, 559 ff.; one body in `signed_messages.json`.
- Tests: the parameter `rules` in `test_r15_rotation_cycle.py` 95–129, parts of `test_inv2_restore_within_append.py`, `test_sync_state_machine.py:6231`, `test_core_differential.py` 468–469, `mobile/test/r17_n9_remake_kept_test.dart:59`.

**B2. `kdf.rs` — about 37 lines (e).**
- `STORED_MAX_MEMORY` 50 and the flag `stored` in 65, 70, 89–90, 156–181: settings above the 256 MiB limit, stored before there was a limit (25). Users: server `schemas.py` 168–181; phone `auth_service.dart` 150–170; `account.rs` for the pre-anchor states (use the account's limit there). 
- `password_forms` 13–33: only the canonical form is left (12), see 8. Vectors `password_forms.json` (26 cases) lose the list `forms`; `kdf.json` loses the 2,268 of its 4,550 cases that have `stored: true` (c); `core/tests/kdf_vectors.rs`.

**B3. `keyring.rs` 15–16, 84–86, 92–107 — about 8 (e).** An archived key without a certificate is skipped, and the authorisation by the old key may be missing. The only two places that write `user_key_archives` (`sync.py` 1489, `identity_archives.py` 70) store all signatures, and `schemas.py` 310–312 demands them. An incomplete one is then refused as damaged, not skipped. Vectors `key_ring.json`: 5 of 31 cases ("without its old key's authorization", "an empty authorization", three "legacy archive"). The file goes with 4.5b/4.6b: if those come soon, leave it.

**B4. `account.rs` `legacy96` — 3**, with entry 13.

`json.rs`, `messages.rs`, `reseal.rs`, `trust.rs`, `follow.rs`: nothing else that is only old. `core/build_web.py`: nothing old.

### C. Collected delete marks — earlier: right with 4.1 part 1 instead of 4.7

p41a ended the clean-up, but was told to keep the ledger, the floor and the answer 410 until 4.7. No database ever had a collected mark, so nothing has to be kept. "Gone" is not a rollback, and no server will say it.

**Page, about 50 (e):** 3339–3355 and 3358 (410), `full_resync=true` in 3349, 3365, 3401, parameter `gone` of `webPullGate` 3299, `gcFloor` 3646–3652 and 3718, parameter `gcFloorSeq` 2623–2653, `liveSyncObjects` 10507–10517 (its comment belongs to another function), `live_state_hash` 4169, 4200, 6567–6568, 10544–10550, the comment 10521–10530, the floor in `syncPositionAfter` 10564–10574, `collected_object` 9343.

**Core, about 70 and about 60 of unit tests (e):** `pull.rs` 138–160 `collected`, `Held.commit_seq`; `gate.rs` `ReplyHead.gone`, `Gate::FromZero`, `live_state_hash` twice, `gc_floor_seq` in `next_cursor` and `Candidate`, `gc_explains`; `json.rs` 63, 101. `next_cursor` becomes "the higher of the two". Vectors `rollback_gate.json` (17), `next_cursor.json` (9): the cases with `gone` or a floor.

**Lockout check.** The server may still be asked with `full_resync` and `since=0` by the desktop and the phone (a new device, a restored server): that word stays on the server until 4.6. In the page it only follows a 410; on the later pages of a first pull (3401) it is sent too, with `since=0`, where the server does nothing different with it (`sync.py` 1745, 1752: only the 410 looks at it). A reply without `gc_floor_seq` is read as 0 today, so server and page need no fixed order.

**Tests:** `test_web_gc_checkpoint_r5v4` (111 lines), `test_r12_410_pull_learns_the_server` (55), `test_r12_n1_from_zero_omits` (138), `test_r12_n1_phone_from_zero_omits` (51), `mobile/test/r12_phone_from_zero_omits_test.dart` (76), `test_r12_cursor_never_past_the_head` (49), `test_tombstone_after_gc_sm21` (71), `test_same_version_after_gc_sm20` (68), `test_r13_i19_held_delete_the_server_collected` (180), `test_r13_phone_edit_of_a_collected_item` (200), `test_key_change_past_gc_floor_sm40` (105), `test_review8_phone_snapshot_below_gc_floor` (41), what is left of `test_tombstone_gc_orphans_r5k1`; the parameter `collected` in `test_inv3_replay_over_tombstone` (**the test itself stays**: a delete may not be undone by an old copy). `clean-server.md` F has the rest and the mutants. Each "from zero" test must first be read for a restored server: that half stays until 4.6a.

### D. Anyway — removed by a package, do not touch now

- **3.2 D:** `rebasedOnWebServerCopy`, `rebaseWebConflictsOverUnchangedContent`, `renumberedAboveBase`, `resealQueuedUnderSuccessors`, `webSendsRefusedAgain`.
- **3.3c:** `buildWebRekeyBatch` 4939–5386, `finishWebRevocation`, `pushWebRekeyBatch`, `prepareWebRekeyJournal`, `sendItemsAfterTheirKeys`, `loadWebWriteGrants`, `legacyKept`, the journal; core `rekey_archive.rs` in part.
- **4.2:** core `authority.rs` (most), `folder_key.rs`, `revive.rs`, part of `rules.rs` and `server.rs`; the page's personal tree, strays, revive, 256 tries.
- **4.3:** file with unsent changes 2834–3065, takeover 3068–3182; core `reapply.rs`, `not_served`.
- **4.5b/4.6a/4.6b:** vouchers, key ring; `fork.rs`, `fork_follow.rs`, `resolve.rs`, `rotated.rs`, most of `local.rs`, the page's fork, forget-pin and log-restore code, `sealToRotatedMembers` 4386–4490; reseed and rejoin.

---

## List 2. Looks old, must stay

| Where | Why it looks old | The case it serves |
|---|---|---|
| `stale_kek:` records: `setAsideRecordsOfOldKek` 7394 (dirty state and key store), `listSetAsideRecords`, `openSetAsideWebChanges` | "records of an old password" | The password was changed on **another device** while this page had unsent changes. The previous password opens them. Losing them is losing work |
| `kdf_states`: `rememberWebKdfState` 523, `webKdfStateOf` 540; `offerWebKeysOfOldKek`, `rewrapWebKeysOfOldKek`, `forgetWebKeysOfOldKek` | the same | the same, for the keys kept in this browser |
| Set-aside record without its salt: 7515–7520 `unrecoverable`, text `sync.set_aside_unrecoverable` | the text says "an older version set it aside" | **Today's page can still make one:** after a recovery by the organisation `state.kdf = null` (14427), and `sealWebDirtyState` 6768 then stores `kdf: null`. Correct the text, or better fill `state.kdf` there; only then can this go. Its test `test_changes_set_aside_without_kdf_data_are_reported_not_guessed` stays |
| `webKekIsCurrent`, `mergeWebDirtyState`, `endSessionForKeyEpochChange` | compare with "another version" | two tabs of today's page; keys replaced on another device |
| `pull.rs` `decide` (number **and** hash), `lost_by_server` | "old copy" | a restored server hands a number out again. Until 4.6a |
| `pull.rs` in p32, p32ph, p32pg 21–31: `parent_ref`, `is_deleted` of the base are optional, "a client that names neither gets the answers from before" | the words | the page holds no rows after a reload, so the copy a change was made from can be unknown. Reword; it can be asked again in 4.8 |
| `gate.rs` `HeadBehind`, `Reissued`, `RollbackPending`, `Recheck` | written for old checkpoints | the restored server |
| `trust.rs`, the Team trust dialog 316–343 of `index.html`, `handleConfirmTeamFounder` | "accounts without an anchor" | the first day, a new device, a sign-in with the key file |
| `former_admins`, `former_writers`, `superseded_envelope_valid`, `signedByALogRetiredKey` 11702 ff. | old signatures | a device behind; a handed-over account; a changed key |
| key vouchers, `keyring.rs` | old identity keys | one's own key change, until 4.5b |
| `webLoneAccountWithoutLog` 5922 | "without a log" | the first account before its first invitation: the normal beginning. See list 3, point 2 |
| `reverifySession`, `local_damaged` | "repair" | the browser's storage was damaged or half deleted |
| Refusals of an item with two envelopes, of plain text, of an empty hash | "legacy" in the comment | a server that lies |
| `sw.js` 90–100 (deletes older caches), `?v=` in the addresses of scripts | older versions | the next release after the first |
| `checkiOSIndexedDB` 13622–13641 | older iOS | Safari deletes a page's storage after a week |
| Names with numbers: `sezam-team-log-v1`, `-dirty-v1`, `-checkpoint-v2`, `team-ledger-v2`, `device-v2`, `state_v: 3`, `SEZAMK02` | "v2 means there was a v1" | the format's number after the first release. Renaming gains nothing and touches vectors on three platforms |
| `normalizeKdfParams` refusals | limits "for older settings" | a server that lies must not make the browser derive with weak or huge settings |
| HTTP 426 with its text | "update the page" | a tab left open over an upgrade |
| `localStorage` `sezam-language`, `sezam-tree-panel-width` | - | today's settings |

---

## List 3. Doubtful: what decides

1. **Password forms (entry 8).** Decide: fixed Unicode table proved by vectors (no code), or a new password with an unknown character is refused. Without one of them, keep the try "as typed". Recommended: the fixed table, and remove.
2. **The four forms of the account's key bundle.** Core `account.rs`: `legacy64`, `legacy96`, `SZACCT01`, `SZACCT02` with the pre-anchor states, about 130 of 220 lines; page 437–552, 8202–8227, 10893–10905, about 100 of 143 (the helpers of `kdf_states`, 56, serve list 2); texts `team.publish_*` (18 lines); the desktop command `publish-anchor`. They look old but are **written today**: an account made before its log is founded has no first record to name. *Decides:* is the log founded together with the first account? 4.6b makes the first installation a start, and a start has a log. If the first installation gets its log at once, every bundle names the first record from its birth, one form is left, and about 230 more lines go here. A vault that never had a server needs the same form with that field empty. Vectors `account_bundle.json`; tests `test_account_anchor_bundle.py`, `test_pre_anchor_cross_client.py`, `test_r15_web_recovery_kdf_bound.py`, `core/tests/account_bundle_vectors.rs`. **Best decided before the first release: afterwards the forms stay for good.**
3. **The first account made in the page** (`handleBootstrap` 2079 ff., 159 lines, c; the screen in `index.html` 65–100; 8 lines of texts; about 200 together). 4.6b says a start is made only on the desktop. Decide whether that holds for the very first account too. An administrator without a desktop could then not begin.
4. **The low limits in `kdf.rs`** (`local`, `RECORDED_*` 53–55). No program makes a vault below 64 MiB (`crypto/kdf.py` 173 stops there); 37 test files do, to be fast. Decide: a switch only for tests, or keep the limits.
5. **`key_store.rs`, source `import`.** The phone uses it for `unsent_team_keys` (`vault_service.dart` 707), the desktop as its "else" value (`key_store.py` 510). Decide after 3.2, when the phone's old list is gone.
6. **`org_recovery_rewrap_message`** (`messages.rs` 90) and the server's `recovery.py` 73–91: one caller on the desktop, one on the server. If the server's route `POST /api/org-recovery/store` goes (clean-server D), check whether `/api/sync` still needs this second message.
7. **`authority.rs`: the branch for an entry whose payload is one single envelope** (`sealing_dek_id`). Goes mostly with 4.2. Whoever does 4.2 decides whether a forged entry of that form is refused elsewhere.
8. **256 tries for a delete mark sealed under another number** (`trashedNode`, `reviveFoldersOfUnsentWork` 10247–10314). Today's programs still make such marks when they send above a conflict. 4.1 seals each mark under its own number; after that, none exists only if no mark from before 4.1 has to be read, which the clean start gives. Then **two** tries, or one. Decide in 4.1/4.2, not now.
9. **The rules number of the first release.** Keep 2 until 4.4 and take the next one there, or begin again at 1. Recommended: keep 2 now and touch the number once, in 4.4; starting again would remake every vector with signatures twice.
10. **`docs/CORE_CALLS.json`, list `removed`** (4 reasons for past removals). Can be emptied at the first release if `test_core_ratchet.py` allows an empty list.

---

## What a builder no longer has to carry, if this goes first

| Package | No longer needed |
|---|---|
| **3.2** (in work) | Section 8 "the old form (b896ea5)" of `p32.design.md`, points 1–4. In p32pg already built and to be taken out: `tests/test_web_record_of_b896ea5.py` (97 lines), `tests/fixtures/web_record_b896ea5.json` (110 KB) and `make_web_record_b896ea5.py`; the two lines with `asked` near 7454; `withLegacyWebBase` 2677–2690 and 2813. Phone: the step that takes `unsent_team_keys` into the kept keys |
| **3.3** | Section 7 of `p33.design.md`: `old_change_unfinished`, its 4.7 table, the five old vaults made with 273534d (test 16), stop line 12's old queued removal; in the page the older journal forms and `legacyKept` |
| **4.1** | Section 8 of `p41.design.md` (five duties for 4.7), the stop line "keep `collected_objects`, `gc_floor_seq`, 410", tests with "a database that was cleared" (`tests/legacy_gc.py`); in 4.1b the case "no KDF settings" and `auth_salt` |
| **4.2** | Section 8.3 of `p42.design.md`, table `write_acl` kept for the way back, format step 4 to 5, rows without encryption that page and phone still read, duties 1–6 for 4.7 |
| **4.3** | Section 13 of `p43.design.md`: readers for the phone's `sezam_unsent_*.json` and the page's file; the row "410" of the answer table; tests 3 and 4 |
| **4.4** | `RULES_VERSIONS` as a list, `record_version(state, kind)`, `data_schema` by version, "rules 1 and 2 stay readable for good", tests 1 and 15, "names no log has signed yet". `start` and `name` go into the one rules version. What stays: the number in the record and the header with the program's number, answered by 426 |
| **4.5b, 4.6** | the banner about a missing log; archived keys without a certificate |
| **4.7** | in page and core: nothing. What is left of 4.7 is the rule for later releases |

## Order

1. **Core in one commit**: B1, B2, C and B4 together. Every change of the core means a new build of `vendor/sezam-sync-core.js` (`core/build_web.py`, needs Docker), new vectors on all platforms and new counts in `CORE_CALLS.json`. After p41a is joined (it adds `number.rs`) and after p32's change of `pull.rs`. **The core refuses an input field it does not know** (`deny_unknown_fields`), and `against_held` demands `gc_floor_seq`: whoever removes `gone`, `gc_floor_seq`, `live_state_hash`, `stored` or `forms` must change the calls of desktop, page, phone and server in the same commit, or every sync fails.
2. **Page after 3.1b and 3.2 D are joined.** p32pg changes about 1,820 lines of `app.js`; entries 1, 3, 11 and 12 lie in the same functions. Or give 1 and `asked` to the builder of 3.2 now and 3 to the builder of 3.3c. Positions there: p32pg `withLegacyWebBase` 2682/2813, `adoptLegacyWebRekeyJournals` 7258, `oversizedQueuedObjects` 7004, `renderWebNoTeamLog` 11630.
3. **Entry 8, all programs in one commit**, after point 1 of list 3. **Entry 13** only after point 2 is decided.
4. Entries 9 and 19 in the same commit as the server's part.
5. **Point 2 of list 3 deserves the user's or the coordinator's decision soon:** it is the largest gain left here and cannot be taken after the first release.

**An older vault met by the new program.** After this the page meets nothing older: its storage belongs to one address, and no such address was ever used. A log with an unknown rules number or a bundle of an unknown form is refused with one sentence and nothing is changed; both refusals exist today.

**Not checked.** The vectors and tests were counted by name and case, not run. The estimated numbers can be off by about a fifth.
