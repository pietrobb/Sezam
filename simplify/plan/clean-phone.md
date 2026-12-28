# Clean start: the phone

28 December 2026. Read: `wp/p31k` (c33442f), all of `mobile/lib` (24,000 lines) and the tests of the phone. **All line numbers are of that tree.** `S/` = `mobile/lib/services/`, `UI/` = `mobile/lib/screens/`, `MT/` = `mobile/test/`. Looked into as well: `wp/p32ph` (3.2 phone, half built), `p31s`, `p32pg`, `p41a`. `p32ph` rewrites most of `vault_service`, `sync_service` and `database_service`, so in that tree search by name, not by line.
"Counted" = the lines were counted in the file. "Est." = judged by reading. No test was run. Read by search only, not line by line: the drawing parts of `entry_detail_screen`, `vault_screen` (from 1000), `unlock_screen` (from 430), `server_connect_screen` (from 470), the small widgets, `hook/build.dart`. The search found nothing old there.

**The fact:** nothing from before the first release ever has to be read, repaired or answered.

**Result.** List 1: **902 lines counted in `mobile/lib`, about 150 more est.**, and about 1,150 lines of tests (est.), 407 more in `p32ph`. 202 of the 902 wait for 4.1 part 1. The biggest finds no package names: names the server once changed, second forms of a password, vaults set aside without a note, old forms of items and folders. And 4.1's list "stays until 4.7" (the answer 410) can go at once on the phone.

**The danger.** "Old" and "before the log" are not the same. One person alone has no team log until the first invitation, **also in a new vault**. Every rule for "no log yet" stays (list 2, no. 1 and 2).

---

## List 1. Goes

### 1.1 A second way to turn the password into a key - 109 counted, ~40 est. more. Only now
- **What:** before every program brought the password to one spelling (NFC), "á" could be one sign or two. So an existing password is tried in up to three spellings. `S/auth_service.dart` `_deriveExisting` 2737-2789, `_recoverWithForms` 2935-2982; `S/password_forms.dart` `passwordForms` 18-25. Est.: the `opens:` answers at the callers 458, 782, 1107, 1371, 2993, 3477, 3815; the parameter `exact` in `S/crypto_service.dart` 96-137; the loop at 688.
- **Why it may go:** desktop, page and phone all make new keys from the one spelling. **`canonicalPassword` stays**, else a password typed on another keyboard no longer opens the vault.
- **After:** one `deriveKEK`, one `_sync.recover`. On the way: `deriveKEK` silently raises too small settings (104-118) and so makes *another* key; `deriveBackupKEK` does not. One function that changes nothing is enough (~18 est.); too small values are refused before, in `accountKdfParams`.
- **Depends on it:** the core's `password_forms` (then only `canonical`) and the same loops of desktop and page. The phone can go first.
- **Tests:** `MT/password_nfc_m8_test` (96): only the first test stays. `password_forms_vectors_test` (31) and one line of `core_differential_test` (76) check only `canonical`.

### 1.2 The server changed account names once - 105 counted, ~30 est. more. Only now
- **What:** an old server had names with spaces at the ends and cleaned them (`server/app/database.py:545`, column `renamed_from`). The phone therefore learns "your name is another one now", tries it with its key, stores it, or tries two names. `S/sync_service.dart` 324-327, 766-773, 785-804, 909-971 (`_logsInAs`, `_rotatedAccountName`, `accountNameFor`). `S/auth_service.dart`: the loop over names in `adoptPasswordChangedElsewhere` 3222-3292 becomes one try; `accountNameFor(x)` becomes `x` at 714, 1266, 1742, 1940, 2314, 2645, 3897.
- **Why it may go:** that clean-up is the only place where a name ever changes, and new names are cleaned before they are stored. The server compares names exactly, so capitals are no second case.
- **Stays:** `normalizeUsername`, and the 409 "Identity key rotated" itself (another device changed the keys; list 2).
- **Depends on it:** in one commit with the server (`trim_stored_usernames`, `_login_renamed_account`) and the desktop (`rotated_username`, `_logs_in_as`). If the phone goes first, nothing breaks. p41 section 7 keeps "the rotated name"; it need not.
- **Tests:** `inv3_account_name_test` (87), `r17_l_rotated_name_test` (61), `tests/test_r17_l_phone_rotated_name.py` (10).

### 1.3 Vaults set aside by a version without a note - 211 counted. Only now
- **What:** joining an account first puts the phone's own vault aside. The first version wrote no note about it; if it was killed, the files stayed. Settings lists them, tests whether they open, saves or deletes them. `S/auth_service.dart` `keptAsideVaults`, `keptAsideOpensHere`, `deleteKeptAsideVault` 2082-2172, class 3958-3967; `UI/settings_screen.dart` 44, 66, 85, 596-689, 1044-1056.
- **Why it may go:** today the note is written first. Files without one can only mean that the phone's key storage was emptied.
- **Must stay (13 lines):** `_keepAsideDb` 2068-2080, which renames such files. **Never delete them, never write over them.** Only the comment changes.
- **Tests:** `kept_aside_opens_n4_test` (104) and the second test of `join_aside_kept_test` (28). Its first and third test stay.

### 1.4 Old forms of items and folders - 80 counted. Only now
- **What:** items in one piece, and items and folders without encryption. `S/vault_service.dart` 1053-1063 (folder), 1114-1152 (item), 2956-2974 (`carriedEntries`), 2645-2655 (`reapplyUnsentChanges`; goes with 4.3 anyway). Smaller est.: the check "is this sealed at all" in `_sealedUnder` 3510 and the parameter `isEnvelope` of `S/key_rotation.dart`.
- **Why it may go:** every program writes only the form in two sealed pieces. It is also safer: an unsealed row is something a lying server can bring.
- **Take care:** such a row must be treated like any row that does not open: kept, not shown, stops nothing. In `carriedEntries` it goes on throwing "cannot be read", so that a join never leaves an item behind.
- **Tests:** `inv7_unlock_never_blocked_test` plants unsealed rows of a stranger (139-165) and expects not to see them: stays, and gets easier. 4.2's "4.7 must" no. 5 (seal such rows) falls away.

### 1.5 Rights read from unsigned rows - 28 counted. Only now
`deriveFolderAccessLevels`, `S/vault_service.dart` 68-95: who may write is read from the server's envelopes when no log says it. Rights exist only with a log now; alone, everything is mine. Only the second half (99-107) stays. **Tests:** `known_keys_test` 370-414 (45), one line of `team_log_client_test` (677). The column `access_level` then has no reader here (list 3, no. 6).

### 1.6 Key settings of accounts from before "each account has its own" - 13 counted, ~14 est. Only now
`_accountKdfFor` 3075-3087 becomes `accountKdfParams(meta)`; in that one, `?? meta['argon2_web_params']` (99) goes; `stored:` for settings "from before the 256 MiB cap" 159-168, 3707, 3738, 3771 (with the core's `STORED_MAX_MEMORY`); `argon2Params` in `recover` (`S/sync_service.dart` ~990, "an account stored without params adopts the ones"), together with the server. **Tests:** `legacy_kdf_n2_test` (65) keeps its first test ("missing settings are refused, not guessed"); one test of `lockout_review_test` (135-146).

### 1.7 The step from database version 10 to 11 - 11 counted, ~8 of them go. Only now
- `S/database_service.dart` 336-345: refuse every older version with the honest sentence; no conversion.
- **Set the number of the first release to 12, do not start again at 1.** With 1, a forgotten test vault (10 or 11) would be told "Update Sezam to open it", which is false. With 12 it gets the right sentence.
- **Keep:** `VaultSchemaRefused`, `onDowngrade`, the page `vault_schema_refused_screen`, and the place for numbered steps after the release.
- The page's text for an older vault (9-20, ~8 est.) speaks of the old version and "Upgrading Sezam" in the guide. New, one sentence: "This vault was made by a trial version of Sezam. This app cannot open it; nothing in it was changed. Make a new vault."
- **Tests:** `r11_old_vault_refused_test` (89) and `r13_schema_refused_screen_test` (79) stay with the new words. `r11_phone_export_keys_test:117` and `r13_phone_key_store_test:144` set the version back to 10 to get an empty key store: they must empty it another way, **or they fail**.

### 1.8 Small ones
| What | Lines | Goes anyway with |
|---|---|---|
| Key of the fingerprint login in the ordinary store of the phone: `_legacyKekKey`, `S/auth_service.dart` 342, 363-369, 1010, 1022 | 10 counted | only now. `biometric_kek_store_test` 35-41 **demands** that the name is there: turn it into "the name `sezam_kek` does not occur" |
| An edit queued without what it was made from, `S/database_service.dart` 1040-1063 | 24 counted | 3.2, already gone in `p32ph` |
| `else` "Legacy format" in `unlockWithPassword`, 559-563 | 4 est. | only now |
| `encryptionPublicKey ?? signingPublicKey` (`auth_service` ~1650, `settings_screen` 72): makes a wrong fingerprint instead of an error | 2 est. | only now |
| QR with a bare code instead of `sezam://provision?...`, `UI/settings_screen.dart` 362, 372-377. The only maker is the desktop (`cli.py:3518`), always with the full link | 6 est. | 4.5b changes the QR |
| File name `sezam_dirty_` in `isExportFileName` (33); test for old files in `unsent_changes_m4_test` 53-62; one line of `exports_not_backed_up_test` | 1 | 4.3 |
| "This phone's sync checkpoint is from an older Sezam", `S/sync_service.dart` 2959-2965, and `state_v` | 10 est. | 4.3 |
| End of `_heldThroughResync` ("queued by an older Sezam") | 7 est. | 4.3 |
| Question without the server's row: `takeServerConflictCopy` "False when the shadow predates", `serverRow is! String`, `UI/vault_screen.dart` "Shadows from before". Then make the column `server_row` NOT NULL | 8 est. | 4.2 and 4.3 |

### 1.9 Code nobody calls - 109 counted. Only now
`recoverFromServer` (`auth_service` 1291-1307; does nothing but call `unlockWithPassword`; two tests name it: `username_trim_n3_test`, `phone_identity_rotation_offline_test:152`), `unwrapAccountKeypair` (`crypto_service` 909-927), `storeDEKObject` (`vault_service` 3413-3434), class `SyncObject` (`mobile/lib/models/vault_models.dart` 200-250).
Not old, also without a caller, for whoever is there (not in my sum, ~100 est.): `TeamLog.formatVersion`, `readmitted`; `canonicalKeyVoucherEntries`; `base32Encode`, `parseTotpUri`; `listShares`, `revokeShare`; `getChildren`; `cancelScheduledClear`; `BlobKind.historySnapshot`, `auditDetails`. Called only by tests: `keyGeneration`, `isStale`, `itemRefusal`, `tombstoneRefusal`, `moveRefusal`, `forkRefusal`, `forkAbandoned`, `keyRotationMessage`, `pulledIsStale`, `setLastCommitSeq`.

### 1.10 "The server has cleared that away" - 202 counted. From 4.1 part 1 on, instead of 4.7
- **What:** a server that cleared delete marks after 90 days answers 410; the phone then asks from 0, names what is missing, and puts edits onto cleared items. `S/sync_service.dart` 133-159 (`notServedRows`), `gone` in `pullGate`, 1220-1254 and 1266-1275 (`again`), 2249-2277, 2302-2306, 2949-2954, 3024-3029, 3117-3120, 3151-3173 (`_noteNotServed`), 4137-4145, 4245-4247; `gcFloor` in `S/database_service.dart` 132-199; `keepOverCollected` in `S/vault_service.dart` 2071-2083; `S/below_refused.dart` 99-105, 116; `UI/vault_screen.dart` 178-185; setting `not_in_servers_full_list`.
- **Why it may go:** commit 30e00a9 in `wp/p41a` takes the clearing out of the server. Its text keeps `collected_objects`, `gc_floor_seq` and 410 "for databases an older server cleared". There are none. **A phone that was away for a year is then served by the ordinary pull**; that case is safer without this code.
- **Order:** server, core (`FromZero`, `not_served`, the floor in `next_cursor` and `against_held`), desktop, page and phone together, after 4.1 part 1 is joined. Until then it stays. `p32ph` still carries it (`sync_service` ~1302-1330, `buildOnNamedCopy`).
- **Stays:** the other 410 answers (used or expired invitation and QR code: `auth_service` 2525, 2626); the test of the number and token of the last commit (restored server).
- **Tests:** `phone_snapshot_below_gc_floor_test` 69, `r11_phone_gc_410_test` 89, `r12_phone_from_zero_omits_test` 76; `tests/test_review8_phone_snapshot_below_gc_floor.py` 41, `test_r11_phone_gc_410.py` 53, `test_r12_n1_phone_from_zero_omits.py` 51, `test_r13_phone_edit_of_a_collected_item.py` 200. Of r12, keep the promise "a list that leaves things out deletes nothing" (4.3 has it).
- **The same for the 256 tries** (`openTombstone`, `S/crypto_service.dart` 351-366): p41 keeps them until 4.7 for old marks. New marks are sealed so that two tries are enough: cut in 4.1 part 2b.

### 1.11 Only in `p32ph`, not joined yet - ~45 est. in lib, 407 counted in tests, two databases (376 KB) and 1,137 lines of data
- **Setting `unsent_team_keys`:** in `_keepKeysOfUnsent` the part that reads the setting and deletes it (`vault_service` 971-982 and 992-1000), in `_keptKeys` 1017-1022, the constant 4033-4036, in `sync_service` 1733-1742. It is the only step of 3.2 that deletes something stored.
- **Take care:** the *first* half of `_keepKeysOfUnsent` (958-970) also serves a live case: the phone locks itself between typing and storing (comment at 933). It stays, or `_keepKeyOfText` refuses to store a text without its key.
- `vault_service` 3648-3651 "An older version queued these too": 4 lines; check that `_dropNeverSent` at 3348 covers all of today.
- **Tests:** `tests/test_phone_of_b896ea5.py` 90, `MT/phone_b896ea5_test.dart` 103, `tests/fixtures/make_phone_b896ea5.py` 214, `tests/fixtures/phone_b896ea5/`. They also check "each typed text goes out once"; before they go, look whether `phone_unsent_edit_test` and `test_phone_unsent_edit.py` hold that promise too (I think so, not checked line by line).

**More tests that lose their subject:** `write_authority_legacy_rows_test` (67; rows without a signer; write it again *with* a signer, the promise "alone, a stranger's rows are not shown" is live). `test_a_change_with_no_copy_held` in `tests/test_r13_phone_member_drops_refused_change.py` (~38; 4.2 anyway).

---

## List 2. Looks old, stays

| Code | The case it serves |
|---|---|
| 1. Rules without a log in `write_authority`, `isOwnRow`, user id `'local'` | **new vault, one person, before the first invitation**; vault never connected |
| 2. Items with their own key in a shared folder "from before the log" (`phone_tier2_team_folder_test`, `tests/test_team_log_tier2_phone.py`) | the admin makes such an item while alone and shares the folder later. 3.1b works on it |
| 3. Fixed key settings when they are missing, `auth_service` 766-768, 3809-3811 | the same values as a new vault gets (2 / 131072 / 4, `vault_service` 4073-4075). They are written *after* the salt, one by one: a phone killed in between opens only through these. **Do not "clean" this** |
| 4. `sezam_pending_keypair_migration`, `_completePendingKeypairMigration` | no migration: the note for a password change cut in the middle |
| 5. `sezam_join_restore`, `_undoJoin`, `_joinCommitted`, `_deleteAsideDb`, `_keepAsideDb` | a join cut in the middle |
| 6. `needsPreviousPassword`, `adoptPasswordChangedElsewhere`, `rekeyLocalVault`, `serverKeyEpoch < localKeyEpoch` | device behind with its password; restored server (4.1b changes them) |
| 7. 409 "Identity key rotated", old keys, voucher lists, `retiredKeyHeld` | device behind with its keys; restored server |
| 8. "Server went back", `reissued`, `history_changed`, `_restoreTeamLog`, `_followFork` and the like | restored server, until 4.3 to 4.6 |
| 9. `fetchKeyVoucherLists` 404 = empty list ("a server from before them") | the server also says 404 for an account it does not know (`users.py:349`): restored server. Only the comment is wrong |
| 10. `former_keks`, `keysForExport` | file saved last week, password changed since; until 4.3 |
| 11. Key store (`S/key_store.dart`) | keys behind, restored server. Only the words "10 -> 11 upgrade" go |
| 12. `resumeRegistration`, `rejoinServer`, `_handleExistingServer`, `pending_invitation_registration`, `uploadKeypair(signedBy:)` | sign-up cut in the middle, restored server; until 4.5b and 4.6b |
| 13. `SEZAMK02`, `SZACCT01`, `enc:v1:`, `sezam-sync-checkpoint-v1`, `sezam-unsent-changes`, `syncCoreVersion`, `onDowngrade` | version marks for the time after the release |
| 14. `normalizeUsername`; `max_token` may be missing | typed names; a server without any commit |

The remarks "from before b8c3cb8", "before the log", "older exports" in `write_authority`, `below_refused`, `unsent_changes`, `phone_forged_root_folder_test` are comments. The rules under them hold against a lying server until 4.2.

---

## List 3. Doubtful

1. **Account keys without the log's name in them** (~280 est. on the phone, the largest). `_preAnchorHistory`, `_recordLeftPreAnchorState`, `_leftWithoutAnchor`, `_anchorForNewPassword`, `publishTeamAnchor` with its Settings entry (`auth_service` 344, 2822-2845, 3035-3073, 3401-3629); `crypto_service` 605-710; form `SZACCT02`. Tests: `pre_anchor_vectors_test` 81, `r15_phone_anchorless_change_test` 88, `phone_publish_anchor_test` 110, parts of `account_bundle_vectors_test` 121 and `account_anchor_bundle_test` 144. **Live today:** the first person's keys go to the server before the log exists. **Decided by:** 4.6b, if the first account and the first record of the log are made in one step. No package names this; it should.
2. **Invitation or QR without the log's name** (`provisioningGenesis('')`, `invitationDetails` with a bare code, `team_log_client` 141-181, ~10). **Decided by:** the same, plus "every invitation carries `#g=`".
3. **Two raw forms of the account's keys** (64 bytes desktop, 96 bytes phone: `legacy64`, `legacy96`, `normalizeSezamKeypair`, `expandDesktopKeypair`; ~80 est.). One is enough if all programs write one. **Decided by:** the coordinator, together with no. 1.
4. **"The organisation has no team log yet"** - 84 counted: `noTeamLogNotice` (`vault_service` 938-998, `settings_screen` 122-132, no test) and `team_log_required` (`sync_service` 3894-3896, 4249-4257; `r11_team_log_required_test` 89, phone part of `tests/test_r11_p1_9_team_log_required.py`). A new server takes no invitation without a log, so other people without a log cannot arise. One way is left: the log alone is lost and somebody presses "forget the log". **Decided by:** either "a server never loses only its log" (packages s1, s2) counts as enough, then now; or it goes with "forget" in 4.6a. Server, desktop and page together.
5. **Reading rules 1 and 2 of the log** (p44: "for good"). If the first release writes 3 at once, only 3 is needed. The phone only passes `rules` on (`TeamLog.formatVersion` is unused). **Decided by:** the core's part.
6. **Column `access_level`** after 1.5. **Decided by:** whether 4.2 still wants it for display.
7. **Voucher lists of accounts other than the signer** ("rotated before #443", `sync_service` ~2550). **Decided by:** whether 3.3a posts the list in the same request as the new keys.
8. **`_rootDekId ??= load.firstKek`** (`vault_service` 532, 582): the first own key as the root's. 4.2 has a rule for "my root". **Decided by:** 4.2 a5.

---

## What builders no longer carry along if this goes first

- **3.2 phone:** all of 1.11, "an edit without a made-from copy" and the old phone database of the three-files test (p32 section 8); after 4.1 part 1 also the special way for cleared items (`keepOverCollected`, `buildOnNamedCopy`).
- **3.3:** nothing on the phone. It never had a stored re-key; the five old vaults of p33 section 7 are desktop and page.
- **4.1:** the 256 tries, 410 and the floor on the phone. **4.1b part 5** (the table of sign-in cases) gets simpler: each line has one name, one spelling of the password and one source of key settings, instead of up to 2 x 3 x 2.
- **4.2 a5:** the rows without encryption ("names no key we know"); the own rule for changes "queued by an older Sezam". On the phone nothing is left of p42 "4.7 must" 1 to 5.
- **4.3 ph1, ph2:** the button for 410; `collected` in the facts of a copy; the reader for `sezam_unsent_*.json` that 4.7 was to bring (no released app ever wrote one, if 4.3 is in before the release); the check of the old checkpoint.
- **4.4:** the 426 for programs before the first release; rules 1 and 2, if no. 5 above is decided so.
- **4.6b:** the renamed account at sign-in; perhaps list 3 no. 1.
- **4.7:** for the phone nothing is left but the refusal page of 1.7 and the version marks.

## How to cut it

1. **Can go now, beside the others** (mostly `auth_service`, `crypto_service`, `settings_screen`, which `p32ph` does not touch; checked with `git diff`): 1.1, 1.2, 1.3, 1.6, the fingerprint key, 1.9.
2. **After `p32ph` is joined, or in it:** 1.4, 1.5, 1.7, 1.11.
3. **After 4.1 part 1, in one commit with server, core, desktop and page:** 1.10.

First red tests: a password typed in the two-sign spelling opens the vault, offline and at the server. A database of version 10 and one of 11 give the one sentence, and the file is the same byte for byte. A phone killed after the salt was written still opens (list 2 no. 3; I found no test for it). A row without encryption from the server stops nothing and shows nothing.
