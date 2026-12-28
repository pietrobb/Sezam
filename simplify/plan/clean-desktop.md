# Clean start, part "desktop, CLI, GUI, MCP, AI access": what exists only for what was before the first release

Read at `/tmp/claude-0/s/307991339862/scratchpad/wp/p31k` (r13fix, c33442f): every file of `src/sezam` (56,567 lines, counted), function by function. Looked into as well: `wp/p31s` (e41149f), `wp/p32` (b8ed5ee), `wp/p32ph` (2bc7959), `wp/p32pg` (de2b241), `wp/p41a` (30e00a9). Nothing was changed, no test was run.

- All line numbers are of c33442f. A path without a folder is under `src/sezam/`; `V/` = `src/sezam/vault/`.
- **(c)** = counted in the file, **(e)** = estimated.
- "Only now" = no package 3.2 to 4.8 would have removed it, or only 4.7.
- "Page", "phone", "core", "server": see `clean-page-core.md`, `clean-phone.md`, `clean-server.md` in the same folder. Where the four parts must go together it is said.

**In short.** List 1 removes about **1,230 lines** of the desktop: about 820 counted (whole functions and files), about 410 estimated (branches inside functions that stay). The largest pieces: the import of an older vault (308), moving an old team into the team log (285), what a server that had cleared delete marks needs (110), filling the key store from old backups (90), the vault upgrade 3 to 4 (63). Another 70 lines are simply called by nobody.

**What does not become smaller:** everything for a restored server, for last week's backup and for a device that is behind. Much of it is commented "old" or "before R12" but is alive (list 2).

**The lock-out test I used for each entry:** can a person with a vault made by the released program reach this line? If yes, by any of the cases that must go on working, the entry is not in list 1.

---

## List 1. Goes

### 1. The import of an older vault: 276 (c) + 32 (e). Only now
| Where | Lines |
|---|---|
| `V/older_vault.py`, the whole file | 254 (c) |
| `cli.py` 2466-2484 `_report_older_import` | 19 (c) |
| `cli.py` 2400-2463 `import_data`: the format `older-sezam`, the option `--everything`, the block 2414-2426, the branch 2448-2454 | 25 (e) |
| `authority.py` 279-281 | 3 (c) |
| `gui/unlock_dialog.py` 26-35 `schema_refused_text`: the half that sends the reader to "Upgrading Sezam" and `sezam import --format older-sezam` | 7 (e) |

- **What for:** a vault made by an earlier Sezam was opened read-only and its unsent changes copied into a new one.
- **Depends on it:** nothing. Imports from KeePass, Bitwarden, 1Password, CSV and text are other files and stay.
- **Tests:** `test_r13_older_vault_import` (113 lines, 5 tests) whole; the part of `test_r13_gui_schema_refused` that checks the long text.
- **Documents:** `EMERGENCY_KIT.md` 25 and 47, `PRIRUCKA_POUZIVATELA.md` 189-198 ("Upgrading Sezam"), `TECHNICKA_DOKUMENTACIA.md` 16.5b.

### 2. The vault upgrade from format 3 to 4: 53 (c) + 10 (e). Only now
`V/db.py` 289-329 `_upgrade_3_to_4` (41, c), 153-162 `_statements` (10, c; this step is its only user), its call 239-240 (2, c), `version != UPGRADABLE_FROM` in 181; `V/schema.py` `UPGRADABLE_FROM` and the history comment 10-22 (10, e).

- **Stays:** the number in the vault, "this vault is of a newer Sezam", the refusal of an older one, and `V/snapshots.py:425`, which asks the same question of a backup.
- **The one honest sentence** (same as the phone): "This vault was made by a trial version of Sezam. This program cannot open it; nothing in it was changed. Make a new vault." Test: the file is the same byte for byte afterwards.
- **The number of the first release: take 5, do not keep 4 and do not start at 1.** With 4, a trial vault of today would be opened as a current one, with its old notes and queue inside. With 1 it would be told "Update Sezam", which is false.
- **No upgrade step in any package before the release.** New columns go straight into `V/schema.py`. The step 4 to 5 of p42 section 8.3 is not built.
- **Tests:** `test_key_store_append_only` lines 170-273 (3 of 7 tests); `test_r11_part3_old_vault` (76 lines, 3 tests): one stays, "refused and untouched".

### 3. Filling the key store from old backups: 75 (c) + 15 (e). Only now
`V/key_store.py` 454-475 `backfill_if_due` (22, c), 478-521 `_backfill_from` (44, c), 119-120 `has_store` (2, c), the note's name 61-63, and seven guards "if the table is there" at 173, 233, 361, 390, 413, 423, 461; `V/crud.py` 771-777 (7, c).

- **What for:** a vault upgraded by no. 2 had no key store yet; its keys were collected from the backups of the old program. The note `key_store_backfill_due` is written in one place only: `V/db.py:321`, inside the upgrade.
- **Check:** a new vault always has the table (`V/schema.py` makes it), and a backup of last week too. Keys behind a password that changed since are kept by the store itself, not by this.
- Two entries of `scripts/mutants.py` name it.

### 4. Folder keys from before keys were bound to their place: 17 (c) + 8 (e). Only now
`V/dek.py` 579-595 `classify_legacy_foreign_deks`, 601-602 (the list is then "or empty"), 156-165 `kek_dek_id` made when it is missing (4, e); calls `V/crud.py:756` and `:2638`.
The new program writes the list and the id at the moment a key is made or received. **Test:** one in `tests/test_crypto.py` (about line 3586).

### 5. A password written in three ways: 45 (e). Only now
`crypto/kdf.py` 121-129 `password_forms` and the parameter `exact`; `V/crud.py` the loops in 150-192 `recover_with_password`, 646-657 `password_form`, 659-683 `_password_kek`, 2406-2427 `current_auth_proof`; `V/onboarding.py` 61-66; `crypto/keys.py` 231-247; `V/sync_client.py` 639-640; `crypto/aead.py` 319.

- **What for:** early versions derived the key from the password as it was typed. "a with accent" can be one sign or two, so up to three spellings are tried.
- **Why it may go:** desktop, page and phone all derive a new key from the one normal spelling (checked in all three).
- **Lock-out check, must be true before this goes.** `canonical_password` **stays**: a person who types the same letter on a Mac and on Windows must get in. And one corner: a character that the Unicode table of today does not know yet could be spelled otherwise by a later table. Close it first, as `clean-page-core.md`, list 3 no. 1 says (one fixed table, proved by test vectors). Then no spelling can ever change under anybody.
- **All programs and the core in one step.** Needs a reviewer of its own.
- **Tests:** `test_password_nfc_review_m8` (330 lines, 12 tests; keep `test_both_forms_derive_the_same_kek`, `test_a_new_vault_opens_with_either_form` and one plain password), part of `test_password_forms_shamir_vectors`.

### 6. Accounts whose key settings the server never stored: 40 (c) + 8 (e). Only now
`V/sync_client.py` 229-268 `_report_legacy_kdf_params` and its call 206; the name `KDF_REPORTED_META_KEY` in `V/sync_common.py`; the field `argon2_params` that `/recover` "adopts", `V/crud.py` 173-180; the note `kdf_params_reported_salt`.

- **Together with** the server (`PUT /api/me/kdf-params`, `clean-server.md` C).
- **Stays:** `server_account_kdf`, `V/crud.py` 219-257: "same salt, then the settings of this vault count" (list 2, no. 2).
- **Tests:** `test_legacy_account_kdf_review_n2` (243, 6; keep `test_local_params_of_the_same_salt_beat_the_server_guess`), `test_old_client_kdf_params_n2b` (65, 2), one part of `test_auth_challenge_domain`.

### 7. AI access from before the switch knew its server: 23 (c). Only now
`V/ai_access.py` 110-120 the second branch of `_state_verified` (11), 331-338 `legacy_anchor_id` (8); `mcp/remote_policy.py` 256-258 (3); `authority.py` 249 (1). Texts: `ai_access.py` 75 and 376, `cli.py` 4193 ("a vault from an earlier version, or ...").

- **What for:** an "AI on" sealed without the name of its server, and the counter that was kept under an older id.
- **Check:** without this branch such a state reads as "off". Off is the safe side and cannot shut anybody out of the vault.
- **Tests:** 2 of 8 in `test_r16_ai_anchor_marker` (lines 125, 147), 1 of 10 in `test_review14_ai_anchor_fail_closed` (line 147).

### 8. A server that knows no personal folders: 12 (c) + 28 (e). Instead of 4.2
`V/personal_root.py` 22-39 (`personal_roots_refused` is 12); `V/sync_push.py` 19 and 884; the state `personal_root_waits_for_server` in `V/pending_states.py` 713-724 (12); `V/revocation.py` 674 and 681-686.
**Test:** `test_review11_personal_root_old_server` (70, 1).

### 9. Old keys inside a private tree, folded at each unlock: 9 (c). Only now
`V/crud.py` 762-770, the call only. Today `create_node` never makes such a key in a private tree, and `make_prejoin_root_personal` folds by itself.
**The function `fold_personal_tree_keys` stays** (`V/personal_root.py` 106-157): `V/reseed.py:635` calls it in a rejoin after a lost server. It goes with 4.6b.
**Test:** half of `test_the_unlock_pins_and_folds_under_the_sync_lock` in `test_r17_r9c_desktop_e3`.

### 10. An organisation of several people without a team log: 10 (c) + 30 (e). Only now
`V/sync_common.py` 231-240 `NO_LOG_ADMIN_WAY_OUT`, `NO_LOG_ADMIN_WAITS` and the words in brackets in `ADMIN_WAITS_FOR_LOG` (228-229); `V/revocation.py` 21, 692; `V/pending_states.py` 370-377 (one sentence for the person alone stays), 554, 776-781; `V/sync_client.py` 311-317 (the question "are there others?"); `V/key_change.py` 615-621 (becomes one refusal); `V/org_recovery_server.py` 337.

- **Why it cannot arise:** the log is founded before the first invitation, the server takes no second person without it, and a server that lost only its log is not served at all since package s1.
- **"No log yet" for one person alone is alive and stays** (list 2, no. 6).
- **Together with** `clean-server.md` E. That part also says why it should be last: the random model still plays "the operator loses only the log".
- **Tests:** line 83 of `test_review11_lone_admin_without_log` (1 of 3), `test_r18_m3_admin_waits_for_log` (46, 1). **Document:** ZNAME_OBMEDZENIA 52-54.

### 11. Moving an old team into the team log: 191 (c) + 94 (e). Only now
| Where | Lines |
|---|---|
| `V/team_migration.py`: `HiddenItem` 38-46, `MigrationResult` 49-57, `plan_lines` 86-108, `plan_team_log` 140-223, `_hidden_by_founding` 226-260, `found_team_log` 539-569 | 191 (c) |
| `cli_team_log.py` 278-329 `team_log_init`: from 52 to about 15 | 37 (e) |
| `gui/team_log_actions.py` 19-86 `start_team_log`: from 68 to about 10 | 57 (e) |

- **What for:** it reads the members and rights the old server had, asks for each fingerprint, shows a plan, and signs all of it as the first records of a log.
- **LOCK-OUT CHECK, read twice. The command `sezam team-log init` and the button "Start Team Log" must not simply be deleted.** They are also the way out in a case that stays: a server restored from before the log was founded does not take the log back from the admin's device (it refuses it); the admin leaves the lost log with `sezam team-log forget-pin`; then he must found a new one. `create_invitation` (`V/sync_client.py:292`) cannot do it for him: `team_state()` refuses in exactly this state ("left an earlier team log"), and only the flag `_founding_team_log` lets the founding through.
- **So do it like this:** `_found_team_log_alone` (`V/sync_client.py` 305) sets the flag `_founding_team_log` (`V/team_log_local.py` 90-94, 103, 391) around its pull and its founding. Command and button call that one function. The flag, the short command, the button and `forget-pin` go together with 4.6a.
- **First red test:** one admin alone, log lost, restore refused, `forget-pin`, `team-log init`, invite a person, that person reads a shared folder.
- **Stays from the file:** `same_fingerprint`, `founder_fingerprints`, `confirm_founder` (with `confirm_founder_dialog`), `_pull_current`, `_member_keys`, `add_member`, `_admin_member`, `unsent_work`, `hand_over_admin`, `readmit_member`; and `_describe` in `cli_team_log.py`.
- **`found_team_log` as the base of the new start:** `step4.md` 57 and 119 says so, `p44.design.md` uses only `same_fingerprint`. If the builder of 4.4 d1 wants to look at it, it is in git.
- **Tests.** `test_team_log_migration` (267, 9): keep two ideas, "the founder's fingerprint through changed keys" and "left out, added later". `test_r18_m2_gui_team_log_init` (51, 1). `tests/legacy_org.py` (58) goes; about 11 files that use it need another set-up. 22 test files call `found_team_log` only to get a team: give them one small helper (found alone, then invite). `test_r17_r9s_forget` and `test_review13_forget_pin` use a server with Bob and no log, a state no honest server serves any more: build them with the admin alone.
- **Documents:** TECHNICKA 820, DESIGN_TEAM_LOG 686-738, ZNAME_OBMEDZENIA 257.

### 12. Second forms in the key formats: 13 (e). Only now
`crypto/aead.py` 363-368 the 96-byte account keys, 340 the number 96; `crypto/keys.py` 201-202 the key file without settings; the second check of the public key after the import (about 5; keep one check).
**Wait for the page:** it still *writes* the 96-byte form today (`clean-page-core.md`, entry 13). First the page writes 64, then this goes.

### 13. A change an older version left half done: 26 (c) + 14 (e). Instead of 4.7
`V/pending_states.py` 53-84 (`OldChangeUnfinished` 9, `old_change_unfinished` 8, `refuse_old_change` 3, `drop_old_change` 6), the state 579-583 (5); `V/outbox.py` 54 the two old kinds `key_change` and `org_recovery`; callers `V/key_change.py:174`, `V/crud.py:2404`, `V/sync_client.py:162`.

- Since 3.1 a change of password, keys or shares is one request, and nothing of it is queued.
- **`last_pushed_key_epoch` beside it stays** (list 2, no. 1). Do not delete it with its neighbours.
- **Tests:** `test_old_key_change_left` (121, 3), single lines in `test_inv6_every_writer_locked` (358) and `test_review14_oplock_coverage` (34). Two entries of `scripts/mutants.py`.

### 14. Printed recovery shares of version 1: 6 (c) + 14 (e). Only now
`V/key_rotation.py` 87-92 `org_recovery_version`, `ORG_RECOVERY_VERSIONS`, the version branch in 53-58 and the parameter `version`; `V/crud.py` 2589-2592 and the loop 2606-2611; `V/org_recovery_server.py` "`version` or 1".

- **The number 2 stays in the labels and in the record.** Only the choice goes.
- **Lock-out check:** the second candidate that is tried when shares are opened (an encryption key derived from the signing key) is **not** old. It opens shares that were set up on the page. Keep it, with its test.
- **Together with** the page (`app.js` 8466-8498). **Tests:** lines 126 and 178 of `test_r16_org_recovery_key_separation` (2 of 5).

### 15. Audit records no program writes any more: 14 (c). Only now
`V/sync_collect.py` 178-186 and `V/sync_apply.py` 766-770: "sync_pull" records with an empty signature (64 zero bytes). After it nobody calls `outbox.refuse` for an audit record. **Tests:** parts of `tests/test_crypto.py` about 1152-1169 and 1247.

### 16. A sync position of an older Sezam: 10 (c). Only now
`V/sync_state.py` 282-287 (an older formula) and 238-241 (`plain:`). **`state_v` stays in the record**, and a number the program does not know is refused. **Tests:** parts of `tests/test_crypto.py:1480`, `test_r11_p2_6c...`, `test_r17_n1_state_hash_signed_fields`.

### 17. Rows held from before their signature was noted: 32 (c) + 8 (e). Only now
`V/sync_vouchers.py` 338-363 `_held_locally` (26), 41-46 `_local_key` (6) and their use in `rotation_vouchers`; `V/sync_apply.py` 246-253 in `_copy_hashes`.

- Today every pull and every accepted push notes what was signed (`held_signed`).
- **Lock-out check:** a push whose answer is lost leaves a row on the server that is not noted here. If the person then makes new keys at once, the server answers "vouchers incomplete" (`V/key_change.py:356`), the program pulls, which notes the row, and tries again. **Write exactly this test first** ("lost answer of a push, then new keys, no pull between"). If it is red without these lines, they stay.
- **Tests:** `test_r17_n1_rotation_legacy_copy` (99, 2), parts of `test_r17_n1_signed_fields_proofs`.

### 18. The note "an older program synced here": 6 (e). Only now
`V/crud.py` 574-575, `cli.py` 1511-1513, `V/sync_pull.py` 396-397. Turn the note round: today a new vault must be marked "already checked"; then only `V/sync_writers.py:472` marks "check once". The check itself (about 90 lines, `V/sync_writers.py` 475-571) serves folders that a move put too deep; it stays until 4.2.

### 19. What a server that had cleared delete marks needs: 29 (c) + 81 (e). With 4.1 part 1, instead of 4.7
Old servers cleared the marks of deleted items after 90 days. `wp/p41a` (30e00a9) ended that, but keeps the table `collected_objects`, the floor `gc_floor_seq` and the answer 410 "for databases an older server cleared, until 4.7". There is no such database.

| Where | Lines |
|---|---|
| `V/sync_pull.py` 63-71 `cursor_after` (becomes the higher of two numbers), 203-219 the answer 410 and the parameter `gone`, 225, 296-297, 335, 355, 391-395 | 9 (c), 24 (e) |
| `V/sync_reask.py` 137-156 `without_collected`; the parameter `gc_floor` in 104-124 and 159 | 20 (c), 8 (e) |
| `V/sync_push.py` 696, 712-717, 806-828, 836-848: the item is gone from the server for good | 35 (e) |
| `V/pending_states.py` 814-830: the text "gone" | 14 (e) |
| `V/sync_resync.py` 714, 1027-1033; `V/sync_apply.py` 146; `V/sync_client.py` 121-122; `V/sync_common.py` 192 the error code | about 8 (e) |

- **A device that was off for a year** then simply gets the normal list with all delete marks. That case becomes safer.
- **Careful:** the exception `_RekeyRebasedOnCollected` has a wrong name. It is also raised for items that go alone, for the trash and for crossed moves. Rename it; it goes with 3.3.
- **Stays:** `_mark_not_served` and `NOT_SERVED_META` (list 2, no. 8); a list from 0 (`full_resync`), for a new device and a restored server.
- **Together with** server, core, page and phone, right after p41a is joined. The server may go first: a missing `gc_floor_seq` is read as 0.
- **Tests:** in p41a `tests/legacy_gc.py` (58) and 20 files that use it. 17 of them (1,430 lines, counted) are small files about this subject; before each is deleted, look whether it also holds a promise that stays (for example "a deleted item does not come back"). In `test_sync_conformance`, `test_sync_state_machine` and `test_integration_client_server` only the call goes.

### 20. Small ones: 4 (e)
- `V/crud.py` 2455 and `V/key_change.py` 199: "a password with a control character set before the rule". Test `test_existing_control_char_password` (55, 3): only the last test stays.
- `auth_salt`: `V/onboarding.py` 72 and `V/key_change.py` 473. The server stores it and nobody reads it. Together with `clean-server.md` D.

### 21. Words only
`V/outbox.py` 167; `V/drop_refused.py` 51, 92; `V/misplaced.py` 363 ("queued by an older Sezam"); `cli.py` 241 ("Legacy sessions"), 2837-2839 ("or is an older one"); `gui/team_dialog.py` 145; `gui/team_log_actions.py` 3; `V/org_recovery_server.py` 38 ("before the server learned recovery keys"); `V/sync_vouchers.py` 188 ("a server from before #443"; the server says 404 for an account it does not know, so the code stays); `importers/csv_import.py` 28; `V/schema.py` 128.

### Sum
| | counted | estimated | all |
|---|---|---|---|
| 1 import of an older vault | 276 | 32 | 308 |
| 2 upgrade 3 to 4 | 53 | 10 | 63 |
| 3 filling the key store | 75 | 15 | 90 |
| 4 unbound folder keys | 17 | 8 | 25 |
| 5 password spellings | - | 45 | 45 |
| 6 key settings not stored | 40 | 8 | 48 |
| 7 AI access | 23 | - | 23 |
| 8 server without personal folders | 12 | 28 | 40 |
| 9 fold at unlock | 9 | - | 9 |
| 10 several people without a log | 10 | 30 | 40 |
| 11 old team into the log | 191 | 94 | 285 |
| 12 key formats | - | 13 | 13 |
| 13 old change half done | 26 | 14 | 40 |
| 14 shares version 1 | 6 | 14 | 20 |
| 15 audit records | 14 | - | 14 |
| 16 sync position | 10 | - | 10 |
| 17 rows without a note | 32 | 8 | 40 |
| 18 note turned round | - | 6 | 6 |
| 19 cleared delete marks | 29 | 81 | 110 |
| 20 small | - | 4 | 4 |
| **List 1** | **823** | **410** | **about 1,230** |

### Not old, but nobody calls it: about 60 lines (c)
Searched by name in `src`, `server`, `tests` and `scripts`: `cli.py` `generate_keypair_info` 977-983 (7); `gui/import_wizard.py` `_ensure_folder` 283-302 (20); `V/dek.py` `get_dek_for_entry` 623-634 (12); `V/team_log_withdrawn.py` `withdraw_sent` 124-132 (9); `crypto/shamir.py` `_gf_inv` (5); `crypto/kdf.py` `MOBILE_PROFILE` (3); `models.py` `sync_flag` 48, 69-70, 83 (4). Six error codes in `V/sync_common.py` (178, 182, 188, 197, 200, 202) are used by the server only; harmless.
**Do not touch `teamlog.py` and `key_vouchers.py` as "unused":** the server's image is built with a copy of both (`Dockerfile` 29, 31), and `replay_batch`, `FORMAT_VERSION`, `list_valid` are called there.
A second way to do the same: `cli.py` 1409-1524 `import_key` repeats about 70 lines (e) of `Vault.create`. Not in the sum.

---

## List 2. Looks old, must stay

| No. | Where | Why it looks old | The case it serves |
|---|---|---|---|
| 1 | `last_pushed_key_epoch`, `V/pending_states.py` 26, 35-41; `V/sync_client.py` 188, 661; `V/crud.py` 2401; `V/reseed.py` 698 | stands inside the block of entry 13 | **restored server:** it knows only the password or keys from before. Without this number the sign-in says "wrong key" and there is no way out. Until 4.6 |
| 2 | `server_account_kdf`, `V/crud.py` 219-257 | "accounts stored without params" in its comment | a server that lies or is broken cannot make the owner derive a wrong key. Only the comment changes |
| 3 | `gui/argon2_upgrade_dialog.py`, `gui/main_window.py` 1005-1043 | "upgrade" | accounts made on the page or the phone have 128 MB, the desktop recommends 256; later recommendations |
| 4 | `VaultUnfinished`, `unfinished_vault`, `set_aside_unfinished`; `_finish_bootstrap_upload` | "unfinished" | the program was killed while it made the vault or connected first |
| 5 | `check_vault_schema`, `CREATE ... IF NOT EXISTS`, `state_v`, `FORMAT_VERSION`, `RULES_VERSIONS`, "v2" in names and labels | version numbers with one value | a program one release behind, after the first release |
| 6 | Rules without a log: `grant_member` "no team log yet", `_found_team_log_alone`, `lone account`, the 64-byte key bundle | "before the log" | **every new vault** until the first invitation |
| 7 | `forget-pin`, `no_log_held`, `forgotten_genesis`, `_founding_team_log`, `ADMIN_WAITS_FOR_LOG`, `FULL_RESYNC_HINT`, `readmit_member`, `record_account_anchor` | the time of many failures | restored server. Until 4.6a and 4.6b |
| 8 | `_mark_not_served`, `NOT_SERVED_META` | part of the answer 410 | also after a list from 0 that the program asks for itself: a restored server, a withheld row. Until 4.3 |
| 9 | `take_over`, `adopt_rotated_key_material` | "rotated elsewhere" | a device whose password or keys are behind |
| 10 | `_send_lost_rotation_again`, the identity continuation | "lost rotation" | restored server |
| 11 | `make_prejoin_root_personal`, `served_root_to_adopt`, `take_root_made_meanwhile`, `V/personal_root.py` 163-252 | "before joining" | somebody uses Sezam alone and is invited later; two devices of a new account. Until 4.2 a3 |
| 12 | `V/snapshots.py` whole; `snapshot drop-old-passwords`; `reseal_unsent_copies`; `_keep_team_anchors` | "old passwords" | last week's backup, password changed since |
| 13 | `register_while_password_known`, `_register_held`, `UNREGISTERED_HINT`, `adopt_logged_org_recovery`, `anchor_org_recovery` | "before the server learned recovery keys" | shares printed before the vault was connected; restored server |
| 14 | `V/sync_resync.py` 931-951, "legacy rows carry no scope" | the comment | a server restored from before the audit key was sent. Without it the sync position cannot be sealed. Only the comment changes. Until 4.6 |
| 15 | the audit key without a label in `V/lost_rekey_record.py` 84-105 | the comment | text only; the file goes with 4.6a |
| 16 | `V/sync_apply.py`: a delete mark without text, `base_parent` empty, the rules in `rekey_net.py` | "from before" | today's rows, and another device's work while this one was away |
| 17 | `anchor_token` missing in `V/sync_state.py`; the AI switch unset means off; `UnsealedServer` | "missing field" | the first pull; a new vault; a server name changed by another program |
| 18 | `importers/keepass.py` 145 `_LEGACY_TOTP_KEYS`, a CSV file without the column `entry`, all other importers | "legacy" | other password managers and hand-made files |
| 19 | second ways in `mcp/` (FTP `MLSD` or `NLST` and the like), `mcp/approval.py` 76, `gui/background.py` 50 | "fallback" | foreign servers and systems |
| 20 | `KeyEpochStale`, `keeps_password`, defaults in `from_json` of `models.py` | "absent field" | written that way today: absent means not set |
| 21 | the session file: a check of `v == 2` and overwriting before it is deleted, `cli.py` 238 ff. | "Legacy sessions" | a damaged or planted file. Only the comment changes |

---

## List 3. Doubtful: what decides

1. **Renamed accounts: about 50 lines (e), not in my sum.** `V/sync_client.py` 167-174, 194-205, 209-220 `_logs_in_as`, the loop over two names in `adopt_rotated_key_material` 529-599; `V/sync_common.py` 358-363; the note `rotated_username`. Today only the server's cleaning of old names ever renamed anybody. But p44 section 2.5 step 4 wants the same door for a name that is taken after a new start ("Dana 2"). *Decides:* 4.4 s2. **Keep until then**; `clean-phone.md` 1.2 lists its half as "goes" and should wait too. Tests: `test_renamed_account_login` (143, 6), `test_renamed_account_rotated_n8` (141, 6), 3 of 10 in `test_username_trim_review_n3`.
2. **The account's keys "from before the log's name was in them": about 130 lines (e).** `crypto/aead.py` 265-328 and the form `SZACCT02`; `V/crud.py` 103-109, 2165-2171, 2268-2280, 2431-2436, 2468-2475; `V/key_change.py` about 435-449; `V/sync_client.py` 508-527; `team-log publish-anchor`. **Not old today:** a new account that changes its password while it is alone, and founds its log only at the first invitation, makes exactly this form. *Decides:* whether the log is founded in the same request as the first account (4.6b, or earlier). If yes, all of it goes, in all programs; it is the largest gain still open, and **it can be taken only before the first release**. Tests: `test_pre_anchor_cross_client` (163), parts of `test_account_anchor_bundle`.
3. **When entries 10 and 11 go:** now, or with step 5. *Decides:* one run of the random model after the change, together with the server's part E.
4. **The place for the first real upgrade step.** After the release, last week's backup of the previous release must open. Today the rule is "a backup opens only in the Sezam that made it" (`EMERGENCY_KIT.md` 25). *Decides:* the coordinator. Recommended: no empty frame now; the first change of the format brings its step with it, after an exact copy of the vault, as `_upgrade_3_to_4` does (git has it). The rule in the kit must be changed before that release.
5. **The 256 tries for a delete mark** (`V/sealed.py`, `MAX_VERSION_TRIES`). p41 keeps them until 4.7 for old marks. *Decides:* 3.2 and 4.1 part 2b, whether each mark is sealed at its own number. Then two tries are enough.
6. **Keys whose folder is gone:** `V/sync_orphans.py` 69-152 `_reattach_orphans` (84), 47-67 `_detach_orphan_deks`, and the branches that go with them. Made for cleared folders, so most of the reason ends with entry 19. A restored server or a withheld folder can still make one. *Decides:* 4.2.
7. **The rules number of the team log at the first release** (2, 3 or 1). *Decides:* core part and 4.4. The desktop only passes it on.
8. **Entry 5 before or after the fixed Unicode table.** *Decides:* the core. Not before.

---

## What the builders no longer carry along, if this goes first

- **3.1b (`wp/p31s`).** The words "a server from before the check", "an account an older server registered" in `tests/test_a_public_key_nothing_can_be_sealed_to.py`; "as the pull of such a wrap left it before 3.1b" in `test_key_change_cut_everywhere`; "a pull of an earlier Sezam marked the row" in `test_key_change_keeps_the_last_copy`. **The rule itself stays:** one bad public key in the log must not stop the whole team.
- **3.2.** Section 8 of `p32.design.md` whole. Desktop: no `has_store`, no `fold_personal` at unlock, no waiting state of entry 8. Core `pull.rs`: "a client that names neither gets the answers from before" can become a plain rule. Phone and page: the three files of b896ea5 with their makers and tests.
- **3.3.** Section 7 of `p33.design.md` whole: the three lines in `old_change_unfinished`, the five old vaults made with 273534d, test 16, prohibition 12, the table for 4.7. The branch "no log" in `V/key_change.py`. The rule "release nothing between 3.1 and 4.7" stays true by itself.
- **4.1.** `collected_objects`, `gc_floor_seq`, 410, `tests/legacy_gc.py` and its 20 users; the five duties for 4.7 in section 8; stop line 11. The information file may be thinned in 4.1b as soon as it holds a whole record for each account.
- **4.2.** "Line a" (a shared folder's name under the key of the folder above); the step from format 4 to 5; the list "4.7 must" 1 to 6; the table `write_acl` kept for the way back.
- **4.3.** The door for 410; readers for `sezam_unsent_*.json` and the page's old file; the rows `kdf_params_reported_salt` and `key_store_backfill_due` in the table of notes (`rotated_username` and `pre_anchor_history` wait for list 3).
- **4.4.** Reading old rules "for good"; "a name no log has signed yet". The answer 426 is needed only for a program one release behind, later.
- **4.7.** On the desktop nothing is left but: a rehearsal of the first release, and the sentence for a trial vault. The protections of `PACKAGES.md` section 2 for old vaults begin with the *second* release.

## Order

1. **Now, beside the running work.** p31s and p32 do not change `V/older_vault.py`, `V/db.py`, `V/schema.py`, `V/ai_access.py`, `mcp/remote_policy.py`, `V/key_rotation.py`, `gui/unlock_dialog.py`: entries 1, 2, 7, 14 (14 with the page). In `cli.py`, `authority.py` and `V/crud.py`, which both trees change, these four touch only a few separate lines. Each in its own commit.
2. **After 3.1b and the desktop of 3.2 are joined** (both change `V/crud.py`, `V/key_change.py`, `V/sync_client.py` or `V/personal_root.py`): 3, 4, 8, 9, 13, 15, 16, 17, 18, 20.
3. **With server, core, page and phone in one step:** 19 right after p41a; 6 with the server; 5 after the Unicode table; 12 after the page writes 64 bytes.
4. **Last:** 10 and 11, with the server's part E and one run of the random model.

**Shared lists to change with it:** `authority.py`, `docs/AUTHORITY_MAP.md`, `docs/METRICS_RATCHET.json`, `docs/CORE_CALLS.json`, `scripts/mutants.py` (5 entries name these places).

**Tests to write first, red or green before anything is deleted:**
1. A vault of format 3 and one of format 4: one sentence, and the file is the same byte for byte. The same for such a file given as a backup.
2. The admin alone after `forget-pin` founds a new log and invites (entry 11).
3. Lost answer of a push, then new keys without a pull (entry 17).
4. A password typed in the two-sign spelling opens a new vault, here and at the server (entry 5).
5. A restored server that knows only the password from before: the person gets in (list 2, no. 1). It exists as SM14; run it after entry 13.
6. Last week's backup, password changed since, opens with the old password and keeps its unsent texts (list 2, no. 12); run after entries 2 and 3.

**Must not be done "by the way":** delete `last_pushed_key_epoch`; delete `team-log init` without its replacement; delete `canonical_password`; delete a backup or a vault that is not understood; convert or repair a trial vault.

## Not checked
- No test was run. "Cannot arise" and "still opens" are conclusions from reading; the six tests above are there to prove them.
- Tests were judged by name, header and the lines quoted, not read from end to end. Before a test file is deleted, look for a promise that stays.
- The estimated numbers can be wrong by about a fifth.
