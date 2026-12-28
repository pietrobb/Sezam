# Clean start, part "server": what exists only for what was before the first release

Read at `wp/p31k` (r13fix, c33442f): every file of `server/app`, `compose.yaml`, `Dockerfile`, `requirements.in`. Compared with p31s (e41149f), p32 (b8ed5ee), p32ph, p32pg and p41a (30e00a9). Nothing was changed, no test was run.

- Line numbers are those of c33442f and are read from the file. A path without a folder is under `server/app/`.
- **(c)** = counted lines, **(e)** = estimated. The server has 13,564 lines of Python (c).
- "Only now" = no package of the plan would have removed it; most of it was meant to be carried for good, or until 4.7.

**In short.** About 590 lines of server code go (e), on top of the 160 that 4.1 part 1 already takes out. The biggest pieces: the ledger of collected delete marks with the floor and the answer 410, accounts without KDF settings, the upgrade from databases without a number, the organisation of several accounts without a team log, renamed user names, old wire forms. After it 4.7 has no server part at all. Nothing in list 1 is a way back into a vault for any case that stays; the places where that had to be checked are marked **Lockout check**.

---

## List 1. Goes

### A. The upgrade from databases without a number — about 56 lines, only now

| Where | What it is for | Lines |
|---|---|---|
| `upgrade.py` 31–62 | Step 1: brings the database of the public release of November 2026, up to 9a7b17a, to the numbered form (two tables, three columns, drops `vault_team_log_copy`) | 32 (c) |
| `upgrade.py` 76–82 | `version_of`: a `server_instance` without the column `schema_version` counts as version 0 | 5 (e) |
| `database.py` 522–524 | "An older Sezam wrote the first row of commit_counter before the last table". Since s1 that row is written together with `server_instance`, in one transaction (701–705) | 3 (c) |
| `whole.py` 111–113, 151; `database.py` 660–662, and the third value that `look`/`_look` pass on | A log that goes on after the recorded end: "an older Sezam that knows no recorded end wrote it". Every server now records the end with each change (`log_grew`), so a longer log is a damaged database: `NotWhole`, as the shorter one | 12 (e) |
| `team_changes.py` 185, 188 | `same and "sum" in last`, "has the same password and keys as before": a line of the information file from before it held the login record. `same` alone is enough. The check of `sum` in `_login` (224) stays: it finds a damaged line | 3 (e) |
| `whole.py` 51–52, `restore.py` 179, `team_changes.py` 223 | Words only: "a Sezam from before the first public release made it", "an older Sezam?" | 0 |

**What stays:** the engine of numbered steps (`run_steps`, `new_tables`, `backup_before_upgrade`, `FAILURES`, the refusal of a newer database). `STEPS` becomes `()` and the first real step after the first release is number 1; `SCHEMA_VERSION` is then 0 for the first release, with no other line changed. A database without the column is refused by the comparison of columns, with one honest sentence, for example "this database was made before the first release of Sezam; this program does not open it; nothing was changed".

**Lockout check.** A creation of a new database that was killed half-way must still be finished (`_create_tables`, 516–535): that is a first start of today's program, not an old one. Only its special case for `commit_counter` goes.

**Tests.** `test_s1_upgrade.py` (209 lines, 10 tests) and `test_s1_upgrade_mariadb.py` (265, 7 tests) use the old databases as their material. These lose their subject: `test_the_database_of_every_public_sezam_is_upgraded…`, `test_an_old_database_that_lost_a_table…`, `test_a_creation_an_older_server_did_not_finish…`, `test_an_upgraded_database_is_word_for_word_a_new_one`. The others (backup before the first step, no step without a good backup, killed in the middle of a step, several workers at once, a newer database, a lost number) must be moved onto **one made-up step**, as `test_the_steps_run_in_order…` already does with monkeypatch. The same for `test_s2_backup_mariadb.py:80` (backup of before an upgrade). `test_s1_whole_database.py:246` (`test_a_log_an_older_sezam_went_on_with_is_taken`) turns round: such a log is now refused. In `tests/schema_double.py` `OLD_SQL` and `OLDER` (31–37) go, and `tests/fixtures/schema_9a7b17a.sql` (15 KB). Do not lose the engine's tests with the fixture: they are the only proof that the first upgrade after the release will not eat a database.

**Documents.** TECHNICKA_DOKUMENTACIA 2594 ("od databázy prvého verejného vydania…"), 2607 (the sentence on databases from before the first public release).

### B. User names stored before they were normalised — 48 lines (c), only now

`database.py` 545–583 `trim_stored_usernames` (39), 536–542 `_username_taken` (7), the call 663 and the import 20. It renames accounts stored as `" alice"` or as NFD at every start. Every request normalises the name (`schemas.normalize_username`), so a new database never holds such a name.

Tests that lose their subject: `test_username_normalize_n3b.py` (1 of 7: `test_migration_reaches_unicode_padding…`), `test_username_trim_review_n3.py` (2–3 of 10), `test_renamed_account_login.py` (`test_migration_records_the_old_name…`). What follows from it (`renamed_from`, login under the old name) is in list 3, because 4.4 wants to use it.

### C. Accounts without KDF settings, short server secret — about 120 lines, only now

**Accounts whose `users.argon2_params` is empty although they have key material** ("lockout review N2"), about 100 (e):

- `routers/auth.py` 82–98 the text and the 426 of `require_kdf_params_json`; 1394–1403 the account takes over the settings a matching proof was made with; 1541–1585 `PUT /api/me/kdf-params` (45, c).
- `models/schemas.py` 140–142 `RecoverRequest.argon2_params`; 177–181 `StoredAccountKdfParams` (settings above the 256 MiB limit, stored before the limit); 200–207 "legacy NULL → default"; 222–226 `KeypairUploadRequest.argon2_params` becomes required (422 instead of 426); 279–286 `KdfParamsBackfillRequest`.
- `routers/sync.py` 507–508 and 1701 (the 426 again), `authority.py` 107–112, `unsigned_fields.py` 108–109, 446, 533.
- Caller to go with it: `src/sezam/vault/sync_client.py:256` and the desktop code behind it (other agent). The flag `stored` of the core's `account_kdf_refusal` (`core/src/kdf.rs` 65, 89) serves only this (other agent).

**Lockout check, two points.**
1. An account that has *no key material yet* rightly has NULL there. `_kdf_spread` (`sync.py` 2325–2337) and `/api/meta` read all rows, so NULL must not raise. Read the settings only where `encrypted_keypair` is set, or skip NULL in the spread.
2. `account_kdf_params` (200–207) today also turns *damaged* settings into the default ones. The device then derives a wrong key and says "wrong password". Without the default this becomes an honest error of the server, not a guess. That is better than today; it needs one test.

Tests: `test_legacy_account_kdf_review_n2.py` (243 lines, 6) and `test_old_client_kdf_params_n2b.py` (65, 2) lose their subject; check first that a test of "the settings of the account travel to every device" stays elsewhere. Documents: TECHNICKA 1993, 2252; AUTHORITY_MAP 33.

**Short `SEZAM_HMAC_SECRET`**, 20 (c): `config.py` 28–44 `require_hmac_secret(has_accounts)` lets a server that already has accounts start with a secret under 32 bytes; `main.py` 350–353 asks the database for it; comment `config.py` 133–134. It becomes two lines in `from_env`. Lockout check: a restore on another machine with a **new** secret works (16.7 of the documentation says so), a too short one stops the start with one clear sentence and touches nothing. Test: `test_r18_l4_short_hmac_secret_upgrade.py` (46 lines, 4; the one for a new installation stays).

### D. Old wire forms and optional fields — about 165 lines with `auth_salt`, only now

| Where | What it is for | Lines |
|---|---|---|
| `routers/sync.py` 104–123, call 551 | 426 for a change that names its base by number only (an app from before the base hash). `_builds_on` refuses such a change anyway, as a conflict. `base_version`/`base_payload_hash` stay optional: a new item and keys and envelopes send none. Test: `test_r16_old_client_base.py` (62, 1) | 21 (c) |
| `routers/recovery.py` 266–273, 89–90; 312, 319; 332; `schemas.py` 481–483 | Recovery blob without `key_epoch`, rows from before the columns `key_epoch` and `log_seq`. The field becomes required, both columns NOT NULL. Tests: `test_blob_without_its_epoch_is_refused` (becomes a 422), `test_legacy_blob_without_epoch_is_stale…` | 16 (e) |
| `routers/recovery.py` 47–66 route `POST /api/org-recovery/store`, 141–157 `_store_recovery_blob`; `authority.py` 243–250; `unsigned_fields.py` 333, 531 | A second way to do the same. Since 3.1 desktop and page send the blob inside `/api/sync` (`PushRequest.org_recovery`; page 12085, `org_recovery_server.py` 178). **No program calls the route** (searched in src, page, phone); only tests and `tests/key_changes.py:31` do. `check_recovery_blob`, `write_recovery_blob`, `WrongStoreProof` stay, `/api/sync` uses them. The tests that go through the route (`test_lone_admin_org_recovery`, `test_org_recovery_store_gate`, `test_org_recovery_blob_epoch_3b`, `test_org_recovery_epoch`, `test_inv2_voided_recovery_key_rewrap`, `test_review10_single_admin:281`, `test_server_spec:1296`) keep their promise and must be pointed at `/api/sync` | 48 (c) |
| `routers/users.py` 301–302, 310–317 (parts), 329–331; `routers/auth.py` 558–560 | Archived identity keys without a certificate, "uncertified legacy rows are omitted". Columns `successor_signing_pk`, `rotation_signature`, `retired_seq` of `user_key_archives` become NOT NULL (two places insert: `sync.py` 1489 and `identity_archives.py` 70; check first that both always give all three). The whole table goes with 4.5b/4.6b | 10 (e) |
| `routers/sync.py` 1766, 1779, 1807; `routers/sync_held.py` 55 | `object_type != 'key_archive'`: a type no request can carry (`SyncObject.object_type`). Two tests name it: `test_r15_rekey_landed_on_server.py:48`, `test_review8_full_snapshot_below_gc_floor.py:37` | 4 (c) |
| `routers/sync.py` 2173, 2180, 2182 | `signature_user_id`, `client_signature`, `write_policy` empty in the row. Every insert writes them; check, then NOT NULL | 3 (c) |
| `routers/users.py` 445–458, docstring 8; `authority.py` 163–166; `unsigned_fields.py` | `PATCH /api/users/:id/rotate-keys`, always 410, "no client calls it". Tests `test_identity_rotation.py:235`, `test_server_spec.py` 2126–2145; TECHNICKA 1635, 2259; SPEC_v15 241–245, 1032; AUTHORITY_MAP 45 | 19 (c) |
| `dependencies.py` in `issued_before_account` (~140–157) | Tokens without `iatm`. The function itself serves the restored server and goes with 4.6b | 4 (e) |
| `team_log.py` 279–287, 313–318 | Records under rules 1 stored by an older server (`rules_outdated`, `todays_rules`). The field `v` stays, and so does a refusal of a version the server does not know. Goes together with the core (other agent); the log of the first release then knows **one** version | 15 (e) |

**`auth_salt`** — 25 lines in the server (e) and about 10 in the programs: the server stores it and shows it in `/api/meta`; **no program reads it**, all three only send it (desktop `onboarding.py:72`, `key_change.py:473`; page 1976, 2171, 8267; phone `auth_service.dart` 3539, 3825, `sync_service.dart` 4017). Server: `schemas.py` 220, 606; `sync.py` 1398–1435, 1707, 2371–2414; `auth.py` 1512–1519, 1684, 1706; `team_changes.py` 45, 59, 292; `database.py` 41, 81; `unsigned_fields.py` 119. It can go in one stroke only because no older program has to be answered, and it must go **before** 4.1 part 3, which would otherwise put it into the numbered login record (p41 §4.1).

### E. An organisation of several accounts without a team log ("founder") — about 60 lines, only now

Older servers invited people without a log, so an upgraded server could hold several accounts and no log; the cached admin may then "found" it. Today an invitation and an approval need a log (`users.py` `_require_team_log`), `/auth/rejoin` needs a log that names the key, `/bootstrap` fills an empty database with one account, and a database that lost its log is not served (`whole.py`). So the state cannot arise.

- `authority.py` 312–327 `no_log_founder` goes; `team_admin` without a log = the cached admin and `lone_account`. **`lone_account` stays** (8 lines): it is the guard that nobody is admin of two accounts without a log. Also 136–137, 346–348 (`CACHE_READS`).
- `dependencies.py` 116–119, 135, 271–279, 286–291 (`require_admin_or_founder` → `require_admin`).
- `routers/users.py` 29, 189, 191; `team_log.py` 256–259 (`_is_admin_here` → `team_admin`), 518–528 (the genesis takes the admin role from other accounts: there are none); `routers/sync.py` 705–709 `admin_code` with its uses 845, 886, 894, 898; `personal_tree.py` 48 (the whole file goes with 4.2a).

**Lockout check, the one to read twice.** `sync.py` 834–835 speaks of "the founder's device, no admin while the server had lost the log". That was a real case before s1: several accounts, the log gone, and the founder's device puts it back. Since s1:
- a database that lost only its log is **not served** (`whole.check`: the recorded end is missing); the operator restores the whole backup;
- a whole backup from before the log was founded holds **one** account, because an invitation needs a log: `lone_account` answers;
- an empty server filled again by `/bootstrap` holds one account, and the others come back through `/auth/rejoin` only after the log is back.

So nobody loses a way in. But the random model still plays the first case: `test_sync_state_machine.py` 5766 `operator_loses_the_log` empties only `team_log` in a server in memory that never looks whether it is whole. Its own comment (5783–5789) says it stands for "the server that lies" since s1 and was to stay until step 5. A lying server does not need the founder branch of an honest one, but the model settles only because our server lets the founder put the log back. Five more test files call the rule (`test_r13_refused_envelope_waits_for_the_log`, `test_r13_phone_sign_in_waits_for_the_log`, `test_r13_refused_grant_of_a_removed_member`, `test_r13_d15_sa_lost_rekey_record`, `test_r13_handover_signs_the_record_a_forger_signed`). So the rule goes, or becomes "the server refuses, the operator restores the whole backup", in the **same** package as E. If that is too much before step 5, take E out of the first server package and do it with step 5 or 4.6b; nothing else in this list depends on it. (With the rule goes its line about `vault_team_log_copy`, a table that no longer exists.)

**Tests.** The fixture `tests/legacy_org.py` (58 lines) is used by `conftest.py` and 15 test files. Whole files that lose their subject: `test_r18_m3_admin_waits_for_log`, `test_review11_personal_root_old_server` (a server older than TL7), `test_r18_m2_gui_team_log_init`, `test_team_log_migration` (267 lines, mostly), 4 of 5 in `test_r17_s6_no_log_lone_account`. In the others the old organisation is only the set-up and must be made the normal way (log, then invitation): `test_review13_tombstone_parent`, `test_review11_lone_admin_without_log`, `test_review9_desktop_tree_authority`, `test_review9_team_log_restore`, `test_s6_members_need_team_log`, `test_r13_member_push_reports_no_audit`, `test_r18_h2_prejoin`, `test_review14_team_log_restore_forged_genesis`, `test_review10_team_queue`, `test_team_log_desktop_changes`, `test_r17_r9c_desktop_e3`. The clients' answer to `team_log_required` and `sezam team-log init` over existing members belong to the other agents.

### F. Collected delete marks, the floor and the answer 410 — about 65 lines beyond 4.1 part 1

p41a (30e00a9) has already removed the clean-up itself (`main.py` 123–255, the setting, the clock; 160 lines). On the order of its design it **keeps** the table, the floor and the 410 "until 4.7, because old databases need them", and wrote new code and tests around them. With the clean start no database ever had a collected mark, so the rest goes at once:

- `routers/sync.py` 1169–1192 (24, c) the look into `collected_objects`; in p41a also `collected = None`, the `if collected is not None` and the second argument of `_number_allowed` (1188–1214 there), which becomes 0;
- `routers/sync.py` 1738–1744 and 1751–1757 the floor and the 410 (14, c), 1840;
- `models/schemas.py` 583–586, `errors.py` 44–46 and 78, `database.py` 265–267 (`gc_floor_seq`, `gc_clock_*`), 284–292 (table), 701, `whole.py` 116, 120, 125 (`last > floor` becomes `last > 0`), `unsigned_fields.py` 203, 508–512, 688–691, 719–729;
- in p41a: `tests/legacy_gc.py` (58, "a database an older server cleared of its delete marks"), `test_an_old_setting_for_the_clean_up_stops_no_server` in `test_marks_stay.py`, and the comments in `database.py` 261–288.

**Lockout check.** The server may go first, without the clients: desktop, page and phone all read a missing `gc_floor_seq` as 0, and no program needs a 410. Two things hidden behind the word stay: `full_resync` with `since=0` (a new device, a restored server), and the delete marks themselves, for ever (R7).

**Tests that lose their subject only now.** In p41a these import `tests/legacy_gc.py`: `test_gc_revival_not_equivocation_sm8`, `test_handover_rekey_collected_trash_sm18`, `test_identity_rotation_envelopes_past_gc_floor_sm57`, `test_identity_rotation_past_gc_floor_sm54`, `test_inv3_replay_over_tombstone` (part), `test_key_change_past_gc_floor_sm40`, `test_landed_change_of_detached_dek_sm64`, `test_r13_i19_held_delete_the_server_collected`, `test_r13_phone_edit_of_a_collected_item`, `test_reattached_folder_moves_back_sm51`, `test_restore_over_rewritten_tombstone_sm56`, `test_review8_full_snapshot_below_gc_floor`, `test_revive_above_own_sent_version_sm18`, `test_revoked_envelope_resent_r5s5`, `test_same_version_after_gc_sm20`, `test_tombstone_after_gc_sm21`; and one place each in `test_sync_conformance` (403), `test_sync_state_machine` (4140: the model's action), `test_sync_s1_version_identity`, `test_integration_client_server` (523). Without that import: `test_tombstone_gc_orphans_r5k1` (p41a keeps a part), `test_review8_phone_snapshot_below_gc_floor` with `mobile/test/phone_snapshot_below_gc_floor_test.dart`, `test_r12_410_pull_learns_the_server`, `test_r11_phone_gc_410`, `test_web_gc_checkpoint_r5v4`, `test_keep_server_tombstone_of_collected_folder`, `test_r13_i25_member_holds_a_collected_delete`, and single tests in `test_r11_web_rollback_one_reply` (115), `test_r11_rollback_one_reply` (159), `test_review2_server_mariadb` (167). For each the builder reads the promise first: several say "two devices deleted or rewrote the same item under one number", which stays true without the clean-up and needs a new set-up, not the bin.

About 40 entries of `scripts/mutants.py` name these files (102, 104, 1617, 2652–2839, 11295–11365).

Clients and core (`sync_reask.py`, `against_held`, `next_cursor`, the phone's `collectedObjectCode`) belong to the other agents; the server part does not wait for them. Documents: TECHNICKA 1229–1233, 1364, 1391, 2216, 2314, 2607, 2884; ZNAME_OBMEDZENIA 120 ff., 219–243, 498; SYNC_SINGLE_SOURCE 98–100, 141–144, 204–213.

### G. `write_acl` made again at every start — 27 lines (c), only now

`team_log.py` 177–198 `rebuild_write_acl` (22) and `main.py` 354–358 (5). It cleans rows that d70aba5 wrote from an envelope. Today only the log writes the table, in the same transaction. Lockout check: a restored database brings its own `write_acl` with its own log, both from one backup. The loading of the log before the first request, which this call does by the way ("the first requests of a fresh worker each waited for it"), is already done by `whole.check` at the start.

The table itself and all that writes it goes with **4.2a (a2, a4)**, no longer "with 4.7".

### H. Dead, though not old: nobody uses it — about 45 lines (e), only now

Not for an old version, but the table definition is written anew once, and after the first release each of these costs a numbered step.

| Where | What |
|---|---|
| `config.py` 79, 157 | `SEZAM_SHARE_EXPIRY_CRON_HOURS` is read and used nowhere |
| `config.py` 118, 120 | `challenge_max_per_ttl`, `revoked_token_cleanup_seconds`: used nowhere |
| `database.py` 203–208, `main.py` 45–48 | table `auth_challenge_limits`: only deleted from, never written. `test_server_spec` 339, 567, 968, 1004, 1016 |
| `schemas.py` 119–120 | `LogoutRequest` |
| `database.py` 297–298; `sync.py` 624; `auth.py` 348, 474; `team_changes.py` 295 | `sync_state.last_push_seq`, `last_pull_seq`: always 0, never read. `last_activity` is written (`auth.py` 734, `sync.py` 1336), never read |
| `database.py` 51; `users.py` 264; `sync.py` 1586, 1641 | `users.key_reset_by`: written, never read. `allow_key_reset` writes no audit line, so today this column is the only trace of who allowed it, and it is emptied when the reset is used; drop it, or let the audit say it |
| `audit.py` 63, 82, 90; `routers/audit.py` 148, 168, 216, 232, 241; `schemas.py` 710; `database.py` 172; `unsigned_fields.py` 295, 641; page 13854, 13871–13872 | `server_audit.commit_seq_range`: always NULL, shown by the page as empty. `test_r12_one_current_schema.py` 75 and `test_review2_server_mariadb.py` 269–282 use it as the example column and need another; `test_review2_server_medium`, `test_review_server_medium` and `test_server_spec` name it too |

---

## List 2. Looks old, must stay

| Where | Why it looks old | The case it serves |
|---|---|---|
| `upgrade.py` engine; `whole.py` `NEWER`, `STOPPED`; `backup.py` 346–359 and 231–235 ("not checked" for a backup of an earlier version); `restore.py` 76–78 | numbered steps with no step left | every server **after** the first release that is one release behind, and the way back from an upgrade |
| `database.py` 516–535 `_create_tables` | "finish an unfinished database" | the first start was killed |
| `team_changes.py` `_newer(since_ms)`, `put_back`, `sum` | lines the database does not know | a restored backup or disk image; a damaged line |
| `routers/auth.py` `_trusted_entries`, the string form (940, 949–950) | "the older format" | **new accounts**: bootstrap 341, rejoin 469 and register `users.py` 164 still write exactly this form. May go only if those three write the dictionary form first (then 4 lines) |
| 426 as an answer; `OUTDATED_…` texts of the clients | "update the app" | a program one release behind after the first release. The two uses in list 1 go, the clients' understanding of 426 stays |
| `KEY_RETIRED`/`KEY_ROTATION` scopes, `kcur`, `_readmission_rotation`, `identity_archives.py`, `issued_before_account`, `/auth/rejoin`, the reseed half of `/bootstrap`, the log restore route with its `_refuse_*`, `ai_policy.py` 139–162 | repairs from the time of many failures | a restored server today. They go with **4.5b, 4.6a, 4.6b**, not before: until then they are the only way back |
| `_signed_by_rotated_key` (409), `STALE_KEY_EPOCH`, `key_material_hash` (`sync.py` 1812 ff., `schemas.py` 113, 573–576) | second forms of "your keys are old" | a device whose password or keys are behind. 4.1 parts 3 and 5 replace the last one by the number |
| `key_vouchers.py`, `retired_seq` | bound to old identity keys | a former key's signatures; goes with 4.5b |
| `check_token`, `commit_log`, a `None` token | "a server without tokens" | also the answer of a restored server that does not know the number asked for |
| `write_policy`, `scope`, `access_level` = None | "the client omits it" | today's clients do omit them for the types that have none |
| `SyncObject` type `dek_archive` | an old name | the desktop still sends it (`sync_collect.py` 229–235) |
| `DELETE /api/users/:id`, `sync_held.py` | a second way | in use until 3.3 and later |
| `lone_account`, `_require_team_log` | "without a log" | the first admin before the first invitation: today's normal beginning |
| p31s: a bad public key in the log is taken by the replay, refused in a request | looks like tolerance for old data | one bad record must not shut out the whole team |
| `compose.yaml` `sezam-api-data-init` | repair of ownership | the `./backups` folder that Docker makes as root on a new machine |
| `SEZAM_BOOTSTRAP_DISABLED` | an old switch | today's servers until 4.6b |

`Dockerfile` and `requirements.in`: nothing old found.

---

## List 3. Doubtful

1. **`users.renamed_from` and the login under the old name.** `routers/auth.py` 565–607 (43, c), calls 670–677 and 701–703; `schemas.py` 107–109; `database.py` 55; `authority.py` 355; `unsigned_fields.py` 82, 588–590, 742–743; the clients' code that stores the new name; `test_renamed_account_login.py` (143, 6 tests), `test_renamed_account_rotated_n8.py` (141, 6). Today only accounts renamed by B get there. But p44 §2.5 step 4 wants it for a name that is taken after a new start ("Dana 2"). *Decides:* 4.4 s2. **Keep until then**; if s2 finds another way, about 55 lines go.
2. **First setup and registration in two requests** (account first, keys later): `routers/auth.py` 103–196 (abandoned bootstrap), 610–639 (`registration-resume`, phone only), 1432–1538 (`PUT /me/keypair`), `users.py` 124–154, `config.abandoned_bootstrap_seconds`, `SEZAM_BOOTSTRAP_RESET_ANY_NETWORK`, `sync.py` 1619–1620, `recovery.py` 116–117; about 300 lines (e). Not for old data: all three programs still work this way. One request is planned with 4.5b/4.6b. *Decides:* whether the coordinator wants it earlier; it is a change of behaviour, not a clean-up.
3. **`user_key_material_archive`** and `POST /api/me/key-material-archive` with `/purge`: about 140 lines (e) in `routers/auth.py` ~1586–1741 (not `_lock_probe_slot`), `sync.py` 1386–1420, `main.py` 79–90, `config.key_material_archive_days`, `database.py` 74–85; `test_key_material_archive_access.py`. No program calls it. Since s2 the information file `team-changes.log` holds every login record. It touches the user's fear, so not by the way: *decides* the coordinator, after 4.1 part 3 has the numbered login record with `restore --old-password`. Then it is a second store of old passwords with no reader, and I would remove it.
4. **`PATCH /api/users/:id/reactivate`** (`users.py` 521–565, 45) and **`PATCH /api/share/:id`** (`share.py` 365–394, 30): no program calls them. Not old. *Decides:* whether 3.3 or 4.5 plans a use; I found none in the designs.
5. **`share.py` 159–163 and the `None` branch 326–331** (8 lines): a stored PIN hash that cannot be used. Creation checks the hash already, so only an old row or damage gets there. *Decides:* whether "locked" or a plain error is wanted for a damaged row. Small; may stay.
6. **The first number of the schema**: 0 with empty `STEPS` (no line more), or 1. With 0 a developer's test database of today (number 1) is told "a newer Sezam made this database". That is a wrong sentence but nothing happens to it. I would take 0.
7. **`v` of the log and `Sezam-Rules: 3` with 426** (p44 §4): for programs from before the release not needed. For later releases one simple check is needed: "this program is too old for this team". *Decides:* the core agent's list and 4.4 k. One version number at the first release, one check.
8. **NOT NULL** for `vault_objects.client_signature`, `signature_user_id`, `commit_seq`, `server_audit.request_hash`, `user_key_archives.authorization_signature`: I did not follow every insert. *Decides:* a grep of the inserts and one MariaDB run.
9. **When E goes** (the founder without a log): now, or with step 5 or 4.6b. *Decides:* how many programs of the random model stop at `operator_loses_the_log`; one run of the model after the change says it. The state itself cannot arise on an honest server.
10. **p42 §1.1 "line a"** (the exception for vaults whose keys were not bound) may never have to be built. *Decides:* the agent for 4.2.

---

## What the builders no longer carry along, if this goes first

- **4.1 part 1 (p41a, running now).** Its design kept `collected_objects`, the floor and the 410 for old databases: p41 §3.2 (last lines), §8 points 1–4, §10 no. 11. All void. The cheapest moment is before its tests on `legacy_gc.py` are reviewed.
- **4.1 part 3 (login record).** No empty KDF settings, no `auth_salt`, no lines without `sum`. New columns go straight into `SCHEMA_SQL`: **no numbered step before the first release, in any package.**
- **4.2.** No rebuild of `write_acl`; the table ends in a2/a4; the upgrade list of p42 §8.3 is empty; no `admin_code`, no founder branch in `personal_tree`.
- **4.3 (c1).** No row for 410, no test "old database with collected marks" (p43 lines 25, 37, 318, 324–325, 383).
- **4.4 (s1, s2).** No step 2 in `upgrade.py`, no columns added to an older backup by the restore, no step 6 of `take_start` (p44 §2.5: `write_acl` again), no "collected_objects survives a start", no section on old programs.
- **3.3.** Of p33 §7 "an old vault with something half done" and "what an old program sees". 3.3a and b touch `users.py`, `team_log.py` and `sync.py` exactly where E goes, so E first saves a merge.
- **3.2.** Nothing in the server; its trees only carry entries of `unsigned_fields.py`.
- **4.5, 4.6.** Unchanged, except that the tables they delete need no `DROP` step.
- **4.7.** No server part is left.

**Order.** One small server package after p41a and p31s are joined (both change `schemas.py`, `sync.py`, `database.py`), before 4.1 part 3, 4.2 a2, 3.3 and 4.4 s1/s2. Inside it: F and G first (they free the most for others), then A, B, C, D, H, and E last, because it alone needs a change of the random model. `auth_salt`, `PUT /kdf-params` and the KDF fields need the clients in the same package. For the server alone C and D may go first: today's clients send the settings and both parts of the base.

**Shared lists to change with it:** `authority.py`, `src/sezam/authority.py`, `docs/AUTHORITY_MAP.md`, `unsigned_fields.py`, `tests/schema_double.py`, `docs/METRICS_RATCHET.json`, `scripts/mutants.py`.

## Sums

| | Lines of server code |
|---|---|
| A upgrade, old end of the log | 56 (e) |
| B names | 48 (c) |
| C KDF settings, secret | 120 (e) |
| D wire forms, second route for the recovery blob, `auth_salt` | 165 (e) |
| E founder | 60 (e) |
| F ledger, floor, 410 (beyond p41a's 160) | 65 (e) |
| G rebuild of `write_acl` | 27 (c) |
| H dead | 45 (e) |
| **List 1** | **about 590 (e)** |
| List 3, if all of it goes | about 580 more (e), of it 300 the setup in two requests |

Test code that loses its subject: about 2,500 lines in whole files (e), a part of it only after its promise is moved to a new set-up, plus rewritten set-ups.

## Not checked

- No test was run and nothing was tried out; that a database of today still starts after list 1 is a conclusion from reading.
- The bodies of most tests: I read names, headers and the places quoted. "Loses its subject" must be confirmed test by test.
- The long documents: only searched, not read through (TECHNICKA, ZNAME_OBMEDZENIA, SPEC_v15, PRIRUCKA).
- Callers were searched by text in `src`, `web/static/js/app.js`, `mobile/lib`; a path put together at run time would have been missed (I saw none).
