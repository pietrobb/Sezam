# Package X and L1: what happens to every saved seed and every saved program

Written 29 December 2026. Read and measured in p41a (50f5213). `V/` is `src/sezam/vault/`. "SM 7349" is a scripted test in `tests/test_sync_state_machine.py` at that line of p41a. "(e)" marks a guess. The files `property_seeds.txt` and `property_programs.json` are the same in p31s, p32, p32ph and p32pg (p32pg changes the text of one comment only).

The part about the core, the server and the steps of the random test is `x.core-server-random.md`.

## 1. The short answer

A **seed** is a packed string of random numbers. It picks steps by their place in the list of steps. Take one step out of the list, and *every* seed of the random test plays something else. A **program** is a list of named steps. It breaks only if it uses a step that is gone.

| what to do | seeds | programs | which seeds | which programs |
|---|---:|---:|---|---|
| stay as they are | 0 | 18 | - | 9, 11, 15, 36, 60, 72, 74, 81, 85, 86, 104, 105, 106, 107, 108, 119, 120, 121 |
| record again without the steps that go | 0 | 7 | - | 28, 35, 54, 57, 58, 75, 97 |
| write down as a scripted test (section 5) | 2 | 4 | 15, 59 | 51, 52, 61, 62 |
| delete: a scripted test that stays holds the finding | 19 | 25 | 4, 5, 6, 7, 16, 17, 18, 22, 33, 34, 35, 36, 41, 52, 55, 65, 67, 68, 69 | 3, 4, 7, 8, 10, 26, 29, 31, 32, 45, 48, 50, 55, 70, 73, 78, 82, 84, 89, 90, 99, 100, 103, 133, 134 |
| delete: nothing holds it, but its code goes in 3.3b | 2 | 2 | 21, 32 | 16, 135 |
| delete: happens only after a clearing (L1) | 3 | 6 | 19, 26, 62 | 1, 18, 37, 38, 39, 41 |
| delete: only the random test itself was wrong | 5 | 1 | 23, 27, 58, 64, 70 | 5 |
| delete: judged only the restore route, which goes | 11 | 0 | 9, 10, 11, 12, 14, 28, 37, 38, 61, 71, 76 | - |
| delete: happens only after a loss (X) | 29 | 72 | 8, 13, 20, 24, 25, 29, 30, 31, 39, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 56, 57, 66, 72, 73, 74, 75 | 2, 6, 12, 13, 14, 17, 19, 20, 21, 22, 23, 24, 25, 27, 30, 33, 34, 40, 42, 43, 44, 46, 47, 49, 53, 56, 59, 63, 64, 65, 66, 67, 68, 69, 71, 76, 77, 79, 80, 83, 87, 88, 91, 92, 93, 94, 95, 96, 98, 101, 102, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132 |
| **all** | **71** | **135** | | |

So 69 of 71 seeds and 106 of 135 programs are deleted, and nobody has to record a seed again: it cannot be done, and it would not help (section 2).

**Do these things first, in this order:**

1. Write the five new tests of section 5 (W1 to W5). Their cases are alive today and no scripted test holds them. W1 must be there before X, W2 before L1.
2. Give the four mutants of section 6 a new home.
3. Shorten the seven programs (the steps to cut are in the table; I ran all seven shortened: green, and so are the tests that load them).
4. Then delete. `tests/property_seeds.txt` ends up empty. Leave the file with its heading: the next random failure needs a place.

**Two rules for whoever takes steps out:**

- `server_backup` must stay a rule of the random test. Six of the 18 programs that stay use it (86 and 104 to 108).
- The trigger `gone` of `server_lies_into_full_resync` can go without a trace: none of the 25 programs that live on uses it.

## 2. How I decided

- **The seeds have drifted.** I replayed all 60 seeds of the random test on today's tree and wrote down the steps they really take ("steps today" in the table). Many no longer do what their comment says: 21 and 32 create one item and stop, 19 changes the keys once and stops, 24 and 25 clear marks once and stop. All 60 are green. A green seed says nothing about its old finding.
  28 of the 60 take a step of X, 29 clear marks, 14 do both, 17 do neither.
- **The programs.** 117 of the 135 use a step that goes: 104 a step of X, 54 a step of L1 (counting the trigger `gone` and the lie `gc_floor`), 41 both. 18 use none.
  I cut those steps out of 26 programs and ran them: all 26 still fit and are green. "It runs" is not "it guards", so for 12 of them I switched the repaired fault back on in memory, one place each, chosen by me. **Only three turned red: 9, 10 and 35.** The other nine (3, 4, 7, 16, 19, 28, 70, 134, 135) stay green even at full length: other repairs have covered the fault since, or the program no longer gets there. Where the table says "Measured", it is this.
- **Not measured:** the other programs' faults. There I read the commit that added the program, its tests, and the code.
- A test is named as a holder only if it lives on after X and L1, as far as `x.tests-1.md` and `x.tests-2.md` say. If it goes, the table says so.

## 3. The seeds (`tests/property_seeds.txt`), all 71

*who*: TL = random test with the team log, 2A = with a second admin, inv2 = `test_inv2_restore_within_append.py`. *owed n* = story n in section 4 of `x.tests-1.md`; section 7 below has the list.

| line | who | steps today | its comment (shortened) | what a person felt | a scripted test that holds it | do |
|---:|---|---:|---|---|---|---|
| 4 | TL | 3 | mutant "not_admin" off on server and client (R15 #429) | A member who is not the admin signs a team change; with the check switched off everybody believed it. | SM 8460 `team_log_under_attack` (tries every forgery; its text names this rule) | delete, held |
| 5 | TL | 3 | the same mutant, second blob | As 4. | SM 8460 | delete, held |
| 6 | TL | 3 | the same mutant, only in the client | As 4, in the program alone. | SM 8460 | delete, held |
| 7 | TL | 19 | mutant R8, "A holds a forged 'grant self' record" | As 4. While it was made, a second fault was found: a share made before the team log blocked every push after new keys. | SM 8460. The second fault cannot come back: shares outside the log are gone (d5c8b60 deleted path and test) | delete, held |
| 8 | TL | 2 | "B stays on 'went back' after A put back its shorter copy" | Two computers of the admin after a loss: one puts back less than the other knew, the other never syncs again. | none that survives | delete, **owed 29** |
| 9 | inv2 | - | inv2: the main path may end an append between two key changes | The judge was too strict. | - | delete, **owed 7** |
| 10 | inv2 | - | inv2: the restore took a re-add with new keys | A restored log could contain something the ordinary door refuses. | - | delete, **owed 7** |
| 11 | inv2 | - | inv2: backup older than a member's new keys, then removed and added again | The honest history was refused: a lockout. | - | delete, **owed 8** |
| 12 | inv2 | - | inv2: the rules' version changed inside one author's records | The judge. | - | delete, **owed 7** |
| 13 | TL | 7 | "does not replay: record 7 bad_prev", B's own new keys lost by a restore | A computer that made new keys never syncs again after the loss. | none that survives | delete, **owed 10** |
| 14 | inv2 | - | inv2: A gave the role to B on keys the backup lost | The role could go to somebody on keys his account does not have; then nobody leads the team. | `test_counterexample_the_admin_role_to_a_rotation_the_server_lost` (goes with the file) | delete, **owed 10** |
| 15 | TL | 8 | "a pull brought an envelope on a key the server left out of it; the batch failed" | A lying server keeps one key back but sends a share sealed with it: that device can never pull again. | SM 7575 is near (keys and items, not a share) | **write down: W3** |
| 16 | TL | 8 | "B withdrew on a 409 the grant A had put in the log and refused the log for good" | Both computers of the admin give the same right at the same moment; the slower one never syncs again. Also: an item for the admin's eyes only got into a share. | `test_r16_sm6_withdrawn_taken_again::test_a_record_taken_on_the_second_try_is_not_withdrawn` | delete, held |
| 17 | 2A | 4 | "the batch went out unchecked beside C's re-key of a folder A deleted; m6 lost it" | Two computers make a new key for one folder; a member loses the folder. | `test_r16_rekey_meets_server_first::test_a_rekey_whose_pull_failed_is_not_sent_beside_another` | delete, held |
| 18 | TL | 6 | "m6 took the admin role, re-keyed ... without sealing to itself ... and lost them" | A member who is admin for a week locks himself out of his own folders. | `test_team_log_web_rekey::test_the_admin_with_access_of_its_own_seals_the_new_key_to_itself_too` | delete, held |
| 19 | TL | 1 | "B took A's edit in the reply of a GC floor lie; the oracle took it for the lie" | Only the machine was wrong. The lie itself ends with L1. | SM 6595 (goes with L1 too) | delete, L1 |
| 20 | TL | 4 | "after restores and full resyncs no device held this account's envelope to revoked m6" | A removed person keeps a key that opens living items, after two losses. | none that survives | delete, **owed 18** |
| 21 | 2A | 1 | "A's abandon re-key raised KeyEpochStale" | The command `abandon-rekey` crashed on a computer that had not heard of the new keys. | none for the command (the repair is at `cli.py:2814`) | delete, code goes in 3.3b |
| 22 | TL | 9 | "C's revoke of m6 stayed pending ... A then could not decrypt" | The admin removes somebody who was admin for a week and made a folder's key: nobody opens the folder any more. | `test_r13_i21_queued_removal::test_the_keys_she_made_as_the_admin_are_read_before_she_goes` | delete, held |
| 23 | 2A | 2 | "a made-up check_token sent it into a full resync, which re-wrapped v1 copies at v2" | Only the machine was wrong. | SM 6618 (lying full resync after recovery with printed shares) | delete, the machine |
| 24 | TL | 1 | "A rotated, server restored, other-genesis lie; A's pull got 401" | A computer with new keys cannot sign in after a loss. | none that survives | delete, **owed 13** |
| 25 | TL | 1 | "A rotated twice (second failed after), server restored; 401" | As 24, with two changes. | none that survives | delete, **owed 13** |
| 26 | 2A | 4 | "revoked member m7 holds the key of live objects" | The clearing had taken a folder from the computer that removes somebody; another computer sent the folder back under the old key. | SM 7501 (its sister; goes with L1) | delete, L1 |
| 27 | TL | 5 | "a refused forget-pin changed the log copy" | Only the machine was wrong: the copy had caught up, which is right. | - | delete, the machine |
| 28 | inv2 | - | inv2: the restore took a member.add the normal path refuses | The judge. | - | delete, **owed 7** |
| 29 | TL | 2 | "m6 has an envelope of a folder's current key the log gives them no access to (two log losses)" | A share from the time without a log. That path is gone (S6.2). | - | delete, **owed 23** |
| 30 | TL | 4 | "m6 refused A's object signed by the key the put-back log retired" | Only the machine was wrong; a member waits until the admin's other computer has synced. | - | delete, **owed 10** |
| 31 | TL | 13 | "W's move the restore took was held only by the browser the user then left" | Only the machine was wrong. | - | delete, **owed 15** |
| 32 | 2A | 1 | "A rename lost without a conflict after B org recovery" | I rename a folder, then delete it, unsent; my colleague deletes it too. My waiting re-key is dropped and the new name is gone without a word. | none. The repair (73d403b, R16-N23) stands in `V/rekey_abandon.py`; without a waiting re-key the ordinary pull decides two deletes | delete, code goes in 3.3b |
| 33 | TL | 19 | "B full resync waits for a new key / CryptoError" | "Download again" stopped for ever: my own text, sent just before somebody made a new key for the folder, was dropped or could not be sealed. | `test_rekey_missed_write_reseal_run134` (3 tests), `test_web_own_write_before_rekey_sm74` (1), `test_r13_d14_sa_item_below_a_resealed_folder` (2) | delete, held |
| 34 | TL | 19 | "full resync waits; revoked m6 holds key of a live object" | As 33, seen from the side of the removed person. | as 33 | delete, held |
| 35 | TL | 4 | "gate 35" (no more text) | Three faults of one night: a waiting re-key missed one row; another person's item below a folder I deleted stayed alive under a removed person's key; a text was saved that the log does not allow. | `test_reseal_ownership_rules::test_another_writers_item_below_a_folder_deleted_here_goes_to_the_trash_on_the_current_key`, `test_review13_handover_rekey::test_a_former_admin_still_pushes`; the waiting re-key itself goes in 3.3b | delete, held |
| 36 | TL | 4 | "gate 35", second blob | As 35. | as 35 | delete, held |
| 37 | inv2 | - | inv2: A added C again on keys the backup lost | The judge. | `test_counterexample_a_re_add_on_the_members_own_lost_rotation` (goes) | delete, **owed 10** |
| 38 | inv2 | - | inv2: a re-add of an id with no account crashed the judge | The judge. | - | delete, **owed 10** |
| 39 | 2A | 16 | "after a reseed and a web move the page showed an item it could not open" | The page kept an old picture of a change that had been sealed again. | none that survives; without a loss the page draws after each pull (e) | delete, **owed 17** |
| 40 | 2A | 21 | "after a log loss and the other-genesis lie, a reload restored set-aside changes" | Only the machine was wrong: the page kept the changes waiting. | - | delete, **owed 15** |
| 41 | TL | 24 | "a former admin's tombstone was refused on pull, the item stayed live" | An item deleted by somebody who was admin for a week stays visible everywhere, unreadable. | core `core/tests/authority_tombstone.rs::a_tombstone_sealed_with_its_authors_own_key_stays_applied_after_the_next_key` | delete, held |
| 42 | 2A | 14 | "A's re-key ... waits in A's copy the restored server lost (INV-6 oracle)" | A folder's new key is known to one computer only. | none that survives | delete, **owed 17** |
| 43 | 2A | 14 | "B's grant raised a bare CryptoError while A's re-key waits" | As 42: sharing crashes. | none that survives | delete, **owed 17** |
| 44 | 2A | 22 | "a move raised CryptoError: the withdrawal came without the re-key the restored server lost" | As 42: moving crashes. | none that survives | delete, **owed 17** |
| 45 | 2A | 21 | "B could not read F1's items: the withdrawal came without the re-key" | As 42: reading. | SM 7349 holds the part a lying server can do alone | delete, **owed 17** |
| 46 | 2A | 10 | "B's own handover re-key rebased onto a key whose envelope the withdrawal took" | As 42: the push crashes. | none that survives | delete, **owed 17** |
| 47 | 2A | 8 | "as @46, through a lie in BootstrapStatusResponse.needs_setup" | As 46. | none that survives | delete, **owed 17** |
| 48 | 2A | 23 | "W: cannot sign in ... REJECT audit" | After a refill nothing under a former admin's key came back. | `test_review13_handover_rekey::test_a_former_admin_with_write_access_gets_the_new_key` holds the ordinary half; it uses a rejoin once, take that out | delete, **owed 17** |
| 49 | 2A | 11 | "KeyError: DEK not found" | "Download again" listed a folder's key as somebody else's; the next push broke all computers of the account. | `test_key_store_survives_full_resync` (2), `test_review6_abandon_rekey_keeps_grants::test_a_waiting_grant_keeps_its_log_records_through_abandon` | delete, **owed 17** |
| 50 | 2A | 19 | "sync did not settle in 6 rounds" | The admin held a folder's key only through a former admin; after the loss nobody sent it. | none that survives | delete, **owed 17** |
| 51 | 2A | 7 | "No authorized team envelope opens this key" | As 50. | none that survives | delete, **owed 17** |
| 52 | 2A | 6 | the same words | The admin removed a former admin while his own password change was still unconfirmed: the folder was lost. No loss was needed. | `test_r13_i21_queued_removal::test_the_keys_she_made_as_the_admin_are_read_before_she_goes`, and since 3.1 no password change waits | delete, held |
| 53 | 2A | 6 | "Invalid audit signature" | A deleted folder's name was sealed with a key held only through a share; the trash was lost with the server. | none that survives (OWED[17] says "also in the trash") | delete, **owed 17** |
| 54 | 2A | 5 | "409 Atomic batch conflict" | As 50. | none that survives | delete, **owed 17** |
| 55 | TL | 25 | "member m6 lost the shared folder" | A share that waits did not move on to the folder's new key. | `test_unsent_grant_under_retired_key_sm19` (1), `test_r13_i22_envelope_of_a_replaced_key::test_a_grant_that_waited_goes_onto_the_new_key` | delete, held |
| 56 | 2A | 6 | "reseed of empty server: parent folder deleted conflicts, never settles" | The refill stops half way. | none that survives | delete, **owed 17** |
| 57 | 2A | 19 | "C took the account keys over and full-resynced; the log lost A's re-key record" | A computer that comes later reads nothing in a folder after the log lost a record. | SM 9297 says it for the phone, but replays blob 59 (see 59) | delete, **owed 17** |
| 58 | 2A | 24 | "a tier-2 entry (dek_order lie) moved into a team folder is refused" | Only the machine was wrong: the refusal is right. | - | delete, the machine |
| 59 | 2A | 20 | "the web pull held F2 and an item back while their key was not in the log yet" | The page never showed a folder that had come a moment before its key was in the log. | SM 9297 (phone) and 9273 replay this very blob: both lose it | **write down: W4** |
| 61 | inv2 | - | inv2: the admin could not put back the honest history (printed shares made twice) | The honest history was refused. | - | delete, **owed 11** |
| 62 | 2A | 25 | "the takeover ... stopped at a 410" | Only the machine was wrong. 410 ends with L1. | - | delete, L1 |
| 64 | 2A | 9 | "A took a rotated identity over inside a lying pull and read the folder key only after the next pull" | Only the machine was wrong: `sezam pull` pulls again, the machine did not. | P36 (same shape, stays) | delete, the machine |
| 65 | TL | 24 | "A full-resynced while the server signed a held version again with a retired key" | Only the machine was wrong; with it came the way out that keeps unsent work. | `test_r11_p1_5_drop_retired_holds::test_drop_retired_key_holds_keeps_unsent_work` | delete, held |
| 66 | TL | 13 | "B's grant to m6 lost by a restore ... m6 kept the key of a live object" | A removed person keeps a key, because the server had lost the share and nobody remembered it. | none that survives | delete, **owed 18** |
| 67 | 2A | 11 | "a handover chain with an unsent change gave m7 write on a folder it never had" | Only the machine was wrong: it compared with a log the server had lost a part of. | SM 8513 `hands_the_role_over_and_back` (mutant HO1) | delete, held |
| 68 | 2A | 11 | "a handover chain after the log was lost and put back" | As 67. | SM 8513 | delete, held |
| 69 | TL | 10 | no comment. Commit d70aba5: "an 'off' on a device with stale keys reports why it is not anchored" | "AI off" on a computer that has not heard of the new keys: it is off there, but the server was not told, and nobody says so. | `test_review14_ai_off_anchored::test_an_unreachable_server_does_not_hold_back_the_brake` (**measured**: it turns red with mutant AO1) | delete, held |
| 70 | TL | 21 | "writes refused, parent folder missing" | None. The commit says itself that the case passed already before it. | - | delete, the machine |
| 71 | inv2 | - | inv2: member.keys signed as C | The judge. | 2 scripted tests in the file (go) | delete, the route goes |
| 72 | 2A | 25 | "reviewer seed 120506 (1)" | After the log was lost the admin's own new key was filed as "for his eyes only"; the folder did not open. | none that survives | delete, **owed 17** |
| 73 | TL | 25 | "reviewer seed 120506 (4)" | A share the restore took: the machine did not share it again. | `test_r12_restore_loses_a_grant_shared_again` (2, go) | delete, **owed 23** |
| 74 | 2A | 10 | "SA1: B yields the role and takes it back; DEK not found" | The interim admin cannot sync or give the role back, because the refill left a folder's older key out. | `test_r16_sm_new_admin_rebase::test_another_process_opens_the_key_the_waiting_batch_retires` holds an ordinary neighbour | delete, **owed 17** |
| 75 | 2A | 12 | "SA2: ... audit DAG record references missing parent(s)" | After a refill a member's line in the audit log hangs on a line the server lost: nobody of the team can pull. | none that survives | delete, **owed 3** |
| 76 | inv2 | - | inv2: restore by B took records the normal path refuses | The restored log could contain what the ordinary door refuses. | `test_r12_inv2_revoked_author_restore` (5, go) | delete, **owed 7** |

**Two more seeds stand inside the test file, not in `property_seeds.txt`.** The plan counts 60 seeds of the random test; it is 62.

| where | its comment | a scripted test that holds it | do |
|---|---|---|---|
| SM 9319 `phone_keeps_the_web_change` | "web change lost without a conflict" (R11-P0-1, P0-4) | `test_lost_by_server_vectors` (one table for all programs), `test_r11_web_restore_export` (1), `test_r11_web_rollback_one_reply` (4, one goes with L1) | delete, held |
| SM 9341 `phone_org_recovery_push_after_the_log_is_lost` | "org recovery push after the server lost the team log" | none that survives | delete, **owed 10** |

**SM 9297 loses its input.** `test_sync_state_machine_phone_reads_through_own_archive` finds the seed of line 59 by the first words of its comment. It goes with that line. Its second half lives on in W4, its first half is owed (17).

## 4. The programs (`tests/property_programs.json`), all 135

*steps that go*: the number is the place in the program. R = `server_restore`, L = `operator_loses_the_log`, S = `operator_loses_the_server_and_a_device_reseeds`, F = `user_forgets_the_pin`, M = `member_forges_a_restore_of_the_lost_log`, C = `gc_tombstones`, g = the trigger `gone`, f = the lie `gc_floor`.

| no. | name | steps | steps that go | its comment (shortened) | what a person felt | a scripted test that holds it | do |
|---:|---|---:|---|---|---|---|---|
| 1 | `SecondAdminMachine-seed20` | 25 | 7C 9C 13C 19C 20C 21C 22C 23C 25C | "A's held re-key was stored beside B's live key after tombstone GC; m6 could not read B's node" | Two keys for one folder, because the clearing had taken the folder from one computer. | `test_g11_second_admin_scripted_r16z` walks the same path; it uses the clearing twice and a restore once, so it goes or is cut too | delete, L1 |
| 2 | `TeamLogMachine-seed22` | 24 | 8C 14C 15C 16C 17C 18C 24L | "after the log was lost m6 kept a live envelope" | A removed person keeps a key after a loss. | none that survives | delete, **owed 18** |
| 3 | `SecondAdminMachine-sa3-rival-handover-rekey` | 10 | 2F | "C's own handover re-key lost to B's ...; the trashed entries C left never opened again" | Trash unreadable after two computers made a new key. | the key store: `test_key_store_attacks` (tks2-tks4), SM 7349. **Measured:** with the key store switched off this program stays green, whole or shortened | delete, held |
| 4 | `SecondAdminMachine-sa3-takeover-carries-old-key` | 25 | 2F | "after C took the rotation over its unsent edits never opened again" | My unsent text unreadable after I took over new keys. | `test_key_store_survives_takeover` (2). **Measured** as 3 | delete, held |
| 5 | `SecondAdminMachine-seed35` | 10 | 3C 4C 6C 7C 10S | "the reseed read the account password from the server it had just reset" | Only the machine was wrong. | - | delete, the machine |
| 6 | `TeamLogMachine-p509-made-up-member-without-log` | 9 | 2g 3L 4L 6M | "after the log was lost the made-up member's invitation came from the admin" | Only the machine was wrong. | SM 7123 (made-up member, healthy server) | delete, nobody loses a promise |
| 7 | `SecondAdminMachine-p509-sa2-restore-after-gc-rekey` | 23 | 2F 7C 16C 18g 21C | "A restores a folder whose tree the server GC'd, then B revokes m7; A and B cannot open a key" | A key the admin had only through a share is gone when its maker is removed. | `test_r13_i21_queued_removal::test_the_keys_she_made_as_the_admin_are_read_before_she_goes`; key store. **Measured** as 3 | delete, held |
| 8 | `SecondAdminMachine-p509-sa3-web-restore-waits-for-rekey` | 20 | 2F | "the web's restore of set-aside changes is refused, folder waits for a re-key" | Only the machine was wrong; the refusal is right. | 75, and the test that loads it | delete, held |
| 9 | `SecondAdminMachine-p512-handover-revoke-rekeyed-0` | 6 | none | no comment. Commit 211361a: keys a second admin holds stay with it | An interim admin made a folder's key and can never give the role back ("wait for a re-key"). | none. **Measured:** red when `_bind_team_keys_held_by_now` (`V/sync_pull.py:940`) is switched off | **stays** |
| 10 | `SecondAdminMachine-p509-sa4-rekey-batch-conflict` | 12 | 2F | no comment, same commit | The same fault: his sync ends in "Atomic re-key batch conflict". | 9. **Measured:** the same switch turns both red | delete, held |
| 11 | `SecondAdminMachine-p515-m6-sync-decryption-failed` | 6 | none | no comment. Commit c1eddc2: "leaves a deleted folder's subfolders on the old key" | A new admin removes somebody after a folder was deleted, and never syncs again. | `test_r15_handover_rekey_trash::test_the_new_admin_rekeys_past_a_deleted_folder` (near: items, not subfolders) | **stays** |
| 12 | `TeamLogMachine-p515-reseed-rekey-tombstone-unknown-user` | 22 | 21F 22S | no comment. Commit 4a55529: the refill finishes when the server lost the removed member and its folders | The refill never ends. | none that survives | delete, **owed 1** |
| 13 | `TeamLogMachine-p515-reseed-not-finished` | 20 | 20S | no comment, same commit | The refill takes its own computer for out of date and never ends. | none that survives | delete, **owed 5** |
| 14 | `TeamLogMachine-p515-resync-log-went-back` | 11 | 11S | no comment. Commit f1eadf9: the rotated device puts back every lost record | The other computer finds the log "went back" for ever. | `test_review9_retired_key_after_restore::test_the_rotated_device_puts_back_the_records_after_its_rotation` (goes) | delete, **owed 10** |
| 15 | `TeamLogMachine-p515-key-epoch-stale` | 4 | none | no comment, commit 4a55529: "passes before too, kept" | None. "AI off" after new keys. | SM 9255 | **stays** |
| 16 | `SecondAdminMachine-p518-a-push-folder-key-not-held` | 17 | 1C 2C 10C 12g 15C | "full serial SM p518" (a push: folder key not held) | An item sealed again while the folder's new key is on its way waited for ever. | none. **Measured:** with the repair (`batch_keys`, `V/sync_rekey.py:1162`) switched off it stays green, whole or shortened | delete, code goes in 3.3b |
| 17 | `SecondAdminMachine-p518-m6-rejoin-write-acl-denied` | 21 | 11g 14C 19g 21S | "full serial SM p518" (m6's rejoin: write_acl denied) | A member coming back after a loss sends what he may no longer write and stops. | none that survives | delete, **owed 16** |
| 18 | `SecondAdminMachine-p518-lone-admin-does-not-settle` | 16 | 11g 14C | "full serial SM p518" (lone admin does not settle) | A folder made below a cleared folder jumped between two places for ever. | `test_reattached_folder_moves_back_sm51` is its sister and stays (without its clearing) | delete, L1 |
| 19 | `SecondAdminMachine-p518-c-team-key-refused` | 16 | 1C 13L 14C 15L | "full serial SM p518" (team key refused) | The trash of a folder stays under a former admin's key. | SM 7867 (trash and history after a re-key). **Measured:** with the repair (`reseal_trash`, `V/crud.py:3243`) off it stays green | delete, **owed 17** |
| 20 | `TeamLogMachine-p521-dek-order-lie-after-log-lost` | 8 | 1C 4C 6F 7L | "full serial SM p521" (dek_order lie after the log was lost) | In an organisation without a log an item goes ahead of the folder it lies in. | `test_r17_s6_no_log_lone_account::test_a_folder_whose_new_key_is_refused_waits_with_it` (goes with S E) | delete, nobody loses a promise |
| 21 | `TeamLogMachine-p521-scope-lie-after-log-lost` | 7 | 1C 6L | "full serial SM p521" (scope lie after the log was lost) | As 20. | as 20 | delete, nobody loses a promise |
| 22 | `TeamLogMachine-p530-made-up-member-after-forged-restore` | 9 | 3L 4L 6M 7C 8C | "after a member forged a restore ... the lying server makes up a member" | Only the machine was wrong. | SM 7123 | delete, nobody loses a promise |
| 23 | `TeamLogMachine-p530-made-up-member-after-forged-founder` | 9 | 3L 4L 6C 8C | "after a member forged a made-up founder restore ..." | Only the machine was wrong. | SM 7123 | delete, nobody loses a promise |
| 24 | `SecondAdminMachine-r18-1-web-create-folder-waits-rekey` | 17 | 2L 8L | "R18 case 1: web-create-folder-waits-rekey" | The page can make no folder: it waits for a re-key only another computer could make. | `test_r13_i12_rekey_a_dead_desktop_left` (its 13 cases of a healthy server) | delete, **owed 17** |
| 25 | `SecondAdminMachine-r18-2-reseed-unknown-target-user` | 24 | 2L 13F 14F 22F 24S | "R18 case 2: reseed-unknown-target-user" | After a refill a removed member's share stops every push. | `test_r18_m7_reseed_unknown_target` (2, go) | delete, **owed 18** |
| 26 | `SecondAdminMachine-r18-3-tofu-blocks-whole-pull` | 17 | 2L 12F | "R18 case 3: tofu-blocks-whole-pull" | Somebody changed his keys, and nothing at all arrives any more. | `test_r18_m8_log_member_key` (2) | delete, held |
| 27 | `SecondAdminMachine-r18-4-web-rename-waits-rekey` | 11 | 2L 9S | "R18 case 4: web-rename-waits-rekey" | As 24, for renaming. | as 24 | delete, **owed 17** |
| 28 | `SecondAdminMachine-r18-5-new-admin-revive-crypto-error` | 13 | 2L 9F | "R18 case 5: new-admin-revive-crypto-error" | Trash that an interim admin sealed again must open and come back on every computer. | `test_r18_case5_trash_exit` (1) **loads this program** | **record again** without steps 2, 9 |
| 29 | `TeamLogMachine-r18-6-rotation-vouchers-sibling-version` | 24 | 8L 13C | "R18 case 6: rotation-vouchers-sibling-version" | New keys are refused for ever after my other computer wrote a newer version. | `test_r18_l8_rotation_after_sibling_write` (1 test, 2 cases, no loss) | delete, held |
| 30 | `TeamLogMachine-r18-7-invite-after-log-lost-403` | 13 | 8F 12L | "R18 case 7: invite-after-log-lost-403" | An invitation after the log was lost: refused without a reason. | `test_r18_l9_invite_after_lost_log` (goes), `test_r18_l9_web_invite_after_lost_log` (1 of 2 stays) | delete, nobody loses a promise |
| 31 | `TeamLogMachine-r18-8-token-lie-stays-401` | 23 | 4L | "R18 case 8: token-lie-stays-401" | A lying server's bad token locks the program out until it is started again. | `test_r18_m10_token_lie` (1, no loss) | delete, held |
| 32 | `SecondAdminMachine-r19-c-resync-drops-key-of-unsent-delete` | 14 | 8C 14S | "full resync kept the delete but not the key it is sealed with" | My unsent delete stops every sync. | `test_key_store_survives_full_resync` (2) | delete, held |
| 33 | `TeamLogMachine-r19-phone-lost-log-no-copy-invites` | 16 | 1C 2C 3C 7C 9L 10M 13C 14C | "B ... was asked for an invitation: it refused; the rule took it for a failure" | Only the machine was wrong. | - | delete, nobody loses a promise |
| 34 | `TeamLogMachine-r19-never-held-lost-log-invites` | 15 | 2C 3C 4C 5C 6C 7C 8C 9C 10C 11C 12C 13L | "B, that never pulled the log, was asked for an invitation" | Only the machine was wrong. | - | delete, nobody loses a promise |
| 35 | `SecondAdminMachine-r19-trash-below-deleted-folder-at-server-version` | 16 | 5C 6C | "m6's re-key sealed C's folder below A's deleted folder at the server's version ... m6 could never hand the role back" | An interim admin is stuck for ever over a deleted folder. | none. **Measured:** red when `trash_below_deleted_folder` (`V/sync_push.py:739`) is switched off, whole and shortened | **record again** without steps 5, 6 |
| 36 | `SecondAdminMachine-r19-takeover-pull-refused-by-a-lie` | 19 | none | "C took A's identity over; its pull was refused by a server lying in a field" | Only the machine was wrong: C reads its trash after the next pull. | 64 (seed) had the same shape | **stays** |
| 37 | `SecondAdminMachine-r19-former-admin-envelope-of-a-collected-folder` | 9 | 8C | "tombstone GC took a team folder A made; back as a member it kept the envelope" | Only the machine was wrong. | - | delete, L1 |
| 38 | `SecondAdminMachine-r19-former-admin-write-in-a-folder-it-lost` | 17 | 5C 6C 10C 11f 16C | "the second admin's re-key trashed entries below a deleted folder; its copies no longer open there" | Only the machine was wrong. | - | delete, L1 |
| 39 | `TeamLogMachine-r19-add-member-after-a-full-resync` | 13 | 6C 7C 10C 12C | "add-member's pull asked for the explicit full resync, after which the member is added" | Only the machine was wrong. 410 ends with L1. | - | delete, L1 |
| 40 | `TeamLogMachine-r19-phone-page-write-lost-with-the-database` | 25 | 4S 6S 7L 8S 20S | "the server lost its database after the page sent an entry no device had pulled" (phone) | What only a browser holds is gone when he signs in from another browser. | none that survives | delete, **owed 15** |
| 41 | `SecondAdminMachine-r12-ci-410-pull-learns-the-page-move` | 23 | 7C 8C 9C 13g 19C | "a made-up 410's pull taught the oracle nothing" | Only the machine was wrong. | `test_r12_410_pull_learns_the_server` (an ordinary pull afterwards; keep it if it costs nothing) | delete, L1 |
| 42 | `TeamLogMachine-r12-tl1-reseed-then-a-withheld-parent` | 25 | 13S 17S 21S 24S | "reseed, server withholds a parent; m6's desktop never sent 3 changes" | A member's edits stay unsent after a refill. | none that survives | delete, **owed 16** |
| 43 | `TeamLogMachine-r12-tl2-rejoin-over-another-copy-of-a-version` | 24 | 22S | "m6 sync atomic re-key batch conflict" after the role went and came back | A member coming back replaces another copy with the same number. | `test_r12_tl2_rejoin_equivocation` (goes) | delete, **owed 16** |
| 44 | `TeamLogMachine-r12-tl3-reseed-twice-with-a-pending-rekey` | 15 | 4S 14S 15S | "server lost and reseeded twice by A; A push atomic re-key batch conflict" | Two losses with a re-key in between: the admin is stuck. | none that survives | delete, **owed 5** |
| 45 | `SecondAdminMachine-r12-seed120504-a` | 25 | 7F 17R | "A's change lost without a conflict" | Moves, there and back, unsent: "download again" must put them into the saved copy. | `test_r12_seed120504_resync_exports_a_move_back` (2, no loss) | delete, held |
| 46 | `SecondAdminMachine-r12-seed120504-b` | 19 | 10R 11R 17C 18S | "m7's rejoin kept its tombstone above the reseeded server's copy" | A member who is admin again is refused for ever. | none that survives | delete, **owed 16** |
| 47 | `TeamLogMachine-r12-seed120504-tl` | 11 | 10S | "A's AI 'off' was refused 403 'Scoped JWT (key_rotation)'" | "AI off" does not reach the server on the bad day. | `test_r12_seed120504_ai_off_after_a_reseed` (2, go) | delete, **owed 28** |
| 48 | `SecondAdminMachine-r12-seed120504-c` | 25 | 4R 19R 23g | "B's grant after the server went back was reported done, sent nothing" | The program says "shared" and nothing was shared. | `test_r12_seed120504_grant_after_the_server_went_back` (1): it says so and sends nothing. **Stays: it is what X promises** | delete, held |
| 49 | `TeamLogMachine-r12-seed120504-tl2` | 11 | 10S | "C's AI 'off' was refused 403 identity_key_retired" | As 47. | `test_r12_seed120504_off_waits_for_the_sibling_rotation` (2) loads it, goes | delete, **owed 28** |
| 50 | `SecondAdminMachine-r12-seed120504-c2` | 14 | 10C 11C 12C 13C 14C | "B's grant ... reported as going with the next push, and B's full resync dropped it" | A share that waited is forgotten by "download again". | `test_r12_seed120504_grant_waiting_survives_a_full_resync` (1, no loss) | delete, held |
| 51 | `SecondAdminMachine-r12-seed120504-d` | 14 | 10C 11C 12C 13C 14C | "missed the folder's delete (410), sealed its old re-key copies again and sent them on every push" | A list from 0 left out a copy I had sent long ago; my computer sealed it again and sent it for ever. | none | **write down: W2** |
| 52 | `SecondAdminMachine-r12-seed120504-e` | 14 | 10C 11C 12C 13C 14C | "after the same stale copies went out, a reload of the web tab showed another vault" | As 51, seen from the page. | none | **write down: W2** |
| 53 | `TeamLogMachine-r12-seed120504-f` | 24 | 10S 24S | "the reseed's rejoin of m6 was refused while the oracle still held m6 a current member" | Only the machine was wrong. | `test_r12_seed120504_rejoin_after_a_queued_removal` (2) loads it, goes | delete, nobody loses a promise |
| 54 | `TeamLogMachine-r12-seed120504-g` | 18 | 10S | "B's invitation with its identity rotation not sent was refused 403" | After new keys the admin can invite nobody. | `test_r12_seed120504_invite_after_a_rotation` (1) **loads this program** | **record again** without steps 10 |
| 55 | `TeamLogMachine-r12-seed120504-h` | 19 | 19S | "C's identity rotation dropped a grant to m6 still waiting" | New keys forget a share that waited. | `test_r12_seed120504_rotation_keeps_a_waiting_grant` (1, no loss) | delete, held |
| 56 | `SecondAdminMachine-r13-x1-reseed` | 25 | 3L 6F 22F 25S | "x1: the reseed met conflicts on the admin device's own envelopes; the member kept its own stale copy" | The refill stops, and a deleted item comes back. | `test_r13_x1_rejoin_replaced_copy_saved` (1) loads it, goes | delete, **owed 27** |
| 57 | `SecondAdminMachine-r13-review-zz11-0` | 13 | 4S 7S | "C ... read the folder keys A wrapped again as 'DEK not found' until it took the change over" | A computer behind a new password: it must refuse to sync, and read everything after the password. | `test_r13_review_zz11_programs` test 1 **loads this program** | **record again** without steps 4, 7 |
| 58 | `TeamLogMachine-r13-review-zz11-1` | 25 | 7F 20F 25C | "the withheld-archive check compared a folder deleted on the server" | Only the machine was wrong. | `test_r13_review_zz11_programs` test 2 **loads this program**; its line that reads `collected_objects` goes with L1 | **record again** without steps 7, 20, 25 |
| 59 | `SecondAdminMachine-r13-sa2-reseed-subfolder-key` | 24 | 7S 19F 22S | "the full resync's list of grants to share again left out a folder with a key of its own" | After the loss Dave does not get a folder back, and nobody is told. | `test_r13_lost_grants_listed` (4; goes with `lost_grant_keys.py`) | delete, **owed 23** |
| 60 | `TeamLogMachine-r13-tl5-restored-set-aside-atomic-conflict` | 25 | none | "the page threw the reply raw ('[object Object]')" | The page loses sight of an edit that met another one. | `test_crypto` (the detail of a refusal is kept) | **stays** |
| 61 | `TeamLogMachine-r13-ph1-phone-export-before-rotation` | 25 | 10S | "full resync exported only the rows signed by today's key" (phone) | **The phone's saved copy lacks what I typed before new keys were made.** "Download again" stays until 4.3, so this is live. | `mobile/test/phone_resync_after_restore_rotation_test.dart` walks the path but never looks into the file; `r13_import_earlier_key_test.dart` holds only the way back | **write down: W1** |
| 62 | `TeamLogMachine-r13-ph2-phone-export-before-rotation` | 25 | 10S | the second phone case of the same run | As 61. | as 61 | **write down: W1** |
| 63 | `TeamLogMachine-r13-f0-reseed-rotation-lock` | 25 | 1C 2C 9S 10C 16C 17C 22S | "its queued team changes went first on a session for the rotation alone (403)" | The admin with new keys is locked out after a refill. | none that survives | delete, **owed 10** |
| 64 | `TeamLogMachine-r13-f1-reseed-rotation-lock` | 20 | 1C 2S 8S 10C 20S | "taking the account keys over refused and the sync needed the takeover: A was locked out" | As 63. | `test_r13_f1114_rejoin_resumes` (1) loads it, goes | delete, **owed 10** |
| 65 | `TeamLogMachine-r13-f2-reseed-rotation-lock` | 12 | 1C 2C 3C 4C 6S 11C 12S | "the reseed met conflicts: the folder of a member not yet rejoined waits for a re-key" | As 63. | none that survives | delete, **owed 10** |
| 66 | `TeamLogMachine-r13-f3-reseed-rotation-lock` | 9 | 1C 2C 9S | "A's lost identity rotation could not be taken over after the reseed" | As 63. | none that survives | delete, **owed 10** |
| 67 | `TeamLogMachine-r13-tl-b-restore-rotation-rekey-lock` | 25 | 8C 17C 19C 20R 25L | "tl-b: ... 'abandon-rekey' asked the server, which knew only the old keys: A was locked out" | New keys and a removal, then a loss: the admin is locked out. | none that survives | delete, **owed 10** |
| 68 | `TeamLogMachine-r13-tl-c-restore-rotation-rekey-lock` | 21 | 12R 15L 20g | "tl-c", the same words | As 67. | none that survives | delete, **owed 10** |
| 69 | `TeamLogMachine-r13-tl-a-resync-keeps-log-named-key-during-key-change` | 22 | 15C 18R 22L | "tl-a: the full resync pruned the folder key the server had lost; no device held it" | A folder's only key is thrown away on the bad day. | `test_r12_full_resync_keeps_keys_the_log_names` (1), key store | delete, **owed 17** |
| 70 | `SecondAdminMachine-r13-sa1-grant-after-untagged-rekey` | 25 | 9L 10L 12L 15L | "B's grant went out on the replaced key ...: m6 lost the folder for good" | I share a folder without a line, my other computer makes a new key: the share is lost. | `test_unsent_grant_under_retired_key_sm19` (1), `test_r13_i22_envelope_of_a_replaced_key::test_a_grant_that_waited_goes_onto_the_new_key`. **Measured:** the repair switched off, it stays green | delete, held |
| 71 | `TeamLogMachine-r13-tl0-full-resync-audit-dag-missing-parents` | 25 | 4C 5C 6C 7C 8C 12C 20R 21L 22C 25C | "C's pull asked for a full resync and the full resync raised the same ValueError" | After a loss "download again" itself fails: locked out. | `test_server_restore_r5v5::test_full_resync_takes_the_restored_servers_state` (near, stays) | delete, **owed 3** |
| 72 | `SecondAdminMachine-r13-d8-sa0-pulled-move-takes-target-key` | 25 | none | "A moved a folder below a team folder while B wrote an entry in it" | My text in a folder somebody else moved is refused for ever. | `test_r13_pulled_move_takes_target_key` | **stays** |
| 73 | `SecondAdminMachine-r13-d8-sa2-web-item-in-queued-folder` | 22 | 9F | "the web refused an entry in a folder it had made offline below a team folder" | The page refuses my text. | `test_r13_web_item_in_queued_folder` (1, no loss) | delete, held |
| 74 | `SecondAdminMachine-r13-d8-sa3-refused-handover-pulled` | 25 | none | "the machine did not record what the device took" in a refused handover | Only the machine was wrong. | - | **stays** |
| 75 | `TeamLogMachine-r13-d9-restore-sends-what-does-not-wait` | 23 | 3C 5C 13C 16C | "the page held back one change and sent the other" | Only the machine was wrong; the test keeps what that relies on. | `test_r13_restore_sends_what_does_not_wait` (1) **loads this program** | **record again** without steps 3, 5, 13, 16 |
| 76 | `TeamLogMachine-r13-tl4-handover-signs-the-record-a-forger-signed` | 16 | 5F 7F 8L 11L 12M | "B's handover to m6 signed the same bytes a forger had signed" | Only the machine was wrong. This forgery exists only against a lost log (`LOST_LOG_FORGERIES`, SM 5507). | `test_r13_handover_signs_the_record_a_forger_signed` (3) loads it, goes | delete, nobody loses a promise |
| 77 | `TeamLogMachine-r13-d10-handover-signs-the-record-a-forger-signed` | 17 | 13L | "the tl4 fault by the restore path" | As 76. | as 76 | delete, nobody loses a promise |
| 78 | `SecondAdminMachine-r13-d9-sa91-stale-requeued-rekey-while-rotation-waits` | 25 | 1C 11F 15S 17g | "every push of C then raised 'The queued team changes were refused again and again'" | A team change nobody can take any more stops everything, also my new keys. | `test_r13_stale_team_change_while_rotation_waits` (2, no loss) | delete, held |
| 79 | `SecondAdminMachine-r13-d9-sa93-rotation-after-lost-log-unlogged-key` | 10 | 4S 6L | "'envelope for a key the team log does not know' on every push" | New keys are refused for ever after the log was lost. | `test_r13_rotation_meets_a_key_the_log_lost` (goes) | delete, **owed 10** |
| 80 | `SecondAdminMachine-r13-run48915015061-sa3-holds-of-a-lost-server-not-judged-again` | 23 | 4C 5C 10F 12F 14C 21S 23C | "m6's rejoin judged those copies of the lost server again ... and waited for good" | A member's computer waits for ever for things of the old server. | `test_r13_sa3_rejoin_drops_lost_servers_holds` (4, owed as story X of `x.tests-2.md`; its test at 173 can stay until 4.3 with a backup that has the same log) | delete, **owed 27** |
| 81 | `TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy` | 25 | none | "A never showed the item B and C held" | "Download again" with an unsent delete hides an item for ever. | `test_r13_resync_hold_gives_way_to_servers_copy` | **stays** |
| 82 | `SecondAdminMachine-r13-x2-held-copy-behind-the-cursor` | 25 | 3L 20g | "B's own seal was a version conflict on every push, and no pull explains it" | A lying server puts my computer behind for ever. | `test_r13_x2_push_conflict_no_pull_explains` (7 tests) | delete, held |
| 83 | `SecondAdminMachine-r13-r12sa-remade-grant-waits-in-the-queue` | 15 | 5L 11L 12F 15g | "m6 has an envelope the log gives them no access to": the grant waits in A's queue | Only the machine was wrong. | `test_r13_remade_grant_waits_in_the_queue` (1) loads it, goes | delete, **owed 23** |
| 84 | `SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root` | 20 | 2F 7L 15C 17C 19C 20S | "C kept its own root as a row with its queued write" | A new computer whose first sync fails brings a second, empty main folder to everybody. | `test_r13_full_resync_drops_the_unsent_root` (3). **Two of them empty the log first; give them a refused first pull instead** | delete, held |
| 85 | `TeamLogMachine-r13-d12-tl1-wrong-push-answer-is-no-rollback` | 5 | none | "both honest pull replies read as a server that went back" | One wrong number stops all sync. | `test_r13_push_answer_is_no_rollback` | **stays** |
| 86 | `SecondAdminMachine-r13-d9-sa92-settle-takes-the-named-abandon-rekey` | 25 | none | "C's grant waited as one atomic batch ...; the server refused the batch on every push" | Only the machine was wrong; it takes the way out the refusal names. | `test_settle_takes_the_named_way_out` (2) loads it. Both go in 3.3b with `abandon-rekey` | **stays** |
| 87 | `TeamLogMachine-r13-tldk3-web-write-refused-for-the-lost-log-stays-queued` | 13 | 9L | "with the log lost, the page's create of a folder was refused as one batch" | Only the machine was wrong: the page kept the folder. | `test_web_phantom_refused` (2) loads it, goes | delete, nobody loses a promise |
| 88 | `TeamLogMachine-r13-tldk1-removed-member-keeps-its-older-log` | 26 | 2L 17L 20L 24L | "m10's team log forks from the server's at record 3" | Only the machine was wrong: a removed person's computer keeps its older log. | `test_removed_member_device_refuses_fork` (4) loads it. 3 of the 4 stay, written without a loss: remove him while he is away | delete, **owed 18** |
| 89 | `SecondAdminMachine-r13-d11-saq2-full-resync-keeps-the-key-it-opened` | 11 | 3L 11S | "a reseed and B's full resync pruned the rows it opened through" | History and trash unreadable after "download again". | `test_key_store_survives_full_resync` (2) | delete, held |
| 90 | `SecondAdminMachine-r13-sar2-full-resync-keeps-the-key-it-opened` | 20 | 2S 9g 16C 17F 20S | "as d11-saq2" | As 89. | as 89 | delete, held |
| 91 | `SecondAdminMachine-r13-d13-sae1-full-resync-exports-what-only-a-removed-member-held-v2` | 13 | 3R 12S | "C's entry is held only by m6 ... when C runs its full resync" | What only a removed person still has must be in somebody's saved copy. | `test_r13_d13_sae1_saved_copy_holds_it` (5) loads it, goes | delete, **owed 15** |
| 92 | `SecondAdminMachine-r13-d13-sae1-min-full-resync-exports-what-only-a-removed-member-held-v2` | 9 | 3R 9S | the same in 9 steps | As 91. | as 91; also loaded by `test_removed_member_device_refuses_fork` (see 88) | delete, **owed 15** |
| 93 | `TeamLogMachine-r13-d13-tle1-min-reseed-revives-no-revoked-token` | 5 | 4S | "the page's revoked token matched again" | **A sign-in that was ended before the loss works again after it.** | `test_r13_token_from_before_the_account` (3, go). Also loaded by `test_r13_web_set_aside_held_not_lost` (see W5) | delete, **owed Y** |
| 94 | `TeamLogMachine-r13-d13-tle1-reseed-revives-no-revoked-token` | 24 | 19L 20S | the same, 24 steps | As 93. | as 93 | delete, **owed Y** |
| 95 | `SecondAdminMachine-r13-d12-sa1-restore-before-handover-rekeys-owner-reseals` | 25 | 5C 11R 12R 24R 25C | "A showing a folder and three entries that B and C never showed" | After a loss the copies are under the old key and the log names the new one. | `test_reseal_after_archive_pruned` (6, the loss is in their set-up; 5 owed) | delete, **owed 17** |
| 96 | `SecondAdminMachine-r13-d12-sa1-min-backup-handover-restore` | 3 | 3R | "the three steps that matter" | As 95. | `test_reseal_after_archive_pruned` loads it, goes | delete, **owed 17** |
| 97 | `TeamLogMachine-r12-run48687804982-tl` | 16 | 13F | "unsent deletes went out sealed with the key the log had retired" | A delete arrives that the page cannot open; and a re-key is refused for ever. | `test_r13_tl_reseal_new_version` (1) **loads this program**; the first half: `test_reseal_ownership_rules::test_an_unsent_delete_goes_out_on_the_current_key` | **record again** without steps 13 |
| 98 | `SecondAdminMachine-r13-d11-saq1-rekey-waits-for-a-key-the-log-names` | 24 | 3L 10C 15C 16R 17C 20L | "'B: push raised KeyError(DEK not found)'" | The admin's second computer crashes when only the first one has the new key. | `test_rekey_rebase_waits_for_missing_key` (8). Stays until 3.3b with another set-up: take the rows of A's push out of the server by hand | delete, **owed 17** |
| 99 | `SecondAdminMachine-r13-d11-saq3-web-refused-old-generation-is-sealed-again` | 9 | 3L | "every Retry sent the same ciphertext" | The page's new folder is refused for ever. | `test_r13_web_refused_write_named::test_a_save_under_an_old_key_generation_is_sealed_again_and_lands` (no loss) | delete, held |
| 100 | `SecondAdminMachine-r13-sadk2-web-restore-reseals-from-the-kept-key` | 13 | 9L 13S | "the restore of a change set aside re-signed it under that key ... for good" | What I typed in the page before the new keys cannot be sent any more. | `test_r13_web_key_store::test_a_change_set_aside_under_a_replaced_key_is_sealed_again_by_its_restore` (no loss) | delete, held |
| 101 | `TeamLogMachine-r13-d14-tla-role-handed-over-a-restored-log` | 13 | 4F 11R | "m6's device refused that log for good ... the team locked" | The role went to Boris on a server that had been put back; his own computer refuses the log: nobody leads the team. | `test_r13_fork_role_handed_after_restore` (goes) | delete, **owed 22** |
| 102 | `TeamLogMachine-r13-d14-tlb-role-handed-over-a-restored-log` | 13 | 4F 11R | "the same lock, with a web tab open" | As 101; the page also asked as an admin when it was none any more. | the page's half: `test_r13_web_role_handed_away_while_signed_in` (3, no loss, stays) | delete, **owed 22** |
| 103 | `SecondAdminMachine-r13-d14-sa-item-below-a-folder-taken-to-seal-again` | 25 | 12C 20C 21S 24F | "kept its own older copy queued on the server's v3 ... and every push" | "Download again" with an edit in a subfolder: a conflict for ever. | `test_r13_d14_sa_item_below_a_resealed_folder` (2, no loss) | delete, held |
| 104 | `TeamLogMachine-r13-d15-tl-web-edit-after-the-rekey-landed` | 16 | none | "W's edit was refused by its own stale log" | The page refuses my edit although the new key is there. | `test_r13_web_edit_after_rekey_landed` (7 tests) | **stays** |
| 105 | `TeamLogMachine-r13-d15-tl-r1-web-edit-after-the-rekey-landed-and-an-edit` | 18 | none | the same and another person's edit | My edit must become a question, not overwrite his. | the same file | **stays** |
| 106 | `TeamLogMachine-r13-d15-tl-r1-web-edit-after-the-rekey-landed-and-a-move` | 18 | none | the same and a move | As 105. | the same file | **stays** |
| 107 | `TeamLogMachine-r13-d15-tl-r1-web-edit-after-the-rekey-landed-and-a-delete` | 18 | none | the same and a delete | As 105. | the same file | **stays** |
| 108 | `TeamLogMachine-r13-d15-tl-r2-web-edit-of-its-own-entry-after-the-rekey-landed` | 19 | none | "the edit went out on the opened base and ended in a false" conflict | The page asks about a change nobody made. | the same file | **stays** |
| 109 | `SecondAdminMachine-r13-d15-sa-admin-puts-back-a-re-key-the-lost-log-took` | 11 | 6L 8g 9g | "nothing sent them again. The log named K1 current while the copies were sealed with K2" | A new key and a removal are lost with the log. | `test_r13_d15_sa_lost_rekey_record` (9, go) | delete, **owed 19** |
| 110 | `SecondAdminMachine-r13-d15-sa-r1-a-revoke-after-the-loss-keeps-the-lost-key-from-becoming-current` | 8 | 6L | "the removed m6 held F1's current key for good" | A person removed after the loss keeps the key. | as 109 | delete, **owed 18** |
| 111 | `SecondAdminMachine-r13-d15-sa-r1-a-revoke-failing-before-after-the-loss` | 11 | 6L 8g 9g | the 'before' variant | As 110. | as 109 | delete, **owed 18** |
| 112 | `SecondAdminMachine-r13-d26-sa-reseed-behind-the-log` | 25 | 2g 3g 16S | "C held F1 under m7's key and sent neither F1 nor its trash" | A refill from a computer that is behind loses a folder and its trash. | `test_r13_d26_sa_reseed_behind_the_log` (2, go) | delete, **owed 17** |
| 113 | `SecondAdminMachine-r13-d26-sa-min-reseed-behind-the-log` | 5 | 5S | the same in 5 steps | As 112. | as 112 | delete, **owed 17** |
| 114 | `TeamLogMachine-r13-d26-tl-web-signs-in-while-a-rotation-waits` | 3 | 2S | "its sign-in is refused (identity_key_retired); the machine took it for a lockout" | Only the machine was wrong; the page waits for another computer. | none that survives | delete, **owed 13** |
| 115 | `TeamLogMachine-r13-d26-tl-unsent-web-work-over-the-wait` | 7 | 4S | "with unsent work in the browser ... the entry it kept arrives" | What I typed in the page must survive that wait. | none that survives | delete, **owed 13** |
| 116 | `TeamLogMachine-r13-i14-waiting-rotation-over-a-restored-server` | 6 | 4R 6g | "the oracle counted from the version acknowledged before the restore" | Only the machine was wrong. | `test_r13_waiting_rotation_over_a_restored_server` (5: 2 stay, 1 owed, 2 go) | delete, nobody loses a promise |
| 117 | `SecondAdminMachine-r13-i15-former-admins-archives` | 25 | 5S 7S 10F 11S 23R | "no admin device could tell whom those re-keys had removed" | After the loss nobody knows whom the interim admin had removed or kept. | `test_r13_archives_of_a_former_admin` (goes) | delete, **owed 19** |
| 118 | `SecondAdminMachine-r13-i15-min-former-admins-archives` | 8 | 3S 8R | the same in 8 steps | As 117. | as 117 | delete, **owed 19** |
| 119 | `SecondAdminMachine-r13-i16-lying-head-takes-the-pages-move` | 25 | none | "the imported change was set aside in a record that counted as empty, and was gone" | **A text is lost:** imported from the file, then another computer makes new keys. | `test_r13_i16_imported_conflict_is_the_users` | **stays** |
| 120 | `SecondAdminMachine-r13-i16-min-lying-head-takes-the-pages-move` | 5 | none | reduced to 5 steps, the machine's half | Only the machine was wrong. | `test_r13_i16_lying_server_takes_the_queue` (3) loads it | **stays** |
| 121 | `SecondAdminMachine-r13-i16-min-imported-conflict-over-a-password-change` | 6 | none | reduced to 6 steps, the product's half | As 119. | as 119 | **stays** |
| 122 | `TeamLogMachine-r13-i17-phone-signs-in-while-the-log-is-lost` | 6 | 2L | "a new phone signs in ('TEAM LOG MISMATCH') ... did not say so" | A new phone on the bad day is told nothing useful. | none that survives | delete, **owed 24** |
| 123 | `TeamLogMachine-r13-i18-member-the-backup-does-not-know` | 5 | 5R | "m8 joined after the backup ... the settle never ran the rejoin" | Erin joined after the backup. | i18's tests go | delete, **owed 24** |
| 124 | `TeamLogMachine-r13-i19-phone-signs-in-while-a-rotation-waits` | 6 | 2S | "a new phone signs in then ('retired by an identity rotation')" | As 114, on a new phone. | none that survives | delete, **owed 13** |
| 125 | `TeamLogMachine-r13-i19-held-delete-the-server-collected` | 4 | 3S 4C | "the server collected those deletes before B's change arrived ... m6 waited for good" | A member waits for ever for a delete nobody sends again. | `test_r13_i19_...` (go) | delete, **owed 27** |
| 126 | `TeamLogMachine-r13-i19-held-delete-the-server-collected-after-a-sync` | 5 | 3S 5C | the same with one sync in between | As 125. | as 125 | delete, **owed 27** |
| 127 | `SecondAdminMachine-r13-i20-the-other-desktops-rotations` | 15 | 12L 15S | "A refused K2 for good" | Two changes of keys on the other computer, then the log is lost. | `test_r13_fork_over_passed_rotations` (goes) | delete, **owed 13** |
| 128 | `SecondAdminMachine-r13-i20-min-the-other-desktops-rotations` | 8 | 5L 8S | the same in 8 steps | As 127. | as 127 | delete, **owed 13** |
| 129 | `TeamLogMachine-r13-i20-the-backup-brings-back-withdrawn-rotations` | 11 | 5L 9R | the same with a restore | As 127, and the member too. | as 127 | delete, **owed 13** |
| 130 | `TeamLogMachine-r13-i25-member-holds-the-folder-whose-delete-was-collected` | 7 | 5S 7C | "m6 kept the folder and waited, told that the delete comes in once B syncs" | As 125; the member still sees the folder. | `test_r13_i25_member_holds_a_collected_delete` (goes) | delete, **owed 27** |
| 131 | `TeamLogMachine-r13-i21-reseed-sends-a-removal-that-waited` | 6 | 3S 6S | "m6's rejoin is refused. That is right; the machine called it" a fault | Only the machine was wrong. A removal that waited goes out. | `test_r13_i21_queued_removal::test_the_removal_goes_with_the_next_push` (no loss) | delete, **owed 19** |
| 132 | `TeamLogMachine-r13-i22-envelope-of-a-replaced-key` | 8 | 7S | "B's envelope stayed queued, refused on every push" | A share for a key nobody has any more stops the sync. | the live half: `test_r13_i22_envelope_of_a_replaced_key` (6 tests survive) | delete, **owed 17** |
| 133 | `TeamLogMachine-r13-i23-grant-lowered-before-it-went-out` | 5 | 3R | "the way out A's full resync asks for dropped it, and m6 never got the folder" | I share, then lower the right before it was sent; the person gets nothing. | `test_r13_i23_grant_changed_before_it_went_out::test_the_changed_grant_and_everything_else_go_out` (no loss) | delete, held |
| 134 | `SecondAdminMachine-r19-web-restore-under-a-withdrawn-team-key` | 25 | 1F 4L 10L | "the web restored a change set aside under a team key ...; nothing opened that key" | As 100. | as 100. **Measured:** the key store of the desktop switched off, it stays green (its own guard is the page's store) | delete, held |
| 135 | `SecondAdminMachine-r19-dropped-rekey-copies-on-a-replaced-key` | 20 | 5C 6C 17C 18C | "dropping a re-key sealed its copies back on the old key ... (DEK not found)" | `abandon-rekey` crashes. | none. **Measured:** the program no longer comes to the repaired line (0 times), whole or shortened | delete, code goes in 3.3b |

## 5. What to write down

**W1. The phone's saved copy holds what I typed before new keys were made.** *(programs 61, 62; before X; alive until 4.3)*
1. Anna's phone types an item and sends it. She then connects a new desktop, which makes new keys for her account, and the phone takes them over.
2. The server goes back to before the item. Anna lets the phone take the server's state, with her password.
3. The file the phone saved holds the item, although the *earlier* key signed it, and an import brings it back.

Cheapest place: one more check in `mobile/test/phone_resync_after_restore_rotation_test.dart` (run by `tests/test_review8_phone_resync_after_restore_rotation.py`). It walks this path today and never opens the file.

**W2. A list from 0 that leaves a folder out starts nothing.** *(programs 51, 52; it belongs to guard 3 of L1)*
1. Boris was the admin for a week, gave a folder a new key, and is a member again.
2. The server sends a list from 0 without that folder.
3. In three syncs his desktop keeps the folder, says that the server does not show it, seals nothing again and sends nothing of it. The page shows the same vault after a reload.

**W3. One share without its key does not stop the pull.** *(seed 15)*
1. The server sends Boris a share but keeps back the key it was made with.
2. The pull goes through. The share is not stored.
3. The next honest pull brings both, and the folder opens.

The guard is one `if` in `V/sync_apply.py` (about 584 to 590, "on key %s this vault does not hold"). No test and no mutant names it today.

**W4. A folder that comes a moment before its key is in the team log appears by itself.** *(seed 59; page and phone)*
1. The server sends a folder and an item under a new key, but keeps the newest log records back.
2. Page and phone show neither, and no error that stops them.
3. The next honest pull brings the records. Both appear, without a full download.

The desktop has a near test: `test_r13_d14_sa_r3_log_withheld`.

**W5. What I typed on the page before my password changed comes back, also when the server went back.** *(not from a program's own finding, but from the file that loads 93, 94 and 100; alive until 4.3)*
1. Anna types on the page. Her password is changed on another computer. The server goes back to a backup with the same team log.
2. The page keeps the edit aside under the old password. She accepts the server's state.
3. She gives the old password, and the edit is sent.

Without the server going back this is held by `test_web_set_aside_records_272` (line 181). `x.tests-2.md` wants to keep all 11 tests of `test_r13_web_set_aside_held_not_lost` and record their three programs again with a same-log backup. I would write this one test: only the first of the 11 is a promise to a person, the other ten test the judge of the random test. **To decide.**

**One open question instead of a sixth test:** `taken_over` in `V/sync_resync.py` 511 to 525 (program 112, mutant KC43). It handles a key "which the admin sent again as theirs". Sending keys again is `key_resend.send_as_own`, which X deletes. If nothing else makes such a row, the block and the mutant go with X; if something does, it needs a test. No scripted test I tried catches KC43 (SM 6484, 6545, 6573).

## 6. Who names a seed or a program

**Mutants** (`scripts/mutants.py`, lines of p41a):

| mutant | line | names | what to do |
|---|---:|---|---|
| AO1 | 1439 | seed `TeamLogMachine@69` | 69 is the *line in the file*: deleting any line above it renames the test. Name `test_review14_ai_off_anchored::test_an_unreachable_server_does_not_hold_back_the_brake` instead. **Measured:** it turns red with AO1 |
| OW1 | 1766 | program 87 and `test_web_phantom_refused` | both go; it needs another page test in which the server refuses a whole batch |
| RS19 | 7983 | program 102 and `test_a_lost_re_key_stays_with_those_before_it` | its code is for a re-key the server lost: it goes with X |
| KC43 | 13866 | program 112 | see the open question above |

**Tests that load a program by its name** (18 files). Delete the program and the file fails:

| file | program | what becomes of it |
|---|---|---|
| `test_r13_review_zz11_programs` | 57, 58 | stays; shortened programs (run: green). Its line about `collected_objects` goes with L1 |
| `test_r18_case5_trash_exit` | 28 | stays; shortened (run: green) |
| `test_r12_seed120504_invite_after_a_rotation` | 54 | stays; shortened (run: green) |
| `test_r13_tl_reseal_new_version` | 97 | stays; shortened (run: green) |
| `test_r13_restore_sends_what_does_not_wait` | 75 | stays; shortened (run: green) |
| `test_r13_i16_lying_server_takes_the_queue` | 120 | stays as it is |
| `test_settle_takes_the_named_way_out` | 86 | stays until 3.3b |
| `test_removed_member_device_refuses_fork` | 88, 92 | 3 of 4 stay, but need a small set-up of their own without a loss |
| `test_r13_web_set_aside_held_not_lost` | 93, 94, 100 | all 11 tests run on these three: write W5 (or record three programs anew, see there) |
| `test_r13_d13_sae1_saved_copy_holds_it` | 91, 92 | goes, owed 15 and 18 |
| `test_reseal_after_archive_pruned` | 96 | goes, owed 17 |
| `test_r13_f1114_rejoin_resumes` | 64 | goes, owed 5 |
| `test_r13_x1_rejoin_replaced_copy_saved` | 56 | goes, owed 27 |
| `test_r12_seed120504_off_waits_for_the_sibling_rotation` | 49 | goes, owed 28 |
| `test_r12_seed120504_rejoin_after_a_queued_removal` | 53 | goes, owed 18 |
| `test_r13_remade_grant_waits_in_the_queue` | 83 | goes, owed 23 |
| `test_web_phantom_refused` | 87 | goes |
| `test_r13_handover_signs_the_record_a_forger_signed` | 76, 77 | goes |

Two more files carry a program of their own with steps of X: `test_r13_d15_sa_lost_rekey_record` (9 tests) and `test_r13_stale_reseeder_keeps_removals` (4 tests).

## 7. What the deleted ones leave for the new start

"4.7 may not begin while the list of owed tests has a line." The seeds and programs add nothing the two test inventories do not have. They say which old finding stands behind which story:

| story | what the person was promised | seeds | programs |
|---|---|---|---|
| 1 | the server is gone; one laptop brings the team back | - | 12 |
| 3 | my other device keeps what it has and is in step after one click | 75 | 71 |
| 5 | cut off anywhere: the same action finishes it | - | 13, 44 |
| 7 | a start gives nobody more than an ordinary request would | 9, 10, 12, 28, 76 | - |
| 8 | an honest admin always gets in | 11 | - |
| 10 | new keys made after the backup count | 13, 14, 30, 37, 38 | 14, 63, 64, 65, 66, 67, 68, 79 |
| 11 | a recovery key cannot block the start | 61 | - |
| 13 | new keys made twice, both lost | 24, 25 | 114, 115, 124, 127, 128, 129 |
| 15 | what I had sent and the server lost comes back, by name | 31, 40 | 40, 91, 92 |
| 16 | the computer of a former admin goes on working | - | 17, 42, 43, 46 |
| 17 | every folder opens, also in the trash; a key lost for good is named | 39, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 56, 57, 72, 74 | 19, 24, 27, 69, 95, 96, 98, 112, 113, 132 |
| 18 | who was removed is out, and is told | 20, 66 | 2, 25, 88, 110, 111 |
| 19 | a removal or a lowered right just after the backup is not forgotten | - | 109, 117, 118, 131 |
| 22 | the role went to Boris on the server that was put back | - | 101, 102 |
| 23 | what was given after the backup is still given | 29, 73 | 59, 83 |
| 24 | Erin joined after the backup | - | 122, 123 |
| 27 | what was deleted stays deleted | - | 56, 80, 125, 126, 130 |
| 28 | "AI off" works on the bad day | - | 47, 49 |
| 29 | both of Anna's computers do it at once | 8 | - |
| Y | a session that was ended before the loss stays dead (`x.tests-2.md`, story Y; not in the list of `x.tests-1.md`) | - | 93, 94 |
| none | only the judge of the random test was wrong, or the finding needs an organisation without a log | 71 | 6, 20, 21, 22, 23, 30, 33, 34, 53, 76, 77, 87, 116 |

