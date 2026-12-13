# forged: "A holds a forged log record" (TeamLogMachine; tl4 and d10-tl-forged)

Classification: **oracle fault** (no product change). Not x1 class: no key lost, no device locked out.

## Root cause (probed on both programs)

Probe: `/tmp/claude-0/s/307991339862/scratchpad/out/forged_logs/test_probe_forged.py` (run as `zzh/mine/test_probe_forged.py` on 959a2a1). It wraps `teamlog.sign_record` to note who signs which bytes, and notes per step when a hash enters the oracle's `forged` set and when the server first stores it.

| | d10-tl-forged (default run on 959a2a1) | run48915015061-tl4 |
|---|---|---|
| forging step | 13 `operator_loses_the_log(race='stolen admin key, second admin on the way', path='restore')` | 12 `member_forges_a_restore_of_the_lost_log(kind=same, path='append')` |
| forger's record 1 | seq 12, `member.role {user_id: m6, role: admin}`, author = admin account, signed with the admin's real key (the key the log names for the account A, B, C) | seq 2, same shape |
| forger's record 2 | seq 13, `member.role {user_id: admin, role: member}`, author m6, m6's own key | seq 3, same shape |
| server's answer | restore refused (ServerError), log stays empty | append refused (ServerError), log stays empty |
| honest step | 17 `yield_the_admin_role_and_take_it_back`: A runs `hand_over_admin` | 16 same rule: B runs `hand_over_admin` |
| who signed record 1 there | the product: `team_log_local._send_team_records > team_log_records > _indexed_team_log_records`, with the admin's key | the same |
| bytes | same body, same key, same hash as the forger's record 1 ("signers that produced these exact bytes: 2; bodies identical: True") | the same |
| on the server | not before step 17; at seq 12 from step 17 on | not before step 16; at seq 2 from step 16 on |
| at the failure | server log and the copies of A, B, m6 are equal (each a prefix of the server's); all hold record 1; nobody holds record 2 | the same |

So the claim of docs/ZNAME_OBMEDZENIA.md holds for both: a record names what it follows (`prev`, `seq`) and an Ed25519 signature is deterministic, so "the admin appoints m6" on one head is one record whoever types it. The server refused the forger's history and stored nothing; no device accepted anything the server refused. The record every copy holds at the end is the one the admin's own device made in an honest handover. The oracle (`_forged_hashes` used by `every_device_holds_one_log` and `the_server_log_follows_the_rules`) called every hash a forger had ever signed forged, wherever held.

The default run of `tests/test_sync_state_machine.py::test_sync_state_machine_team_log` fails on 959a2a1 with this example (checked: `1 failed in 365 s`, "A holds a forged log record").

Why only this record can collide: every other forgery of the machine is signed with a fresh key, with the member's key under the admin's name (bad signature), or by the member on a head where it is not the admin; the honest handover is `[admin: m6 -> admin, admin: admin -> member]`, both by the admin, so the forger's record 2 (m6 demotes the admin) is never made by a device. Only the desktop makes `member.role` records (no `member.role` in web/static/js/app.js or mobile/lib).

## What changed (test model only)

`tests/test_sync_state_machine.py`
- `TeamLogMachine.__init__` watches what the devices' own code signs: `teamlog.sign_record` is wrapped for the life of the machine and the hash of each record goes to `self.signed_by_a_device`; `teardown` puts the function back. The forgers (`_forge`, `_forge_history`) sign with the unwrapped function (`_FORGER_SIGNS`), so nothing a forger signs is counted as a device's.
- `_forged_in(name, records)`: the forged records in one copy of the log. A record a forger signed is forged unless (a) a device signed the same bytes and (b) its author is the admin by that copy's records before it (replayed; a copy that does not replay fails). Used by `the_server_log_follows_the_rules` ("the server stored a forged record") and `_holds_one_log` ("X holds a forged log record") instead of the bare hash intersection. `self.forged` itself is unchanged (it never shrinks).

Why it is not blind:
- The forger's record 1 stays forged until a device of the admin really signs it; record 2 and every other forgery stay forged for good.
- A signature the machine does not see (another process, a client that stops going through `teamlog.sign_record`) leaves the record forged: stricter, never looser.
- Checked by hand on two blind variants of the oracle (forgers signing through the watched function; every forged hash counted as device-signed): the attacking test fails on both ("DID NOT RAISE"). The first is kept as mutant FG1o.

`tests/test_r13_handover_signs_the_record_a_forger_signed.py` (new, outside the oracle; 5 tests, 24 s). It replays the two pinned programs with its own observation (a wrapper of `TeamLogMixin._indexed_team_log_records`, and a look at every copy of the log at every invariant run; it uses no new name of the oracle):
1. `test_the_record_is_the_admins_own_once_its_device_signs_it[tl4|d10]`: the record both signed is `member.role {forger -> admin}` by the admin account; a device of that account made it from its own change, on the head the record follows, the admin by that device's log; no copy (server, A, B, C, members) held it at any look before; it is in the server's log at the end with its author admin before it; the forger's record 2 no device made and no copy ever held.
2. `test_the_oracle_still_calls_the_forgers_records_forged[tl4|d10]`: right after the forging step the forger's history is put as the server's log -> `the_server_log_follows_the_rules` fails ("the server stored a forged record"); the forger's record 1 is put on top of a device's copy (in a transaction rolled back) -> `_holds_one_log` fails ("A holds a forged log record"); at the end (after the device signed record 1) the forger's whole history as the server's log still fails.
3. `test_a_forgers_history_the_server_took_fails_the_log_invariant` (d10): the forging step's own check ("the server took ...") is set aside, so a server that takes the history is left to the log invariant alone. Passes on today's server; under mutant FG1 it fails with "the server stored a forged record".

`tests/property_programs.json`: `TeamLogMachine-r13-tl4-handover-signs-the-record-a-forger-signed` (moved from known-open) and `TeamLogMachine-r13-d10-handover-signs-the-record-a-forger-signed` (the new default-run example).
`tests/known_open_programs.json`: tl4 removed. `tests/test_r12_known_open.py` docstring and `docs/ZNAME_OBMEDZENIA.md` updated (tl4 row removed; new section "Opravené z ručného behu 48915015061 (R13, stateful-deep): tl4").
`scripts/mutants.py`: FG1, FG1o.

## Oracle narrowing (brief's rule)

- Invariant narrowed: INV-2 (the log's "no forged record stored or held" check): a record a forger signed is forged unless a device signed the same bytes and its author is the admin by the records before it.
- Attack test: `tests/test_r13_handover_signs_the_record_a_forger_signed.py`.
- Red on 959a2a1: `python -m pytest -q tests/test_r13_handover_signs_the_record_a_forger_signed.py` -> exit 1, `5 failed`: every replay of the two programs fails with `AssertionError: A holds a forged log record` raised by the base oracle (no missing name involved). Verified in a second worktree of 959a2a1 holding only the new test and tests/property_programs.json, and by `scripts/commit_discipline.py range 959a2a1 HEAD --verify-red` on a temporary local commit carrying the draft message below (exit 0).
- Mutants (both killed, `scripts/mutants.py --only FG1 FG1o` -> `2 of 2 mutants killed`):
  - FG1 (product, server/app/team_log.py `_append_ends`): an author change no longer ends an append, so the restore takes the forger's history with a second admin on the way. The d10 replays fail ("the server took m6's 'stolen admin key, second admin on the way' history onto the lost log via restore"), and test 3 fails by the narrowed invariant itself ("the server stored a forged record").
  - FG1o (oracle, tests/test_sync_state_machine.py): `_forge_history` signs through the watched function, i.e. what a forger signs counts as signed by a device. Test 2 fails (the planted history is not caught).

## Checklist (docs/ROOT_CAUSE_PLAN.md section 6)

1. Authority: unchanged; test model only.
2. Exception: one, in the oracle: a forger's record that a device of the admin signed too. A record is its bytes; no rule of the log can tell the two apart, and the admin did sign it.
3. Unsigned server data: none; the oracle reads the logs it controls and what the devices signed in this process.
4. Missing value / failure: a record no device was seen signing stays forged (a signature out of the machine's sight makes the oracle stricter, not blind); a copy that does not replay fails the check.
5. Atomicity: not concerned.
6. Emergency path: the restore is judged as before; the forger's history is refused and the oracle still fails a server that takes it (FG1).
7. Stuck user: not concerned.
8. Core vs client: test model only.
9. Property test: the two pinned programs; the attacking test; mutants FG1 and FG1o.

Grep patterns of section 6 on the diff: no `except Exception`, no default of allow, no unsigned server data read. The one new `except` in the oracle turns a `TeamLogError` of a replay into an `AssertionError`; the one in the test re-raises everything but the forging step's own "the server took" and then asserts on it.

## What was run (worktree /tmp/claude-0/s/307991339862/scratchpad/wt/forged, venv13, node 24)

All with `PYTHONPATH=$WT/src:$WT`, `-p no:cacheprovider`:

- `PROGS="d10-tl-forged run48915015061-tl4" pytest zzh/test_prog.py` on 959a2a1 -> both fail "A holds a forged log record"; with the change -> pass (also under their new names in tests/property_programs.json).
- `pytest tests/test_r13_handover_signs_the_record_a_forger_signed.py` -> 5 passed (24 s); on 959a2a1 (second worktree, only the test and property_programs.json copied in) -> exit 1, 5 failed, every failure `AssertionError: A holds a forged log record`.
- `pytest tests/test_sync_state_machine.py::test_sync_state_machine_team_log` (the derandomized default run, red on 959a2a1 in 365 s) -> 1 passed (49 s). No further counterexample appeared, so no new blob was recorded. `::test_sync_state_machine_second_admin` -> passed.
- `pytest tests/test_sync_state_machine.py -k "saved_program or team_log_ or puts_back_a_handover"` -> 93 passed, 3 skipped (the phone programs: "flutter is not installed"); this holds all 77 pinned programs (the two new ones included) and the scripted team-log tests (`team_log_under_attack`, `team_log_stolen_key_the_member_copy_names`, ...).
- `pytest tests/test_r12_known_open.py` -> 6 xfailed (tl4 gone from it; the other six still fail as before).
- Other files that drive the machine near the log: test_lost_log_put_back_over_two_rotations_sm21, test_handover_rekey_collected_trash_sm18, test_g11_second_admin_scripted_r16z, test_r16_sm_admin_after_restore, test_r16_sm_new_admin_rebase, test_r13_review_zz11_programs, test_r13_restore_sends_what_does_not_wait, test_r13_tl_reseal_new_version, test_r18_h1_sibling_fork, test_inv2_restore_within_append, test_review13_team_log_restore_admin_only -> 44 passed (with the new test).
- Tooling: test_mutants_harness, test_commit_discipline, test_r12_commit_discipline_holes, test_tooling, test_review6_sync_client_split -> 75 passed.
- `python scripts/mutants.py --only FG1 FG1o` (on a temporary local commit) -> 2 of 2 mutants killed.
- `python scripts/commit_discipline.py msg <draft>` -> ok; `... range 959a2a1 HEAD --verify-red` on the temporary commit with the draft message -> exit 0.
- `python -m ruff check src tests scripts` -> All checks passed.
- The patch applies cleanly on 959a2a1 (`git apply --check`); `zzh/` is not in it.
- Not run: the whole suite (70 min, left to CI), the stateful-deep and stateful-phone runs.

Logs: `/tmp/claude-0/s/307991339862/scratchpad/out/forged_logs/` (red_on_base.log, default_tl_on_base.log, final_default.log, final_saved.log, final_known_open.log).

## What stays open

- Nothing of this case. sa3 of the same deep run is another case and still known-open (6 xfailed).
- The machine sees only signatures made in its own Python process through `teamlog.sign_record`. That covers every device that can make a `member.role` record today (desktop only). If the web or the phone ever gets a handover, or the client stops calling `teamlog.sign_record` by that name, such a collision shows as a red "holds a forged log record" again (strict side), and the watch has to be extended.
- The phone variant of the default run (stateful-phone) was not run: Flutter is not installed here.
- zzh/programs/d10-tl-forged.json of the harness is now `TeamLogMachine-r13-d10-handover-signs-the-record-a-forger-signed` in tests/property_programs.json.

## Draft commit message

```
R13-záver: a record a forger signed with the admin's stolen key is the admin's once its device signs it (tl4)

Deep run 48915015061 on e4c47a2, tl4 (TeamLogMachine, the same on 06c2adf),
and the derandomized default run of test_sync_state_machine_team_log on
959a2a1 (the python job): "A holds a forged log record".

Not a product fault. The forgery 'stolen admin key, second admin on the way'
signs "the admin appoints m6" with the admin's real key onto the head of the
log the server lost, and "m6 demotes the admin" with m6's own key; the server
refuses the history (tl4: by append, the default run: by restore) and stores
nothing. Later a device of the admin hands the role to m6 on the same head
and signs the same bytes: a record names what it follows and an Ed25519
signature is deterministic, so it is one record. Probed on both programs: the
record on the server was signed by the product (hand_over_admin, in
team_log_local._indexed_team_log_records) with the admin's key, the same body
and hash as the forger's; no copy of the log held it before the handover.

The oracle called every record a forger had signed forged wherever it was
held. The machine now watches what the devices' own code signs
(signed_by_a_device; the forgers sign past it), and a record a forger signed
is not forged in a copy of the log where a device signed it too and its
author is the admin by the copy's records before it (_forged_in). Everything
else a forger signed stays forged: the other record of the same history, and
the first one until a device of the admin signs it.

Oracle narrowed: INV-2 a record a forger signed is forged unless a device signed the same bytes and its author is the admin by the records before it
Mutant: FG1

FG1 (new, scripts/mutants.py): the server's restore takes a second admin on
the way where the author changes, the forger's history; the attacking test
kills it, its last test by the log's invariant alone ("the server stored a
forged record"). FG1o (new): the oracle counts what a forger signs as signed
by a device; the attacking test kills it (the planted history is not caught).

Red on 959a2a1: python -m pytest -q tests/test_r13_handover_signs_the_record_a_forger_signed.py -> 5 failed: A holds a forged log record

The attacking test replays the two pinned programs
(TeamLogMachine-r13-tl4-..., -r13-d10-handover-signs-the-record-a-forger-signed)
and checks what the narrowing relies on with its own eyes: the record both
signed is the admin's appointment of the forger; a device of the admin's
account made it from its own change on the head it follows, the admin by that
device's log; no copy held it before; the forger's other record no device
made and no copy ever held. And that the oracle still calls the forger's
records forged: the history as the server's log and the first record on a
device's copy before a device signed it, the whole history as the server's
log after.

tl4 leaves tests/known_open_programs.json (docs/ZNAME_OBMEDZENIA.md).

Ran: the test (5 passed) and the two programs -> passed; test_sync_state_machine_team_log and test_sync_state_machine_second_admin (default runs) -> passed; tests/test_sync_state_machine.py -k "saved_program or team_log_ or puts_back_a_handover" -> 93 passed, 3 skipped (no Flutter); tests/test_r12_known_open.py -> 6 xfailed; scripts/commit_discipline.py range 959a2a1 HEAD --verify-red -> ok; mutants FG1 FG1o killed; ruff clean. The full suite and the stateful-deep run are left to CI.

Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
1. Authority: unchanged; test model only.
2. Exception: one, in the oracle: a forger's record a device of the admin signed too. A record is its bytes; no rule of the log can tell the two apart, and the admin did sign it.
3. Unsigned server data: none; the oracle reads the logs it controls and what the devices signed in this process.
4. Missing value / failure: a record no device was seen signing stays forged (a signature made out of the machine's sight makes the oracle stricter, not blind); a copy that does not replay fails the check.
5. Atomicity: not concerned.
6. Emergency path: the restore is judged as before; the forger's history is refused and the oracle still fails a server that takes it (FG1).
7. Stuck user: not concerned.
8. Core vs client: test model only.
9. Property test: the two pinned programs; the attacking test; mutants FG1 and FG1o.
```
