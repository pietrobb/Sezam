# ph5: "sync did not settle", A lacks entry E5 that B and C hold (TeamLogMachine-r13-local-ph5)

Classification: **product bug** (desktop). No oracle change. Not x1 class: no folder key lost, no device locked out; one device silently shows another state of an object than the server and every other device (a data-visibility loss).

Worktree: `/tmp/claude-0/s/307991339862/scratchpad/wt/ph5` (959a2a1 + this patch; the single local commit there is only for `scripts/mutants.py` and `scripts/commit_discipline.py`). Patch: `/tmp/claude-0/s/307991339862/scratchpad/out/ph5.patch` (applies on 959a2a1, no `zzh/`). Probes and logs: `/tmp/claude-0/s/307991339862/scratchpad/out/ph5_probes/`.

## Root cause (probed)

Probe `/tmp/claude-0/s/307991339862/scratchpad/out/ph5_probes/test_probe_ph5.py` (run as `zzh/test_probe_ph5.py`), output `probe1.log` (959a2a1) and `probe1_fixed.log` (with the patch). E5 = the entry of the failure message.

| point of the program | A (the device) | server | B, C |
|---|---|---|---|
| before step 15 (`delete_folder` on A) | E5 v3 live, nothing queued, `held_signed` v3 | v3 live, commit_seq 26 | v1 (not pulled yet) |
| before step 24 | E5 **v4 deleted, write queued** (A's unsent folder delete), `held_signed` v3 | v3 live | v1 |
| step 24: `with_a_leaked_retired_key_the_server_forges(how=full_resync)` | the server serves E5 **v4 live signed with A's retired key**; A's full resync holds it back (`held_for_retired_key`), then the rule drops the hold (`drop_retired_key_holds`) and the server serves v3 again | | |
| after step 24 | E5 **v4 deleted, outbox empty, hold empty**, cursor 43 | v3 live, commit_seq 26 | v1 |
| after the settle (959a2a1) | E5 v4 deleted, nothing queued, nothing pending | v3 live | v3 live |
| after the settle (patch) | E5 v3 live (log: "The server's copy of entry ... (version 3) replaces the unsent work a full resync left in its place") | v3 live | v3 live |

So neither "B and C revived it" nor a lost key: A's copy is A's own unsent tombstone, left without its queue entry by A's full resync.

Why nothing settles it. `sync_resync.full_resync` treats what it holds back for a retired key as "left out of the reset, the copy held here stays as it is" (#513, f8e2297): the row keeps its version and is not pruned. The same resync empties the write queue (rule (b), 749fe16). For a held object whose row is unsent work the two together leave **an unsent change with no queued write**. By docs/SYNC_SINGLE_SOURCE.md point 1 a row without a queued write *is* the server copy, so from then on:

- the server's real copy, one version below, is "an older copy" (`against_held` keeps the held one, reported as served older at best);
- an honest next version with the same number is an "equivocation" (probed: `test_an_unsent_delete_left_by_the_resync_gives_way_to_a_later_copy` fails so on 959a2a1);
- nothing is queued, no conflict exists, no pending state names it.

A second fault sits behind it, found with variants of the scenario (`test_probe_variants.py`, `variants_base.log`, all on 959a2a1): after `rotate_identity(A)` and a settle, then one step on B, then the forging rule with B's full resync:

| step on B before the forgery | result on 959a2a1 |
|---|---|
| nothing, B up to date | settles |
| nothing on B; **A edits the entry and pushes, B has not pulled** | B keeps the old name for good |
| B edits the entry (unsent) | B keeps its unsent name for good |
| B deletes the entry (unsent), ph5's case | B lacks the entry for good |
| B moves the entry (unsent) | B keeps it in the other folder for good |

The second row has no unsent work at all: the forged copy stood where the server's own copy would have come in, the resync (or a pull: `test_a_copy_behind_the_server_is_asked_for_again_after_the_drop[pull]`) set its checkpoint past it, and `pull --drop-held` forgets the held copy without anything asking for the real one. No delta serves what lies below the checkpoint.

A third fault is the trap the first one leaves (probe `test_probe_edit_left.py`): a change the user makes on the row left (bringing the entry back from the trash) is queued by the outbox trigger as a change of the row as left (v4 with the tombstone's hash), a copy no server held. The server refuses it on every push (`conflict`, server_version 3), no pulled copy is its base, and `get_pull_conflicts()` is empty: unsent for good. The state machine's rules can reach it (the forging rule, then `restore_from_trash` or `edit_entry` on the same device before its next pull); no saved program does.

## What changed (desktop only, 5 source files)

1. `sync_resync._unsent_work_on_held` (new) + two lines in `full_resync`: the held folders and items whose row carries a queued write are **named** in `vault_meta` `unsent_left_by_full_resync` as `[base_version, base_hash, version, payload_hash, base_parent]` (the server copy the work was made on and the row as left), written in the resync's transaction. The row itself stays as before (#513's choice: nothing a device shows disappears while a hold lasts).
2. `sync_apply._keeps_held_copy`: for a named row that is still that row (not queued, same version and hash) a **verified** pulled copy replaces it when it is newer than the base, or is the base itself (same version, same payload hash and the very message this device holds in `held_signed`, R17-N1). The core's `against_held` decision stands in every other case: a copy older than the base stays out (served older), a row changed since is judged as any.
3. `sync_vouchers._note_dropped_holds / _asked_again_after_drop / _asked_again_taken` + `sync_pull`: `drop_retired_key_holds` notes the ids and signatures of what it drops (`dropped_holds_to_ask_again`, one transaction with the emptied hold). The next pull reads the server's list from 0 once and adds to its batch the objects with those ids, without what the delta brings anyway and without the very copy that was dropped (same signature). They go through `_verified_or_held` and the normal apply; they count as "judged again here", not as served, for the state-hash check (a copy that comes in at an unchanged commit_seq would otherwise read as a mismatch on every pull). The request is cleared in the pull's transaction; a full resync clears it too (it read the whole list).
4. `sync_state._work_on_left_rows_takes_their_base`: when a named row has been changed again (queued, its base columns equal the row as left), its base columns go back to the real base and the name is dropped. Called in the pull's transaction, where the push stamps bases, and before a full resync builds the list again.

Files: `src/sezam/vault/{pending_states,sync_resync,sync_apply,sync_vouchers,sync_state,sync_pull}.py`. `sync_pull.py` is at 1290 lines (limit 1300).

Why a list and not "put the row back at once": the base's payload is not on the device after an edit, and for a tombstone the base's deleted flag is not stored (a re-key of a trash row bumps a tombstone's version with the same payload), so the device cannot rebuild the base copy with proof; the server's verified copy carries it. Why not "keep the write queued": rule (b) (operator 2026-12-03: nothing unsent is merged back by a full resync), and a queued change on top of a copy the device cannot verify conflicts on every push with the full resync no longer a way out. Why not "delete the row": a folder's row cannot go (its children), and an item would vanish from the device while the hold lasts.

## Why it is safe (checklist, docs/ROOT_CAUSE_PLAN.md section 6)

1. Authority: unchanged. It decides which copy of an object the device shows, not who may write it; every copy taken passes the signature, voucher and team log checks of any pulled object (`_verified_or_held`, `_unauthorized_writes`).
2. Exception: one, narrow. A row this device's own full resync left as unsent work gives way to a verified server copy from its base on, where `against_held` would keep the higher local number. That number is the device's own, confirmed by no server; the list names the row by version and hash, so a row changed since is judged as any. The same shape as the rejoin's rule (R13 x1, `REJOIN_HELD_META`), which sits at the same place.
3. Unsigned server data (INV-3): the list from 0 read after a drop is unsigned, as every pull page; only the signed objects in it are used and each is verified. What it leaves out changes nothing here (no delete, no "not served" marking: that stays the 410 path's).
4. Missing value / failure (INV-5): no list entry, a row changed since, a copy older than the base, a copy of the base version that is not the message held: all judged as before (kept; mutants PH5c, PH5e). A failed read of the list fails the pull before any local change; the request stays for the next pull. An object in the list that does not verify and is not a retired key's refuses the pull, as any served object.
5. Atomicity (INV-6): the list is written in the full resync's transaction; the drop notes and empties in one transaction (its read moved inside); the request is cleared and bases corrected inside the pull's transaction (and where the push stamps bases). `tests/test_inv6_every_writer_locked.py` passes unchanged (no lock site moved or added).
6. Emergency path (INV-2, INV-8): the full resync and `pull --drop-held` are the ways out of a hold; both keep their checks and their confirmations. A server cannot use the new path to roll an object back below what the device confirmed (INV-4: PH5c; R17-N1: PH5e), nor to make the drop useless by serving the dropped copy again (R11-P1-5: PH5d).
7. Stuck user (INV-7): the device no longer stays apart from the others with nothing queued and nothing shown; a change made on a row left no longer conflicts on every push.
8. Core vs client (INV-9): desktop (Python), beside the core's `against_held`, as the rejoin's rule is. The state it judges (a row a full resync left; a dropped hold) exists only on the desktop: the web keeps nothing between sessions; the phone has no drop. If the phone takes the rule, it belongs in the core as a field of the held copy passed to `against_held`.
9. Property test: the pinned program (`TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy`, settle); `tests/test_r13_resync_hold_gives_way_to_servers_copy.py`; mutants PH5a to PH5f.

Grep patterns of section 6 on the diff: no `except Exception`, no `or True`, no default of allow, no `INSERT OR REPLACE`, no `is_admin`/`owner_id` in a decision; every `get_meta` followed by `set_meta` is inside a transaction.

## Regression test and red

`tests/test_r13_resync_hold_gives_way_to_servers_copy.py` (9 tests, 20 s; a team, the admin's second desktop, the admin's identity rotated, the server signs the next version with the old key):

| test | on 959a2a1 |
|---|---|
| unsent delete left by the resync gives way after the drop (ph5's case) | fails: row stays (2, deleted), "the device keeps its unsent tombstone over the server's copy" |
| the same for a folder (its tombstone hid everything below) | fails |
| a change made on the row left goes out | fails: push `conflict` |
| unsent delete left gives way to a later copy (no drop) | fails: `equivocations` |
| a copy behind the server is asked for again after the drop [full_resync, pull] | fails: stays on version 1 |
| the dropped copy served again is not waited for again (R11-P1-5 guard) | passes (guard for PH5d) |
| a copy older than the base stays out (INV-4 guard) | fails only for want of the new mechanism (guard for PH5c) |
| the base version with other signed fields stays out (R17-N1 guard) | fails only for want of the new mechanism (guard for PH5e) |

Red command, run in a clean worktree of 959a2a1 holding only the new test file (`red_on_959a2a1.log`):

    python -m pytest -q tests/test_r13_resync_hold_gives_way_to_servers_copy.py   -> exit 1, 8 failed, 1 passed

`scripts/commit_discipline.py range 959a2a1 HEAD --verify-red` on the local commit carrying the draft message: exit 0. The program itself is the second proof: `PROGS=local-ph5 pytest zzh/test_prog.py` fails on 959a2a1 (`base_run.log`) and passes with the patch.

## Mutants (scripts/mutants.py, `--only PH5a PH5b PH5c PH5d PH5e PH5f` -> 6 of 6 killed)

- PH5a (revert, sync_apply): the row left outranks the server's copy.
- PH5b (revert, sync_vouchers): nothing asks again after a drop.
- PH5c (open, sync_apply): a copy older than the base comes in (INV-4).
- PH5d (branch, sync_vouchers): the dropped copy is held back again by the asking pull (R11-P1-5).
- PH5e (open, sync_apply): the base version signed again with other fields comes in (R17-N1).
- PH5f (revert, sync_state): a change on a row left goes out on a base no server held.

## What I ran (final code)

- `zzh/test_prog.py` with the program (new key) -> passed; the five scripted variants (`zzh/test_probe_variants.py`) -> all settle.
- `tests/test_r13_resync_hold_gives_way_to_servers_copy.py` -> 9 passed.
- `tests/test_r12_known_open.py` -> 6 xfailed (x2, sa, tl, sa3, tl4, sa4 still fail; ph5 moved out).
- `tests/test_sync_state_machine.py -k saved_program` -> 73 passed, 3 skipped.
- `tests/test_sync_state_machine.py -k "leaked or retired or full_resync or held or resync or conflict or restore"` -> 56 passed.
- `test_sync_state_machine_second_admin` (default run) -> passed.
- `test_sync_state_machine_team_log` (default run): fails in this worktree with "A holds a forged log record", the same example as on 959a2a1 (`zzh/programs/d10-tl-forged`, the oracle fault of the "forged" case; nothing in it touches a full resync or a hold). In a scratch worktree with `out/forged.patch` plus this patch's `src/` it passes (`final_tl_with_forged.log`).
- 97 test files near the change (names with resync, held, retired, voucher, equivoc, rejoin, rollback, tombstone, gc, drop, replay, inv3, inv4, stale, x1, reseed; conformance; the split, lock, authority and tooling inventories) -> 748 passed, 32 skipped.
- `ruff check src tests scripts` -> clean. Mutants -> 6 of 6 killed.

## Bookkeeping in the patch

- `tests/known_open_programs.json`: ph5 removed; `tests/property_programs.json`: added as `TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy` (same steps).
- `tests/test_r12_known_open.py` docstring and `docs/ZNAME_OBMEDZENIA.md` (row removed, new section "Opravené: ph5, plný resync so zadržanou kópiou (R13)").
- These files and `scripts/mutants.py` are also touched by the other cases' patches (each appends at the same places): the integrator merges them by hand.

## What stays open

- **Phone**: its full resync also leaves the row of a held object as it is (`mobile/lib/services/sync_service.dart`, "The copy this phone held of what waits stays as it is") and it has no drop. Whether a row with unsent work stays dirty there (then it goes out later) or not was not examined: no Flutter here, `mobile/` untouched. Worth a phone test of the first table row above.
- **While a hold lasts** (nobody dropped it, the server serves no verifiable copy) the desktop still shows its unsent work on that object, as before; `sezam status` names the hold. The row is replaced when the server's copy comes in.
- **A server that keeps serving the forgery**: a change the user makes on that object afterwards conflicts on every push until the server serves a copy the device can verify (the same as for a hold a plain pull made; before this patch such a change went out by accident, on top of the forged version's number). A server can refuse pushes anyway.
- The pull after each `--drop-held` reads the whole list once (paged); cost only.
- INV-9: the rule is in the Python client (see checklist 8).
- The default TeamLogMachine run stays red until the "forged" oracle fix lands (not this case).

## Draft commit message

```
R13-záver: what a full resync holds back gives way to the server's copy (ph5)

Known open since R13 (local default run of TeamLogMachine on f4b58dd, the same
on 06c2adf, e4c47a2 and 959a2a1): "sync did not settle", A lacks entry E5 that
B and C hold.

What happened (probed at the failing step). A deleted a folder and did not
send it: E5 in it is A's tombstone at version 4, queued, on the server's
version 3. The server, holding the signing key A's identity rotation had
retired, served version 4 of E5 signed with it during A's full resync. The
resync holds such a copy back (held_for_retired_key) and leaves the row as it
is (#513); the queue goes with every full resync (rule (b)). After it A held
E5 deleted at version 4 with nothing queued and nothing held once the hold
was dropped; the server, B and C held it live at version 3.

Three faults, each alone keeps a device apart from the others for good:

1. The row left was unsent work, no longer queued. A row without a queued
   write is read as the server's copy, so the server's real copy (one version
   below) was refused as older and an honest next version with the same number
   as an equivocation. The full resync now names such a row
   (unsent_left_by_full_resync: the server copy its work was made on and the
   row as left); a verified server copy from that base on replaces it. A copy
   older than that base stays a rollback (INV-4), and at the base's version
   only the very message this device holds counts (held_signed, R17-N1). The
   unsent work is in the copy the resync saved.
2. 'sezam pull --drop-held' forgot the held copy and nothing asked for the
   copy it had stood in for: it lies below the checkpoint the resync (or the
   pull) set, and no delta serves it. A device that had not pulled the last
   edit yet stayed on the older copy for good, with no unsent work at all
   (probed). The pull after a drop now reads the server's list from 0 and
   takes from it only the objects whose held copy was dropped; they are
   verified, held back or refused with the batch as anything served. The very
   copy that was dropped is not held again (R11-P1-5: the drop stays a way out
   from a server that keeps serving it).
3. A change the user made on a row left (the item brought back from the
   trash) was queued as a change of the row as left, a copy no server held:
   the server refused it on every push ("conflict") with no conflict to
   resolve. It now goes out as a change of the server copy the work left was
   made on.

No change of the oracle. The program moves from known_open_programs.json to
property_programs.json
(TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy).

What stays open (docs/ZNAME_OBMEDZENIA.md): only the desktop is changed. The
phone's full resync also leaves the row of a held object as it is
(sync_service.dart) and has no drop; not examined here (no Flutter in this
round). While a hold lasts, the desktop still shows its unsent work on such
an object; 'sezam status' names the hold.

Mutants (scripts/mutants.py), each killed by the new test: PH5a (the row left
outranks the server's copy), PH5b (nothing asks again after a drop), PH5c (a
copy older than the base comes in), PH5d (the dropped copy is held again),
PH5e (the base version signed again with other fields comes in), PH5f (a
change on a row left goes out on a base no server held).

Red on 959a2a1: python -m pytest -q tests/test_r13_resync_hold_gives_way_to_servers_copy.py -> 8 failed: the device keeps its unsent tombstone over the server's copy; stays on the copy from before the admin's edit; push 'conflict'

Ran: the new test (9 passed) and the program -> passed; tests/test_r12_known_open.py -> 6 xfailed; tests/test_sync_state_machine.py -k saved_program -> 73 passed, 3 skipped; the default run of SecondAdminMachine -> passed; the default run of TeamLogMachine fails as on 959a2a1 ("A holds a forged log record", the oracle fault of tl4) and passes with that oracle fix applied; the test files on resync, holds, vouchers, rejoin, reseed, tombstones, conformance and the split, lock and authority inventories -> 748 passed, 32 skipped; mutants PH5a to PH5f killed; ruff clean.

Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
1. Authority: unchanged. Which copy of an object a device shows, not who may write it; every copy taken passes the signature, voucher and team log checks of any pulled object.
2. Exception: one, narrow: a row this device's full resync left as unsent work gives way to a verified server copy from its base on, where the core's against_held keeps the higher local number. The number is the device's own, confirmed by no server; the list names the row by version and hash, and a row changed since is judged as any.
3. Unsigned server data: the list from 0 read after a drop is unsigned, as every pull page; only signed objects in it are used and each is verified. What it leaves out changes nothing here.
4. Missing value / failure: no list entry, a row changed since, a copy older than the base, or a copy of the base version that is not the message held: judged as before (kept, reported as served older). A failed read of the list fails the pull; the request stays and is asked with the next pull.
5. Atomicity: the list is written in the full resync's transaction; the drop notes its ids and empties the hold in one transaction (its read moved inside); the request is cleared and the base corrected inside the pull's transaction (and the push's, where it stamps bases), under the sync lock pull and push hold.
6. Emergency path: the full resync and 'pull --drop-held' are the ways out named for a hold; both keep their checks. A server cannot use the new path to roll an object back (PH5c, PH5e) or to make the drop useless (PH5d).
7. Stuck user: the device no longer stays apart from the others with nothing queued and nothing shown, and a change made on the row left no longer conflicts on every push.
8. Core vs client: desktop (Python), beside the core's against_held, as the rejoin's rule (R13 x1) is. The state it judges (a row a full resync left, a dropped hold) exists only on the desktop: the web keeps nothing between sessions, the phone has no drop. If the phone takes the same rule, it belongs in the core's against_held as a field of the held copy.
9. Property test: the pinned program (settle); tests/test_r13_resync_hold_gives_way_to_servers_copy.py; mutants PH5a to PH5f.

Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01QejAxAz5zWBdkCkgLJ8fWH
```
