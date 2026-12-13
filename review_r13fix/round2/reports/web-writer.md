# web-writer: a move is finished for the items that missed it (the residual of sa0, 70a0df4), second version

Classification: **product bug** (web and desktop). No oracle change. Not x1 class (no key lost, no device locked out). The harm is data silently invisible on new devices, a queued web change stuck for good, and an edit lost without a conflict.

Patch: `/tmp/claude-0/s/307991339862/scratchpad/out/web-writer.patch` (13 files, applies to 959a2a1 with `git apply --index`). Worktree: `/tmp/claude-0/s/307991339862/scratchpad/wt/web-writer` (HEAD there is a throw-away commit for the mutant check; integrate from the patch).

## What changed since the first version (the review's issues)

The reviewer was right on every point. Nothing is disputed.

| Review issue | What I did |
|---|---|
| Blocking: `finish_for_held` sealed by state, so an item planted through the gate's walk of a refused folder copy was sealed and pushed under the admin's signature | The state sweep is gone. A desktop seals again only on its own evidence (the three cases under "What changed"). The reviewer's attack is now `test_a_lying_server_gets_no_item_sealed_where_its_author_could_not_write` (two variants); it passes on 959a2a1 and with the patch. |
| Required: (a) seal what is held under exactly the folder's former key in `follow_pulled_move`; (b) seal what `left_by_a_move` took; (c) the mover's "folder came back in the same batch" case by the own-unsent-move test, not a sweep; healing of old vaults limited or dropped | Done as asked. (a) is `moved_items.seal_held_by_others`, called from `follow_pulled_move`. (b) and (c): `left_by_a_move` notes each copy with the team folder the evidence holds for (`vault_meta moved_items_to_finish`, written in the pull's transaction), and `finish_taken` seals only the noted ones that are held in that very folder. Healing by state is dropped (see "What stays open", point 7). |
| `left_by_a_move.folder_above` computed the target through a refused folder copy | The walk now stops (nothing taken, nothing noted) at a folder whose copy in the batch is refused. Test `test_a_refused_folder_copy_does_not_say_where_an_item_is`, mutant ML8. While probing this I found the same fault with an **older** copy of a folder (below); the walk now counts a batch folder copy only when the pull applies it. Tests `test_an_older_folder_copy_does_not_say_where_an_item_is` (two variants), mutant ML8s. |
| Report the core's gate fault separately | Described under "The gate fault in the core" and in `docs/ZNAME_OBMEDZENIA.md`. Not fixed here: it is in the Rust core and concerns all three clients. The patch no longer depends on it. |
| The push cache kept the write that gave way | `self._push_cache.pop(obj_id, None)` in the `gives_way` branch; asserted in `test_two_devices_sealing_it_again_leave_no_conflict`; mutant ML6c. |
| Stale key-only marks (not verified by the reviewer) | The mark now includes the server copy the seal was made on (`base_version`, `base_hash`). A row queued again after its seal went out has another base, so the old mark no longer matches. Test `test_a_write_queued_again_after_it_went_out_is_no_key_only_write`, mutant ML5b. Marks of writes no longer queued are still dropped after each pull, and an empty mark set is deleted instead of stored. |
| `held_under_another_key` scanned all entries on every pull; a write transaction on every pull | The scan is gone. After a pull the client reads two `vault_meta` keys and takes a write transaction only when one of them exists. `left_by_a_move` runs one query over the outbox (unsent folder moves) per pull. |

Two more faults found while reworking, both fixed and tested:

- A device that pulled the move but may not seal (a read-only member) showed **nothing** in the folder until its next pull, and its **own unsent item** there never again (the only copy of that work no longer opened): `follow_pulled_move` changed the folder's key and left the items it did not seal with no key of their own named, and the next pull's `_resolve_entry_deks` repairs only rows with no unsent write. Present on 959a2a1 (`test_a_read_only_member_queues_nothing[True]` and `test_a_read_only_member_still_reads_its_own_unsent_item` fail there on exactly that). The unsealed rows now keep reading with the former key. Mutant ML2r.
- A device pulling from 0 never took such an item, because the keys arrive in the same batch and were not yet in the table the check read. Keys in the batch now count, so the first new device of an account that may write there finishes the move itself (`test_a_new_device_of_the_admin_takes_it_and_seals_it_again`).

## Root cause (probed)

Probes: `/tmp/claude-0/s/307991339862/scratchpad/out/web-writer_probes/` (`zzh_probe2.py` keys and gate verdicts with the web as writer, `zzh_probe3.py` lost desktop writer, `zzh_probe6.py` an edit racing the move, `zzh_audit.py` the old-vault audit, `zzh_review1_*.py` the reviewer's probes, `zzh_probe_stale_folder_copy.py` the older-copy variant of the gate fault).

The gate rule (core `teamlog::rules::item_refusal`): an item sealed with a key the log knows must be in the team folder of that key, else "sealed with another folder's team key". A move below a team folder with another key therefore has to seal everything in the folder again. The mover does that for what it holds at the moment of the move; 70a0df4 added the desktop that wrote a late item. Nobody else did.

Probe 2 (web writer, 959a2a1), ids shortened:

    team QZ2TBK (key QZ2TBM), sub P3CFZP (key P3CFZQ), moved 8PW1PZ (key QZ2TBM; P3CFZQ after the laptop's local, unsent move)
    web saves entry RCYQYQ in 8PW1PZ: on the server parent 8PW1PZ, v1, sealed QZ2TBM
    laptop pull: gate objects [8PW1PZ node parent QZ2TBK (its own push coming back), RCYQYQ entry] -> blocked []
    laptop push: server node 8PW1PZ parent P3CFZP v2; entry RCYQYQ still v1 under QZ2TBM
    fresh device, pull from 0: blocked [RCYQYQ], "sealed with another folder's team key"  -> FRESH sees []

Three more facts on 959a2a1: whether the mover itself holds the late item is an accident of what the batch carries; a change queued in the page before the move is refused by the server on every Retry; and an edit another device makes while the move is unsent is refused by the mover, whose own seal of the older content then replaces it on the server with no conflict (probe 6: every device ends with "old name").

## What changed

**Web** (`web/static/js/app.js`, inline in `resealUnderFolderSuccessor`; unchanged since the first version): this account's own write (queued, or the server copy it signed) whose key is a team key of a folder it is no longer in is sealed again under the key a new write in that place takes. The push rule judges it.

**Desktop** (`src/sezam/vault/moved_items.py`, 376 lines, not a `sync_*` module; wired in `personal_root.py`, `sync_apply.py`, `sync_pull.py`, `sync_resync.py`, `sync_writers.py`, `crud.py`). A copy is sealed again, one version up under its folder's key, only where the account could edit it by hand (`teamlog.may_seal` and `may_write` in the target, and admin, owner or shared for editing), and only in one of three cases:

1. **Held when the move arrived** (`seal_held_by_others`, from `follow_pulled_move`). For each folder whose key the pulled move changes on this device, what is held there live and unqueued under exactly the former key, when that key is a team folder's current one. The copy was valid in that folder; the mover does the same for all it holds. Before, only this device's own writes.
2. **Taken by the pull** (`left_by_a_move`, branch A). The gate refused the copy for that key alone, and its signer could have written it where it is after the pull: the log lets them write in the team folder of its key and in the one above it, and both keys are held or arrive in the batch.
3. **Only this device's own unsent move puts it there** (`left_by_a_move`, branch B). Where the server holds the folder, as far as this device knows (`base_parent` of its queued folders), the copy is valid. Taken when the gate refused it by this device's tree; only noted when the gate let it through because the batch carried the folder as the server holds it (the original probe).

Where a copy is, is read from the folders as they are after the pull. A folder copy of the batch counts only when the pull applies it: not refused, newer than the one held, and not standing against an unsent write here. Any other copy on the walk means nothing is taken and nothing is noted.

Also:

- Key-only marks (`note_key_only`, `gives_way`): a queued write that only changed the key of the server copy below it gives way to a newer pulled copy without a conflict; an edit, a move or a delete on top stays a conflict; a row in an unsent re-key batch is never given up. The mark names the base it was made on, and the push cache entry goes with the write.
- Pull, full resync and the once-per-old-vault audit use `left_by_a_move`; the audit does not remove what a pull would take.

Results on the probes with the patch: the original probe ends with `FRESH sees ['from the web']`; the reviewer's subfolder probe ends with the subfolder and its item under Sub's key on the server, the mover, the third device and a fresh one; the reviewer's cache probe prints `cache None`; the reviewer's attack leaves the server's copy at v1 signed by bob and `FRESH: P [] LAPTOP: P []`.

## The gate fault in the core (older than this patch, not fixed here)

`core/src/authority.rs`: `Snapshot::node` returns the batch's copy of a folder whenever the batch has one, and `team_folder_above` walks it, whether or not that copy is applied. `decide` blocks an object only when its **direct** parent's copy is blocked. So an item in folder P, with P not in the batch and P below a folder G whose batch copy is not applied, is judged by where that copy claims G is. Two variants, both shown on 959a2a1:

- a **refused** copy (the reviewer's probe): bob writes in Team only; the server serves a copy of Sub/G signed by bob that moves G below Team, plus bob's item in Sub/G/P under Team's key. Gate: `blocked = [G]`, the item passes; the device lied to shows "phish" in Sub/G/P.
- an **older** copy (`zzh_probe_stale_folder_copy.py`): G was in Team and the admin moved it below Sub. The server serves G's copy from before the move again (the pull reports `served_older`) with a new item of bob's in G/P under Team's key. The device shows "phish" in Sub/G/P.

In both, with this patch, nothing is sealed or pushed: the fault stays a display fault on the one device the server lies to, as on 959a2a1. It is still an INV-1 fault there.

The fix belongs in the core, for all three clients: when judging an object, walk every folder above it; if one of them is a copy of this call that is blocked or held back, block the object as below a refused folder (the existing `below_refused` path judges it again later); and a batch copy that is older than the previous row of the same folder must not be walked either (the caller passes the previous rows; they need a version). I did not do it: it changes the gate of all clients, needs the Python binding and the wasm bundle rebuilt, and the phone's FFI cannot be rebuilt here. A desktop-only guard in `_unauthorized_writes` is possible but would make the desktop's gate differ from the web's and the phone's, so I left the decision to a case of its own.

## Why it is safe (checklist, docs/ROOT_CAUSE_PLAN.md section 6)

1. Authority: no account gets a right it did not have. The web seals only its own account's writes. The desktop seals on (1) a copy it held under the folder's own key when the move arrived, (2) a signer the log lets write in both team folders, (3) its own unsent move. It never seals because of the state it finds. It seals only where its account may edit by hand, and the server's push rule judges every new seal. Mutants ML3, ML4, ML4o, ML7, ML8, ML8s, ML9 open one check each and are killed.
2. Exception: `left_by_a_move` lifts one refusal of the pull gate, as `_writes_to_reseal_on_retired_keys` does after a re-key, and is stricter than the gate about which folder copies it walks.
3. Unsigned server data: `object_write_policy` (owner, policy) only decides whether a new seal is queued; a lie makes the server refuse it or keeps the device from sealing. The order of an item and a move is never taken from the server, and neither is a folder's place from a copy that is not applied.
4. Missing value or failure: no log, no signer, a key not held or not opening, a cycle or 64 folders above, a folder waiting for a re-key, a copy that does not open, a folder copy on the walk that is not applied: nothing is taken or sealed. No `except Exception`, no default allow.
5. Atomicity: taking and noting happen inside the pull's transaction; sealing, its marks and the removal of the note in one `BEGIN IMMEDIATE` after the pull; the mover's marks inside `move_node`'s transaction; giving way inside the pull's transaction. A crash between pull and sealing leaves the note for the next pull. `tests/test_inv6_every_writer_locked.py` passes.
6. Emergency path: the full resync and the audit of an older vault run the same function; nothing new can be started by a server answer beyond what a pull already does.
7. Stuck user: a queued web change refused for good now goes out; a read-only account queues nothing (ML4) and keeps reading what it holds (ML2r); a member does not queue a seal of an item it may not edit (ML4o); a copy that does not open fails no pull.
8. Core vs client: per client (JS, Python). What the core should get is below.
9. Property test: the pinned program `SecondAdminMachine-r13-d8-sa0-pulled-move-takes-target-key` and the two test files. No program belongs to this case, so the two program JSON files are unchanged.

Two devices at once: both seal the item again; the first push wins; the second device's push is refused, its next pull meets the first one's copy, and its own key-only write gives way (ML6).

## Red on 959a2a1

    export PATH=/opt/node24/bin:$PATH
    python -m pytest -q tests/test_r13_move_finished_for_late_items.py tests/test_r13_web_item_follows_moved_folder.py
    -> 22 failed, 6 passed (exit 1)

All 22 fail for behaviour ("assert [] == ['by the lost device']", "sealed with another folder's team key", "['old name'] == ['new name']", the queued web change refused); the file imports nothing the base lacks. The 6 that pass there are the guards that must hold before and after: the two variants of the reviewer's attack, the refused-copy and the two older-copy tests, and the member who may not edit the item. Log: `out/web-writer_logs/red_on_base.log`. With the patch: 28 passed.

## Ran (final code)

- the two new files and `tests/test_r13_pulled_move_takes_target_key.py`: 29 passed
- `tests/test_sync_state_machine.py -k saved_program`: 72 passed, 3 skipped
- `tests/test_r12_known_open.py`: 7 xfailed (unchanged), with `tests/test_review6_sync_client_split.py`, `tests/test_inv6_every_writer_locked.py`, `tests/test_core_ratchet.py`, `tests/test_mutants_harness.py`, `tests/test_tooling.py`, `tests/test_commit_discipline.py`: 102 passed
- 116 desktop test files that touch move_node, conflicts, the pull gate, full resync, the audit and the push cache (list in `out/web-writer_logs/near_desktop.files`): 910 passed, 89 skipped
- 57 web test files that use the changed page functions or a `WebTab` (list in `out/web-writer_logs/web_near.files`): 300 passed, 26 skipped. `app.js` and the web test file are byte-identical to the first version, whose wider web run (79 files) gave 507 passed, 26 skipped
- default derandomized machines: `test_sync_state_machine_second_admin` passed. `test_sync_state_machine_team_log` fails with "A holds a forged log record", as on 959a2a1 (case `forged`, an oracle fault). With the oracle part of `out/forged.patch` (`tests/test_sync_state_machine.py`, `tests/property_programs.json`) applied on top of this patch in a scratch worktree it passed (`out/web-writer_logs/default_team_log_with_forged_oracle.log`)
- all probes again on the final code: `out/web-writer_logs/probes_final.log`
- `ruff check src tests scripts`: clean
- `scripts/mutants.py --only` the 17 mutants below and PM1, PM1w, WR1: 20 of 20 killed
- after these runs I added one test (`test_a_read_only_member_still_reads_its_own_unsent_item`) and reworded one comment in `personal_root.py`; no code changed. Rerun on that state: the two new files, `tests/test_r13_pulled_move_takes_target_key.py`, the split and INV-6 tests (66 passed), ruff, the red run on 959a2a1, and mutants ML2r, ML2a, ML4 (killed)

Logs: `/tmp/claude-0/s/307991339862/scratchpad/out/web-writer_logs/`.

## Mutants (scripts/mutants.py)

| name | what it breaks | kind |
|---|---|---|
| ML1w | the page leaves its own write under the former key | revert |
| ML1 | the pull no longer takes a copy a move left behind | revert |
| ML2 | what a pull took or let through is never sealed again | revert |
| ML2a | a device that pulls a move seals only its own writes | revert |
| ML2c | the mover never seals what its pull let through with the folder | revert |
| ML2r | a read-only member no longer reads what stays under the former key | revert |
| ML3 | a copy is taken although its signer has no write access where it is | open |
| ML4 | a read-only account queues a new seal | open |
| ML4o | a member queues a seal of another account's item not shared for editing | open |
| ML5 | any write on a marked row gives way | open |
| ML5b | a write queued again after it went out still gives way | open |
| ML6 | two devices sealing at once leave a conflict | revert |
| ML6c | the push cache keeps a write that gave way | revert |
| ML7 | a copy is taken though no unsent move of this device explains it | open |
| ML8 | a refused folder copy says where an item is | open |
| ML8s | an older folder copy says where the server holds the folder | open |
| ML9 | a noted copy is sealed in another team folder than noted | open |

All are killed by the two new test files. One thing to know: no single-edit mutant makes the reviewer's exact attack succeed again, because that item is never a candidate now (no state sweep). Its second variant (the device has an unsent move of P) and the last lines of the test (a copy noted for another folder) are what ML8, ML8s and ML9 are measured against.

## What stays open

1. **The gate fault in the core** (above): a display fault on the device a server lies to. Needs a core fix for all three clients.
2. An item by an account the log gives **no write access in the target**, which the mover pulls only after its move went out and no device of an account that may edit there held before the move. Only the server knows it came before the move, and that order is unsigned (INV-3). This now also covers an item inside a new subfolder such an account made in the moved folder: the mover takes the subfolder before its push and the item one pull later, after it. A server rule that refuses a move into another team folder until the mover has pulled would close it; web and phone would have to handle the refusal.
3. Trade-off: a device that held a member's item before it saw the move finishes the move for it even when the member has no write access in the new place, as the mover does at move time. A server that withholds the move from that device while a writer of the former place keeps writing can stretch "before the move". The reviewer accepted this in the first round.
4. **The phone** is unchanged (no Flutter here). It needs the web's rule: after a pull, for a queued row and for a server copy its account signed, when `reseal_targets` says `as_is` but the key is the current key of a team folder that is not the one above the row, seal it again under the key a new write there takes; and drop such a write when the server answers with a conflict. Until then a phone-written item is finished by a desktop or web session of the same account, by the admin's desktop, or by the first new desktop of an account that may write there.
5. The web finishes only its own account's writes. The desktop finishes only moves below a team folder; for a move out of every team folder the desktop (70a0df4) and the web seal their own writes, nobody another writer's.
6. `sync_rekey._reseal_under_successors` decrypts other accounts' items without a guard (read in the code, not probed): a copy that does not open under a retired key would raise after every pull.
7. A state from before this patch is not repaired by itself: a folder left on its former key after a move pulled before 70a0df4, and another writer's item a device already holds under the former key. The desktop does not seal by state on purpose. An item its signer could have written in the new place is finished by a full resync (`sezam sync --full-resync`) or by the first pull of a new device.
8. The default `TeamLogMachine` run still fails until the `forged` case's oracle fix is integrated (see "Ran").
9. What the core should get, so the three clients share the rule: `reseal_targets` should answer `reseal` with the current key of the team folder above an object whose key is another team folder's current key; `authority_unauthorized_writes` should name copies refused only for "another folder's team key" as a class of their own.

## Draft commit message

    R13-záver: a move is finished for the items that missed it (web-writer, the residual of sa0)

    Probe with the web as the writer (959a2a1): the laptop moved a folder below a
    team folder with a key of its own while the page saved an item in it. The item
    stayed on the server under the former team folder's key; every device that
    pulled it after the move refused it ("sealed with another folder's team
    key"), so a new device never showed it. 70a0df4 made only the desktop that
    wrote such an item seal it again. The same when that desktop is lost before it
    pulls the move. Also found: a change queued in the page before the move was
    refused on every Retry for good; an edit another device made while the move
    was unsent was refused by the mover, whose seal of the older content then
    replaced it on the server without a conflict; and a read-only member that
    pulled the move showed nothing in the folder until its next pull, and its
    own unsent item there never again.

    The page seals its own write (queued, or the server copy it signed) again
    under the key a new write in that place takes (resealUnderFolderSuccessor).

    The desktop (vault/moved_items.py) seals a copy again, one version up, where
    its account could edit it by hand, and only on what the device itself knows:
    it held the copy under the folder's key when it applied the move
    (follow_pulled_move); or its pull took the copy because the signer could have
    written it where it is (the log lets them write in both team folders); or
    only the device's own unsent move puts the copy there. It never seals because
    of the state it finds: the core's gate walks a folder copy of the batch that
    is not applied (refused, or older than the one held), so a lying server can
    put an item where its author may not write on the device it lies to. That
    fault is older and stays open (docs/ZNAME_OBMEDZENIA.md); here the item is
    not sealed and not sent on. A folder copy counts for where an item is only
    when the pull applies it.

    A queued write that only changed the key is marked with the copy it was made
    on. A newer pulled copy replaces it without a conflict and its push cache
    entry goes; an edit, move or delete on top stays a conflict.

    What stays open (docs/ZNAME_OBMEDZENIA.md): the gate fault in the core; an
    item by an account without write access in the target that the mover pulls
    only after the move went out and no device that may edit there held; the
    phone (not changed); other accounts' items on the web; moves out of every
    team folder; states from before this change.

    Mutants ML1w, ML1, ML2, ML2a, ML2c, ML2r, ML3, ML4, ML4o, ML5, ML5b, ML6,
    ML6c, ML7, ML8, ML8s, ML9 (scripts/mutants.py); the new tests kill them.

    Red on 959a2a1: python -m pytest -q tests/test_r13_move_finished_for_late_items.py tests/test_r13_web_item_follows_moved_folder.py -> 22 failed, 6 passed: a new device does not show the item; the queued web change is refused for good; the edit is lost without a conflict; a read-only member shows nothing after the move

    Ran: the two new files and tests/test_r13_pulled_move_takes_target_key.py -> 29 passed; tests/test_sync_state_machine.py -k saved_program -> 72 passed, 3 skipped; tests/test_r12_known_open.py -> 7 xfailed; 116 desktop test files near the change -> 910 passed, 89 skipped; 57 web test files near the change -> 300 passed, 26 skipped; tests/test_review6_sync_client_split.py, tests/test_inv6_every_writer_locked.py -> passed; 20 mutants killed; ruff clean

    Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
    1. Authority: unchanged. The page seals only its own account's writes. The desktop seals a copy it held under the folder's own key when the move arrived, one whose signer the log lets write in both team folders, or one only its own unsent move puts there, and only where teamlog.may_write and the owner rule (crud._require_owner_write) let its account edit. The server's push rule judges each new seal.
    2. Exception: left_by_a_move lifts one refusal of the pull gate for copies this device seals again, as _writes_to_reseal_on_retired_keys does after a re-key; it walks only folder copies the pull applies.
    3. Unsigned server data: object_write_policy (owner, policy) only decides whether a new seal is queued; the order of an item and a move, and a folder's place by a copy that is not applied, are never taken from the server.
    4. Missing value / failure: no log, no signer, a key not held or not opening, a cycle, 64 folders above, a folder waiting for a re-key, a copy that does not open, a folder copy on the way that is not applied: nothing is taken or sealed.
    5. Atomicity: taking and noting inside the pull's transaction; sealing with its marks in one BEGIN IMMEDIATE under the pull's oplock; the mover's marks inside move_node's transaction.
    6. Emergency path: the full resync and the audit of an older vault run the same function; no new action a server answer can start.
    7. Stuck user: a queued web change refused for good now goes out; a read-only account queues nothing and keeps reading what it holds; a copy that does not open fails no pull.
    8. Core vs client: web (JS) and desktop (Python); the phone needs the web's rule and all three need the gate fix (listed as open).
    9. Property test: program SecondAdminMachine-r13-d8-sa0-pulled-move-takes-target-key (settle, new device) and the two new test files.
