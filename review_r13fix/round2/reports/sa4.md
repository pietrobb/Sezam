# sa4: a joined device whose first sync is a full resync keeps its own empty root and sends it

Case: `SecondAdminMachine-r13-run48930588678-sa4` (known open, `tests/known_open_programs.json`).
Classification: **product bug** (desktop client, `src/sezam/vault/sync_resync.py`). The oracle is right.
Not x1 class (no key lost, nobody locked out), but data can become invisible on a new device (below).

## Root cause (with the probe's evidence)

Failing assert: `C: <id> holds (True, 'Root', None), which no device ever wrote`, raised at C's full
resync in step 20 (`operator_loses_the_server_and_a_device_reseeds`).

What the object is: the root `Vault.create` gave C's vault before it connected. Probes
`sa4_probes/test_p1.py`, `test_p2.py` (logs `sa4_logs/p1.log`, `p2.log`) on 959a2a1:

1. Step 8 `C: connect` runs while the server has lost the team log the account's keys pin (the
   identity rotations of steps 3 and 5 published the anchor). The connect's pull is refused
   ("The server's team log does not match the independently confirmed genesis"). C stays on its own
   root: `root mark = 01M9P4S0WJ…` (version 1, no children, no entries, `outbox [write queued]`,
   no `object_server_seq` row), `joined_account_unpulled = 1`, `last_known_commit_seq = None`,
   `team_log` empty. The server holds no such node. C does nothing in steps 9..19.
2. Step 20: server lost, A reseeds, B and C take the full resync. After C's `full_resync`:
   `root mark = 01M9P4RXQA…` (the account's root, 1 child), but the row `01M9P4S0WJ…` is still there
   (top-level, version 1, 0 children, 0 entries), **still queued** (`outbox [write queued]`,
   `base_version 1` from the re-queue trigger), and `joined_account_unpulled` is cleared.
   `snapshot(C)` now shows it as a folder: `(True, 'Root', None)`.
3. C's next push sends it: `C push accepted ['01M9P4S0WJ…' (node), '01M9P4S0WH…' (its key)]`; the
   server holds it at `commit_seq 29` as a second top-level node of the admin account; A and B pull it
   (`stray row … parent None` on A, B, C; each logs "Server root … differs from local root …").
   Nothing hangs below it, on no device and on the server (`SERVER holds below stray: []`).

Why the full resync keeps it (`ResyncMixin.full_resync`):

- `own_root` (the vault's root mark, when the server does not serve that node) is kept "as it is":
  left out of the version reset, kept by `prune("nodes", …)`, its key kept, and its write queued
  again (`own_root_queued`). That rule was made for a team member's own root, which never goes up and
  must stay the root (SM81).
- At the end the root mark is decided again: the local root keeps it only if the server serves it,
  no served root opens here, or it holds something. For C none holds (the account's root opens with
  the account's KEK, C's root is empty), so the mark goes to the account's root.
- Nothing then removes the former root. A pull does this in `_adopt_server_root` (it deletes the
  pristine local root and its unused key); the full resync has its own root code and did not.
- The full resync also ends the `JOINED_UNPULLED` hold ("nothing goes out before the first pull took
  the account's tree", R15 goal #429), so the next push sends the queued row.

So the R15 fix (goal #429) closed "push before the first pull"; the same residue came back when the
first sync that takes the tree is a full resync instead of a pull.

User data below it: none, and there cannot be any: the mark moves only when the own root has no child
row and no entry (checked after the prune; what was unsent below it went to the saved copy by rule (b)).

Worse consequence than a stray folder (probe `sa4_probes/test_p3_soft.py`, log `sa4_logs/p3_base.log`,
on 959a2a1): `_adopt_server_root` on a new device takes the lowest id among the top-level nodes it can
open. If the late device's vault was created before the account's (its root has the lower id), a new
device adopts the stray empty root: `FRESH root = own (stray)`, `fresh lists []`: the whole account
tree is hidden on it. By reading only (not run, Flutter is not installed): the phone takes the last
top-level non-personal node it decrypts as the root (`vault_service.dart` "Find root node"), so it can
pick the stray as well.

## What I changed

- `src/sezam/vault/personal_root.py`: new `drop_unsent_root(db, root_id, key_id, served_keys=())`.
  Unbinds keys that name the node, deletes the node (the delete trigger removes its queued write and
  sent mark), and deletes its key unless the server holds it (`served_keys` or
  `pushed_dek_versions`) or a node, entry, history row, envelope or archive still refers to it.
- `src/sezam/vault/sync_resync.py`: after the root mark is set, if the vault's own root was kept
  (`own_root`), the server never held it (`not own_root_sent`) and the mark went to another node,
  `drop_unsent_root` removes it. (+8 lines; 821 lines, no size limit on this module beyond 1300.)
- `src/sezam/vault/sync_pull.py`: `_adopt_server_root` uses the same helper instead of its inline copy
  (one implementation of the step; -5 lines, 1279). Same effect for the pristine root; the helper is
  stricter about when the key may go (more references checked).
- `tests/test_r13_full_resync_drops_the_unsent_root.py`: regression test (below).
- `scripts/mutants.py`: mutant `UR1`.
- `tests/known_open_programs.json` -> `tests/property_programs.json`
  (`SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root`), `tests/test_r12_known_open.py`
  docstring, `docs/ZNAME_OBMEDZENIA.md`.

Not changed: the oracle, the server, the web, the phone, the core.

Cases I went through for the new condition (own root not served, never sent, mark moved away):

- Member with its own root, nothing or only a folder shared (SM81): no served root opens for a member
  (a root has no key of its own to share: `grant_member` refuses "This folder has no key of its own to
  share", probe `test_p4_member.py`), so the mark stays and nothing is dropped.
  `tests/test_review6_member_full_resync_root_sm81.py` passes.
- Own root the server held once and lost (`own_root_sent`): unchanged (kept and sent again). Other
  devices of the account hold that node as their root.
- Own root that held unsent work before the resync: rule (b) moves that work to the saved copy first;
  the emptied root is then dropped too when the account's root takes the mark. The saved copy is a
  whole vault file ('sezam restore PATH' replaces the vault with it), so it still holds the root.
- A second admin whose own root never went up and who opens the organisation's root by envelope: as
  in a pull's adoption, the own root goes when it is empty.
- The key: kept whenever the server holds it or anything still refers to it; FK checks are deferred in
  both callers, and no row can refer to the deleted node (no child, no entry, keys unbound).

## Checklist (docs/ROOT_CAUSE_PLAN.md section 6)

1. Authority: unchanged. Local rows of this device only, none another user's.
2. Exception: none added; one removed. The full resync now runs the pull's adoption step
   (one helper for both) instead of keeping a row no rule covers.
3. Unsigned server data: none new. Which root takes the mark is decided as before (a served node this
   device's keys open); the drop depends on that and on this device's own rows (`object_server_seq`).
   A server that withholds the account's root keeps the mark on the own root: nothing is dropped.
4. Missing value / failure: no served root that opens, or the own root holds something, or it was on
   the server once: nothing is dropped. A failure inside rolls back the whole full resync.
5. Atomicity: inside the full resync's transaction (and the pull's), under the oplock both hold.
6. Emergency path: the full resync now ends as the pull does (INV-2: no path with other rules).
7. Stuck user: no new state. Before, a new device could take the empty root and hide the tree.
   Nothing unsent is lost: the dropped root is empty, and the full resync saved the whole vault first.
8. Core vs client: desktop only. The web and the phone hold no vault before login; they make a root
   only for an account whose server serves none (read, not examined further; `mobile/` not touched).
9. Property test: program `SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root` (oracle: "holds
   …, which no device ever wrote", settle, new device), `tests/test_r13_full_resync_drops_the_unsent_root.py`,
   mutant `UR1`.

Grep patterns of section 6 on the diff: no `except Exception`, no default allow, no
`INSERT OR REPLACE`, no `is_admin`/`owner_id` read, the `get_meta_json` is inside the callers'
transactions.

## Red command

    python -m pytest -q tests/test_r13_full_resync_drops_the_unsent_root.py

On 959a2a1 (clean export of the commit plus the test file): exit 1, `1 failed`:
`AssertionError: the device's own empty root stays as a second top-level folder`
(`_top_level(late) == [own_root, account_root]`). With the soft probe the later checks fail there too:
the stray is on the server, on the other device, and a new device takes it as its root and lists nothing.
With the fix: 1 passed.

The test uses the real cause: an account with a team log, an identity rotation (the keys pin the log),
the server loses the log, a new device connects (pull refused), an admin device puts the log back, the
new device runs `full_resync(confirmed=True)`, pushes, writes a folder; another device and a new
device must show the account's tree with one top-level node.

## Mutant

`UR1` (revert, `src/sezam/vault/sync_resync.py`): the condition of the drop becomes `if False:`.
`scripts/mutants.py --only UR1` -> `UR1 killed (3 s)`, 1 of 1 (on a temporary local commit, removed again).

## What I ran (worktree `wt/sa4`, venv13, node 24)

- `PROGS=run48930588678-sa4 zzh/test_prog.py` on 959a2a1 -> failed as described; with the fix -> passed
  (also under its new key).
- `tests/test_r13_full_resync_drops_the_unsent_root.py` -> passed (red on 959a2a1, above).
- `tests/test_r12_known_open.py` -> 6 xfailed (sa4 moved out; the other six still fail).
- `tests/test_sync_state_machine.py -k saved_program` -> 73 passed, 3 skipped (phone programs: Flutter
  not installed), 8.6 min.
- `tests/test_sync_state_machine.py -k "not saved_program"` (scripted cases and the default runs of both
  machines, 26.7 min) -> 239 passed, 4 skipped, **1 failed**: `test_sync_state_machine_team_log`,
  "A holds a forged log record". It is the same example as `zzh/programs/d10-tl-forged.json` (the 17
  rules of the falsifying example match the program one by one), which fails the same on 959a2a1
  (see the reports of the cases forged / r13-sa3 / sa93): this change did not shift the default path.
- 77 desktop test files that call `full_resync(` or deal with root adoption / personal roots
  (incl. `test_integration_client_server.py`, `test_review6_member_full_resync_root_sm81.py`,
  `test_team_log_personal_root_desktop.py`) -> 630 passed, 29 skipped, 6 xfailed.
- `tests/test_review6_sync_client_split.py`, `test_inv6_every_writer_locked.py`, `test_core_ratchet.py`,
  `test_authority_map.py` -> 398 passed, 4 skipped.
- `ruff check src tests scripts` -> clean.
- Not run: the full suite, the stateful-deep run, anything on the phone.

## What stays open

- An account that already sent such a second 'Root' (before this fix, or by the pre-R15 path) keeps
  it: the fix prevents it, it does not clean up. A new desktop still picks the lowest id it can open
  among several top-level nodes of the account (`_adopt_server_root`), the phone the last one. Choosing
  the real root among two served ones (e.g. the one with content, or the one the log's founder made)
  and removing the empty one needs its own rule; not done here.
- Read, not run: a device that joined and never pulled can run 'sezam server reseed' on an empty
  server; it would seed the account with its empty root. The manual procedure names "the device with
  the newest team log", and such a device holds none, but `reseed_server` does not check that.
- The re-queue of a kept own root sets `base_version` on a row the server never held (the outbox
  trigger copies the row's version). Harmless as far as I saw (the server took the push), noted only.

## Draft commit message

    R13-záver: a full resync that adopts the account's root drops the device's own unsent root (sa4)

    Deep run 48930588678 on f4b58dd, sa4 (SecondAdminMachine, the same on 06c2adf
    and 959a2a1): "C: ... holds (True, 'Root', None), which no device ever wrote".

    C connected while the server had lost the team log the account's keys pin:
    the connect's pull was refused and C kept the root Vault.create gave it
    (empty, queued, never sent). After the server was lost and reseeded, C's
    first sync was a full resync. It gave the root mark to the account's root,
    but kept C's own root as a row with its queued write (the rule made for a
    team member's own root, SM81) and ended the "joined, not pulled yet" hold
    (R15, goal #429). The next push sent it: the server and every device of the
    account held a second top-level folder 'Root' nobody made. Nothing was ever
    below it. A new device takes the lowest top-level id it can open as the
    account's root: with a late device whose vault is older than the account's,
    that was the empty one and the account's tree did not show at all.

    A pull drops the pristine root when it adopts the account's
    (_adopt_server_root). The full resync now does the same when the mark goes
    to another node and the server never held the own root
    (personal_root.drop_unsent_root, used by both); its key goes with it unless
    the server holds it or something is still sealed with it. A member's own
    root keeps the mark as before (no served root opens for a member), and a
    root the server held once and lost is still kept and sent again.

    What stays open (docs/ZNAME_OBMEDZENIA.md): an account that already sent
    such a second 'Root' keeps it; the fix does not clean up.

    Mutant UR1 (scripts/mutants.py) reverts the fix; the new test kills it.
    The program moves from known_open_programs.json to property_programs.json
    (SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root).

    Red on 959a2a1: python -m pytest -q tests/test_r13_full_resync_drops_the_unsent_root.py -> 1 failed: the device's own empty root stays as a second top-level folder

    Ran: the new test and the program -> passed; tests/test_r12_known_open.py -> 6 xfailed; test_sync_state_machine.py -k saved_program -> 73 passed, 3 skipped; the rest of test_sync_state_machine.py -> 239 passed, 4 skipped, 1 failed (test_sync_state_machine_team_log, "A holds a forged log record", the d10-tl-forged example that fails the same on 959a2a1); 77 test files around full resync and root adoption -> 630 passed, 29 skipped, 6 xfailed; tests/test_review6_sync_client_split.py, test_inv6_every_writer_locked.py, test_core_ratchet.py, test_authority_map.py -> passed; mutant UR1 killed; ruff clean. The full suite and the stateful-deep run are left to CI.

    Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
    1. Authority: unchanged; this device's own rows only.
    2. Exception: none added. The full resync runs the pull's adoption step (one helper) instead of keeping a row no rule covers.
    3. Unsigned server data: none new; the root that takes the mark is a served node this device's keys open, as before. A server that withholds it leaves the own root in place.
    4. Missing value / failure: no served root that opens, an own root that holds something, or one the server held once: nothing is dropped. A failure rolls the full resync back.
    5. Atomicity: inside the full resync's (and the pull's) transaction, under the oplock.
    6. Emergency path: the full resync ends as the pull does (INV-2).
    7. Stuck user: none new; a new device no longer takes an empty second root and hides the tree. The dropped root is empty and the full resync saved the vault first.
    8. Core vs client: desktop (Python). The web and the phone hold no vault before login.
    9. Property test: program r13-sa4 and tests/test_r13_full_resync_drops_the_unsent_root.py; mutant UR1.
