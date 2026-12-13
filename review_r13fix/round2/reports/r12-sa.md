# r12-sa: "m6 has an envelope of a folder's current key the log gives them no access to"

Program: `SecondAdminMachine-r12-run48687804982-sa` (known open since R12, manual stateful-deep 48687804982).
Base: `959a2a1`. Worktree: `/tmp/claude-0/s/307991339862/scratchpad/wt/r12-sa`.
Patch: `/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa.patch` (round 2; the round-1 patch and report
are kept as `/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa_r2/r12-sa.v1.patch` and `r12-sa.v1.md`).

## Verdict

Product and oracle. Three things, all handled:

1. **The reported assert is an oracle gap, not a leak.** The envelope belongs to a grant the admin
   made and still wants; its `access.set` waits in the queue of the device that made it and goes out
   with that device's next push. No key had to be re-keyed. The oracle is narrowed for exactly that
   state (invariant named, attack test outside the oracle, mutant).
2. **Product fault next to it (x1 class), fixed.** A device that pulled the envelope while the
   server's log lacked the grant refused it (right) and forgot it (wrong): once the grant was back,
   the member's desktop never opened the folder, and nothing said so. The oracle now checks it.
3. **Second product fault in the same window (confidentiality), found by the review's probe, fixed
   in this round.** A member removed on the admin's other device while the grant's record was lost
   left nothing to re-key; the server kept their envelope live on the folder's current key for as
   long as the granting device stayed away. The removal now re-keys the folder and withdraws the
   envelope.

## The review's issues, one by one

| Review issue | Answer |
|---|---|
| 1. A removed member keeps a live envelope of the current key when B removes them and A does not sync again (`test_b_removes_the_member_and_a_never_returns`: "re-keyed 0", one key generation, envelope live). | The reviewer is right; reproduced on 959a2a1 and on the round-1 patch. It is a product fault, not a missing decision. Fixed (below). |
| 2. Required change: in `_with_writes_the_log_now_allows` put a kept envelope back through `_apply_envelope` when this account signed it and its target is in the log and not active; deliver with a regression test red on 959a2a1, a mutant, and the usual runs. | Done, and two things more that the probes asked for: (a) `revoke_member` pulls for the kept envelope itself, so the removal made on B re-keys at once ("re-keyed 1") instead of at B's next sync; (b) a kept envelope of this account's whose folder key another account replaced meanwhile (a handover re-key by a second admin that removed the member) is not dropped from the list but withdrawn. Regression test `tests/test_r13_refused_grant_of_a_removed_member.py` (3 tests, red on 959a2a1), mutants EH2, EH3, EH4. Two devices re-keying for the same removal when A returns: covered by the test's last part (A pulls and pushes, invariants, settle, the folder still has exactly two key generations) and by the reviewer's own probes re-run on the final tree. |
| 3. `docs/ZNAME_OBMEDZENIA.md` must state what stays open for a member that is still active. | Done: a section "Zostáva otvorené" with the active-member window, why no other device closes it, the admin's two ways out, the removed-member window that remains, and the phone. The "share again on B" way out is probed (below), not only claimed. |
| Note: the report said 77/74 pinned programs. | Miscount, corrected: 76 programs, 73 passed, 3 skipped (need Flutter). |

## Root cause, with the evidence

Probes: `/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa_probes/` (round 1: `test_p1.py` timeline,
`test_p2.py`/`test_p3.py` what the devices hold; `p1_base.txt`, `p3_early_base.txt`, `p3_late_base.txt`
are their output on 959a2a1), `/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa_r2/` (round 2:
`test_v1_probe.py` = the reviewer's probes, `test_r2_probe.py` = second admin) and
`/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa_r3/` (final re-runs: `probes.log`,
`probe_share_again.log`).

### 1. The reported assert (oracle gap)

Timeline of the program (server log, each device's copy, the queue, the server's envelopes before
each step; `p1_base.txt`):

| step | what | server log | A's copy | B's copy | envelope of F2's key to m6 |
|---|---|---|---|---|---|
| 10 `grant` | A shares F2 (write) with m6: envelope + `access.set` in one request | 7 records, #6 = `access.set(F2, m6, write)` | the same 7 | 6 (has not pulled) | live, commit 25, signed by the admin |
| 11 `operator_loses_the_log` | the server's log is gone (m7's forged restore is refused) | 0 | 7 | 6 | live |
| 13 `revoke` (B, m7) | B puts back its 6 records and appends `member.remove(m7)` as #6 | 7, #6 = `member.remove(m7)` | 7, #6 = the grant (a fork) | 7 = the server's | live; the oracle's existing exception holds ("a grant waits in a device's copy") |
| 15 `server_lies_into_full_resync` | A follows the server's log (`team_log_fork.follow_fork`: "1 own change(s) queued again") | 7, no access for m6 | 7 = the server's; **queue: `access.set(F2, m6, write)`** | 7 | live, the log gives m6 no access -> **the assert** |
| (settle) | A's push appends `access.set(F2, m6, write)` as #7 | 9 | 9 | 9 | live, the log gives the access; the invariant holds with `settled=True` |

How the envelope came to exist: an honest grant (envelope and `access.set` atomic, INV-6). How it
came to be alone: the operator lost the log and another device of the same admin restored a shorter
copy and wrote on it. Why it survives: the device that made the grant makes it again (goal #442).
The oracle accepted this wait while the record sat in A's copy of the log, but not once A had
followed the server's log and the same change sat in A's queue. Same state, other representation.

The narrowing is tied to evidence so that it does not hide the bug class the invariant guards (an
envelope sent without its `access.set`, R15 #441): the grant (author, folder, member) was a record a
restore took from the server (`_note_grants_lost`), the `access.set` is queued (not set aside) on a
device of the admin that signed the envelope, that device withdrew records the server lost
(`team_log_withdrawn`), and never at the settle.

### 2. The refused envelope is forgotten (x1 class)

Not in the program's path (there m6 syncs only after A's push):

* `p3_late_base.txt` (m6 syncs after A's push): m6's desktop holds the envelope row and opens E5.
* `p3_early_base.txt` (m6 syncs once in the window, A pushes, m6 syncs again, settle):
  `Envelope ... refused by the team log`; afterwards `m6 envelope rows []`, `m6 snapshot {}`,
  `m6 pending []`, and `SETTLED OK`. The folder never opens on m6's desktop and the oracle is green.
* The same for B (the admin's other device): `B envelope rows []` for good.

Cause: `sync_apply._apply_envelope`, branch "Envelope %s refused by the team log": `return` with
nothing kept. The sibling case, a key the log does not name yet, was fixed in R19
(`UNKNOWN_KEY_ENVELOPES_META`); a key the log names but does not give yet was not.

### 3. A removal in the window re-keys nothing (confidentiality)

The reviewer's probe, on 959a2a1 and on the round-1 patch alike: A grants, the log is lost, B puts
its copy back, B runs `revoke_member`, B pulls and pushes three times: `revoke -> re-keyed 0`, one
key generation, the envelope live on the server, the member inactive in the log.

Cause: `revoke_member` finds the folders to re-key through the log's access and the envelope rows
the device holds. The log named no access (the grant's record was lost) and B held no row (it had
refused the envelope), so there was nothing to re-key. The mechanism for exactly this exists
(`_apply_envelope`, R16-N8: this account's envelope to a removed member, refused, is held as a
withdrawal and `queue_revoked_holders` re-keys for it), but it runs only when the envelope arrives
in a pull *after* the removal; here it had arrived before, and was forgotten (base) or kept and
never looked at again (round 1).

After the fix (`r12-sa_r3/probes.log`, the reviewer's five probes and the two second-admin ones,
8 passed): `B: revoke member -> re-keyed 1`, `RESULT member active False live envelopes of the
current key to the removed member: []`; with A returning the settle is green.

## What changed

Product (desktop, Python):

* `src/sezam/vault/sync_apply.py` `_apply_envelope`: a live envelope the log refuses on its
  folder's **current** key is kept as the server sent it (`LOG_REFUSED_ENVELOPES_META`, `vault_meta`
  key `envelopes_the_log_does_not_take_yet`). It is not stored in `access_envelopes` and opens
  nothing. Any newer copy of it (its tombstone) takes it off the list. This account's own envelope
  to a member the log has removed is not kept: the existing held withdrawal (R16-N8) carries it.
* `src/sezam/vault/sync_writers.py` `_with_writes_the_log_now_allows`: on each pull a kept envelope
  goes back into the batch and through `_apply_envelope` (which judges it once more) when
  `teamlog.envelope_valid` now takes it, **or when this account signed it and the log has removed
  its member** (round 2): it is refused again and held for the removal's re-key, which withdraws it.
  A kept envelope whose key the log replaced is dropped (it can never become valid), except this
  account's own to a removed member, which is withdrawn (round 2).
* `src/sezam/vault/revocation.py` `revoke_member` -> `_queue_refused_grants` (round 2): when a kept
  envelope names the member just removed, the removal pulls and calls `queue_revoked_holders`
  itself, so it re-keys at once. A pull that fails (offline) leaves it to the next sync, which does
  the same (logged; the same `except (RuntimeError, OSError)` as the pull a few lines above it).
* `src/sezam/vault/sync_resync.py`: a full resync clears the list; the snapshot's own judgement
  fills it again.

Oracle (`tests/test_sync_state_machine.py`, unchanged since round 1):

* Strengthened: `TeamLogMachine._check_member_desktops` (settle): a member's desktop holds an
  envelope (not withdrawn) of every key the log gives the member and the server holds a valid
  envelope of. On 959a2a1 this finds fault 2 by itself.
* Narrowed: `an_envelope_goes_with_its_access` lets a grant a followed fork left behind wait in its
  device's queue (conditions above), `not settled` only; bookkeeping `_note_grants_lost` at the
  three places a restore takes log records.

Tests, programs, docs:

* `tests/test_r13_refused_envelope_waits_for_the_log.py` (regression, fault 2; 3 tests).
* `tests/test_r13_refused_grant_of_a_removed_member.py` (regression, fault 3; 3 tests, round 2):
  the removal on B, with and without an early sync of the member, A away: no live envelope to the
  removed member, two key generations, `rekeyed == 1`, nothing left waiting; then A returns and the
  settle holds with still two generations. And a removal made by another account holding the admin
  role (handover, removal, handover back): B withdraws the envelope of the retired key.
* `tests/test_r13_remade_grant_waits_in_the_queue.py` (attack test outside the oracle).
* `tests/property_programs.json`: `SecondAdminMachine-r13-r12sa-remade-grant-waits-in-the-queue`
  (moved from `tests/known_open_programs.json`); `tests/test_r12_known_open.py` docstring;
  `docs/ZNAME_OBMEDZENIA.md` (what was fixed and the section on what stays open).
* `scripts/mutants.py`: EH1, FQ1 (round 1), EH2, EH3, EH4 (round 2).

## Why it is safe (checklist, section 6)

1. Authority: unchanged. A kept envelope is not in `access_envelopes` and opens no key. It is
   applied only by `_apply_envelope`, by `teamlog.envelope_valid` on the device's verified log. The
   removal's re-key and the withdrawal of this account's own envelope are decided on the log's
   `member.remove` (R16-N8, `queue_revoked_holders`: admin by the log only).
2. Exception: none added to a rule. The refusal stays; the refused copy is kept for the next
   judgement, as R19 does for a key the log does not name yet. Once its member is removed, this
   account's own copy takes the path a first pull after the removal already takes (R16-N8).
3. Unsigned server data: none new. The kept copy's signature was verified by the pull that brought
   it (the signer is the account whose key verified it); `access_level` must equal the log's level
   as before, and the held withdrawal reads it only as 'read' or 'write' for the row it withdraws.
   A server can replay the same envelope at any time with the same result.
4. Missing value / failure: no team state, an unknown target or a log that does not take it: not
   applied. A refused team log stops the pull as before; a failure rolls the list back with the
   batch. The removal's extra pull failing leaves the kept envelope to the next sync.
5. Atomicity: the list is read and written inside the pull's (and the full resync's) transaction,
   under the oplock, with the row the envelope becomes or the withdrawal that holds it.
6. Emergency path: the full resync clears the list and judges the snapshot by the same code.
   Nothing new is offered to or triggered by the server.
7. Stuck user: the member's desktop opens the folder once the grant is back (before: never). A
   removal re-keys through the existing queue (ways out as before: `sezam push`,
   `sezam abandon-rekey`).
8. Core vs client: the rules (`envelope_valid`, `current_key`) are the core's; keeping a pulled
   object is each client's storage. Desktop only. The web judges the envelopes it holds at every
   use and is not affected. The phone is (below).
9. Property test: `_check_member_desktops` (new), `_check_members` (a revoked member has no live
   envelope), the pinned program, the three test files, mutants EH1, FQ1, EH2, EH3, EH4.

Grep patterns of section 6 on the `src` diff: no `except Exception`, no default allow, no
`INSERT OR REPLACE`, no `is_admin`/`owner_id` read from the server, no meta read or written outside
the transaction. Module sizes: `sync_writers.py` 471, `sync_apply.py` 795, `sync_resync.py` 815
lines (limit 1300).

Oracle narrowed: INV-6 a grant whose record a restore took from the server may wait in the queue of
the device that made it, once that device followed the server's log, until its push makes it again;
settled, none. Mutant: FQ1.

## Red on 959a2a1 and what ran

Red (the patch's test files on 959a2a1's product code, worktree `wt/r12-sa-r2-base`, log
`out/r12-sa_r3/red_base.log`):

    python -m pytest -q tests/test_r13_refused_envelope_waits_for_the_log.py tests/test_r13_remade_grant_waits_in_the_queue.py tests/test_r13_refused_grant_of_a_removed_member.py
    -> 7 failed, exit 1. None is a missing name:
       2x "the removed member keeps a live envelope of the folder's current key"
       1x "the removed member keeps a live envelope the admin's device refused"
       2x "the member's desktop does not open the folder the log gives it"
       1x the wait list is empty (`test_what_waits_is_not_used_and_a_withdrawal_ends_the_wait`)
       1x "member m6's desktop holds no envelope of key ..., which the log gives them and the server holds an envelope of" (the attack test, through the new check)

With 959a2a1's own oracle the attack test fails in the replay with the original message (round 1,
confirmed by the reviewer).

Ran in the worktree (Node 24, venv13). "Re-run" = run again on the final tree after the machine
restarted in the middle of round 2; the others ran on the same product files (their last change is
older than the run) and their logs are in `out/r12-sa_r2/`.

* The pinned program (`PROGS=r12sa zzh/test_prog.py`): passed (re-run).
* The three new test files, `tests/test_r12_known_open.py`, `tests/test_review6_sync_client_split.py`:
  11 passed, 6 xfailed (re-run).
* `tests/test_sync_state_machine.py -k saved_program`: 73 passed, 3 skipped (`saved.log`).
* The rest of `tests/test_sync_state_machine.py` (`-k "not saved_program"`, the default runs of
  both machines among them): SM_REST_RESULT (re-run, `out/r12-sa_r3/sm_rest.log`).
* 206 test files near the change (`near.txt`): 2236 passed, 149 skipped, 1 xfailed (`near.log`).
* Random runs, 20 examples each: seed 3141 SecondAdminMachine passed, TeamLogMachine passed; seed
  1618 TeamLogMachine passed, **SecondAdminMachine failed** with "B: ... cannot be decrypted
  (DEK not found)" after a second reseed. Its program (`out/r12-sa_new_programs/sar2.json`) fails
  with the same message on a clean 959a2a1 (`out/r12-sa_r3/sar2_purebase.log`) and with the patch
  (`sar2_patch.log`): an old fault, not this patch's. See "Found on the way".
* The reviewer's probes and the second-admin probes: 8 passed (re-run, `out/r12-sa_r3/probes.log`).
* `scripts/mutants.py --only EH1 FQ1 EH2 EH3 EH4`: 5 of 5 killed (re-run, `out/r12-sa_r3/mutants.log`).
* `ruff check src tests scripts`: clean (re-run).
* `scripts/commit_discipline.py msg` on the draft message and `range 959a2a1 HEAD --verify-red` on a
  temporary local commit carrying it: DISCIPLINE_RESULT.
* The patch applies on a clean 959a2a1 (`git apply --check`); `zzh/` is not in it.

## Mutants

| Name | File | What it reverts | Killed by |
|---|---|---|---|
| EH1 | `sync_apply.py` | the refused envelope is not kept | `tests/test_r13_refused_envelope_waits_for_the_log.py` |
| FQ1 | `team_log_fork.py` | a followed fork does not queue this account's lost grant again | `tests/test_r13_remade_grant_waits_in_the_queue.py`, through the narrowed invariant itself (the mutant named for the oracle narrowing) |
| EH2 | `sync_writers.py` | a kept own envelope is not judged again once the log removed its member (the reviewer's condition) | `tests/test_r13_refused_grant_of_a_removed_member.py` |
| EH3 | `sync_writers.py` | a removed member's kept envelope is dropped, not withdrawn, once another account re-keyed its folder | the same |
| EH4 | `revocation.py` | the removal does not pull for the kept envelope (re-keys nothing itself) | the same |

## Found on the way (not this case; programs in `out/r12-sa_new_programs/`, format of `zzh/programs`)

1. **`sar2.json` (SecondAdminMachine, 20 steps; new in round 2): "B: <entry> cannot be decrypted
   (KeyError: DEK not found)"** at the end: after a second "database lost + reseed by A", B takes
   the account keys over and does a full resync, and one entry A deleted earlier stays unreadable
   on B. Before that: a password change, a second admin that removes m7 during a handover, a
   made-up 410 full resync on A, a withheld key. It looks like the x1 class (a device cannot read
   after a reseed), so it should get its own case. Fails the same on a clean 959a2a1. Not analysed.
2. **`sadk1.json`, `tldk2.json`: an envelope sealed with a retired identity key** (the fault case
   d9-sa93 fixes). Found when the new check asked the member's desktop to *open* the key. With the
   `src/` part of `sa93.patch` on top of this patch both programs settle and the desktop opens every
   key. Because of it the delivered check asks for "holds"; once sa93 is in it can ask for "opens"
   (`member.vault.dek_mgr.unlock_dek(dek_id)`; do not zero the result, it is the manager's cached copy).
3. **`tldk3.json` (TeamLogMachine): "W: create folder F11 under ROOT failed: Atomic batch conflict".**
   Fails the same on 959a2a1. Not analysed.
4. **`sadk2.json` (SecondAdminMachine): "A: push raised RuntimeError(The queued team changes were
   refused again and again)"** after a lost log and a reseed. Fails the same on 959a2a1; looks like
   the d9-sa91 family. Not analysed.
5. **`tldk1.json` (TeamLogMachine): "m10's team log forks from the server's at record 3".** Fails
   the same on 959a2a1. Not analysed.

## What stays open

* **A member that stays active (by design, documented in `docs/ZNAME_OBMEDZENIA.md`).** From the
  restore of the shorter log until the push of the device that made the grant, the server holds a
  live envelope of the folder's current key with no access in its log. No device withdraws it or
  re-keys for it. Honest clients refuse it (the desktop keeps it and does not use it); a member that
  pulled the key while the grant stood keeps it, and a modified client can take it from the
  server's envelope in the window. If the granting device never syncs again, the window does not
  close by itself. Why another device of the admin does not close it: from the envelope it cannot
  know whether the grant will be made again (a re-key or a withdrawal would then take from the
  member a folder the admin gave them), and it may not make the grant itself, because the level in
  the envelope is unsigned and only the log decides access (INV-1, INV-3). The admin's ways out on
  another device, both probed: **share the folder again** (`out/r12-sa_r3/probe_share_again.log`:
  B grants again, the member opens the folder with A away, both envelopes are valid by the log, and
  the settle holds after A returns) or **remove the member** (fault 3 above, now re-keys). `sezam
  status` does not point at such an envelope; the product has no "unshare one folder" command.
* **A removed member, the remaining window.** From the removal until the next pull and push of any
  device of the account that signed the envelope (zero when the removal is made on such a device).
  If no device of that account syncs again, nobody withdraws the envelope. When another account
  took the admin role, its handover re-key replaces the keys of the folders the former admin
  created, so the envelope is then of a retired key (probed, `test_r2_probe.py`: 3 generations, no
  live envelope of the current key), but it stays live on the server until a device of the signing
  account syncs.
* **Phone (not changed: no Flutter here).** Read in the code, not run: `teamLogRefusedPulls`
  (`mobile/lib/services/team_log_client.dart`) and `sync_service.dart` drop a refused envelope from
  the pull in the same way. The fix there is the same as on the desktop: keep a refused live
  envelope on its folder's current key in the `noWriteAccess` store, revive it in
  `writesTheLogNowAllows` once `TeamLog.envelopeValid` takes it or the log removed its member (own
  envelopes), clear it on a full resync. The web judges its stored envelopes at every use.
* `_check_member_desktops` asks "holds", not "opens", until sa93 is in (finding 2).
* `sezam status` on the member's desktop says nothing while a folder waits for the grant.
* Integration: the patch appends to `scripts/mutants.py`, `tests/property_programs.json` and
  `docs/ZNAME_OBMEDZENIA.md`, which other cases' patches also append to. The worktree's HEAD is a
  temporary local commit carrying the draft message; it is not for delivery.

## Draft commit message

File: `/tmp/claude-0/s/307991339862/scratchpad/out/r12-sa_commit_message.txt`.
