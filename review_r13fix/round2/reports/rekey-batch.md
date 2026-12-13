# rekey-batch: "Atomic re-key batch conflict" on every push (d9-sa90, d9-sa92, run48687804982-tl)

Second version, after review 1 (verdict "revise"). Base: 959a2a1.
Worktree: /tmp/claude-0/s/307991339862/scratchpad/wt/rekey-batch.
Patch: /tmp/claude-0/s/307991339862/scratchpad/out/rekey-batch.patch (applies on a clean 959a2a1).
Logs of this round: /tmp/claude-0/s/307991339862/scratchpad/out/rk/v2/, probes of this round:
/tmp/claude-0/s/307991339862/scratchpad/out/rk/probes_v2/. Logs and probes of the first round
(named out/rk/*.log, zzh/pr/*.py below): /tmp/claude-0/s/307991339862/scratchpad/out/rk/.

Classification: product bug, two different root causes (sa90, sa92), both fixed in the
desktop client. The third program (tl) no longer raises this error on 959a2a1; it fails
later for another reason, is not fixed here and stays known-open (section 6).

## 0. What changed since the first version

The reviewer's findings, each with what I did:

1. BLOCKER, sa92 "folder waits" branch: confirmed. I reproduced both orderings with the
   reviewer's probe (test_q3b, test_q3c: "Carol lost the folder") on the first version.
   The branch sent the grant in parts (withdrawal + access.set without the envelope); if
   the other device's re-key landed first, the access.set met that re-key's envelope at the
   old level, which every client refuses.
   The sa92 half is redesigned (section 2). A grant batch that cannot go under its key is
   now undone as one unit and the grant itself is kept; it is made again as one atomic
   batch on the folder's current key once that key may be sealed. Nothing of a grant is
   ever sent without its envelope. The reviewer's three probes pass (q3b, q3c, q4), and
   they are regression tests now.
2. "Drive the step from the batch's own access.set records": done in a stronger form. The
   access.set is the kept grant (pending_states.waiting_grants); every push evaluates it
   against the log. The hole the reviewer named in the "key replaced" branch (the new key
   itself waits) is closed by the same path: there is only one path now.
3. INV-6 and docs: the unit is no longer split, so there is no window in which the member
   holds no envelope. While the grant waits the member keeps the envelope and the level
   they had (asserted on the server, in the log and on the member's own device).
   docs/ZNAME_OBMEDZENIA.md and checklist answer 5 are rewritten.
4. tl: agreed, it is not covered by this patch and needs its own case (section 6).

The sa90 half is unchanged (the reviewer found it sound).

## 1. sa90: the log moved a folder on to a key no device uses (x1 class)

### What the message hid
C's push fails with `folder_key_moved`: C's own re-key of m6's folder starts from the
folder's old key K0, while the team log says the folder is at KB (B's re-key). The pull
and the rebase cannot help: `superseded_rekey` is false (C's folder IS on its batch's new
key), `rekey_waiting_for_log_key` is None (C holds KB), `abandon-rekey` queues m6 again
and the next push builds the same re-key from K0. C is not the device at fault.

### Root cause (probe: zzh/pr/test_p3.py, DEV=B,C; log out/rk/p3_sa90.log)
The damage is done on B, one sync earlier:

1. B revoked m6; its re-key batch `{K0: KB}` stayed unsent (network down). Locally the
   folder is on KB, `deks.node_id` of K0 is NULL, of KB the folder.
2. A's identity rotation landed: every DEK went up wrapped again, K0 too (v2), and on the
   server K0 still names the folder (`parent_ref`), because the re-key has not landed.
3. B took the account keys over and pulled. `_apply_dek` wrote the server's
   `node_id = folder` on K0, and `_bind_pulled_deks` -> `_bind_team_folder_dek` bound the
   folder to it: "the folder's key is the log's current generation", and until B's batch
   lands the log's current key is K0. Trace, before / after that one pull on B:
   `nodes={'5CBWH': 'JC1M9'} deks={'5CBWJ': '-', 'JC1M9': '5CBWH'}` ->
   `nodes={'5CBWH': '5CBWJ'} deks={'5CBWJ': '5CBWH', 'JC1M9': '-'}`, batch still `{'5CBWJ': 'JC1M9'}`.
4. B's push then sent the gutted batch and the server took it:
   `POST /api/sync atomic=True objs=[('dek','JC1M9',1,'','-'), ...] team_log=[(9,'folder.key',{'dek_id':'JC1M9','folder':'5CBWH','gen':1,'prev_dek_id':'5CBWJ'})]`
   i.e. the new key with NO folder (`parent_ref` None) and the log record that makes it
   the folder's current key.
5. From then on: the log says KB; the server's KB object names no folder, K0 still does;
   A, B and C all keep the folder on K0. C still held m6's envelope on K0, so its push
   queued m6's re-key from K0 and the log refused it for good.

It does not need a lost log or an identity rotation: a plain password change on another
device while a re-key waits does it (tests/test_r13_rekey_batch_without_its_folder.py).
When the folder holds a live item the server refuses the gutted batch, and the rebase after
the refusal drops it as superseded and the member is re-keyed again: it went well before
too (second test, passes on 959a2a1). When it holds none (as in the run) the batch lands,
and then every new item written in the folder, from every device, is refused for good:
`sealed with an old key generation` (probe zzh/pr/test_x2.py).

Why the client did not notice: "no folder is on the batch's new key any more"
(`superseded_rekey`) is the client's own test for a batch that must be dropped and made
again. It is asked in two places only: the pull before a batch's FIRST send (`meet_server`,
batches marked `unpulled`) and the rebase after the server refused the batch. B's batch was
neither: it was made by `revoke_member`, whose own push failed, so it was not `unpulled`,
and the server did not refuse it. `_push_once` sent it without asking.

### Fix
`rekey_abandon.drop_superseded_rekey`, called in `_push_once` right after
`close_rekey_if_landed`: a pending batch that no folder is on any more is dropped before
EVERY send (`abandon_pending_rekey`: items go back under the key the folder has, the
member is queued), and the queue re-keys on what the device holds now. In the run: B drops
the batch, re-keys K0 -> a fresh key with both of m6's envelopes on K0 withdrawn (A's
rotation had sealed a second one), the batch lands with the key naming the folder, C pulls
it and pushes normally (out/rk/p3_sa90_fixB.log).

I first fixed it the other way round (the pull keeps the folder on the unsent batch's key:
out/rk/sync_pull.strategyA.py). It made both programs pass, but
tests/test_review8_resealed_grant_after_removal.py went red: the batch then lands as it was
built, without the envelope the other device's rotation sealed again for the removed member
(pulled after the batch was made). The existing design relies on drop-and-make-again for
exactly that ("the pull brings the re-sealed copy in the same push: it is queued and
withdrawn there"), so I kept the design and closed the hole in it instead. This also keeps
"the folder's key is the log's current generation, nothing else" without an exception.

## 2. sa92: a grant batch under a key the log replaced, or of a folder that waits

### Root cause (probe: zzh/pr/test_p4.py; log out/rk/p4_sa92.log)
C's pending "re-key batch" has no new key. It is a grant: `grant_folder_access` found
m7's envelope dead (C's identity was stale: A had rotated) and made the re-grant as one
atomic batch (`_withdraw_dead_envelopes`):
`{"object_ids": [new envelope, old envelope], "envelope_tombstones": [old], "team_changes": [["access.set", {folder, m7, "write"}]]}`.
C made it on log head 23, under generation 4 of the folder (`grant_member`'s pull had
failed: "Local key epoch is stale"). The log C pulls after the takeover is at generation 5
(A's handover re-key), and m7 already holds the generation-5 key at 'write'. The core rule
`may_hold_key` gives nobody a replaced key, so the server refuses the envelope
(`409 atomic_batch_conflict`, code `team_log_envelope`) and with it the batch.
`_rebase_pending_rekey` returns at once for a batch without `dek_map`, and
`_grant_again_on_successors` does nothing while any batch is pending. The same batch goes
out on every push until `abandon-rekey` (which also drops the access.set).

The same dead end one step earlier: the folder still WAITS for the re-key of a removal made
on another device. The server refuses the envelope ("folder waits for a re-key"), and the
pending batch also blocks the re-key this device would make. If the other device never
comes back the device cannot sync for good.

### Fix (src/sezam/vault/grant_follows_key.py, called in `_push_once` before the batch is collected)

Decided on the signed log, in two steps that every push takes:

1. Undo. For a batch without `dek_map` (not a rotation) whose unsent envelope of this
   account cannot go under its key (the log's current key of the folder is another one, or
   it is the current one and `may_seal` is false), the batch is undone as the unit it is,
   in one transaction: the envelope is deleted (never sent); the envelopes it withdrew are
   put back as the server holds them (`outbox.restore_envelope`, with their own sender:
   `_withdraw_dead_envelopes` now records `created_by`; one a signed tombstone took
   meanwhile stays gone); the batch is closed; what the grant gives is kept:
   `{folder, user_id, level, access_set}` in `pending_states.waiting_grants` (vault_meta
   `grants_waiting_for_folder_key`). 'sezam status' lists it (`grants_wait_for_folder_key`).
   A batch whose envelope's key the log does not know (a first grant, its folder.key is in
   the batch) is left alone.
2. Make. While no batch and no key change is pending, the first kept grant that can go is
   made again as one atomic batch: the envelope at the grant's level on the log's current
   key, for the encryption key the LOG names for the member; the withdrawal of this
   account's other envelopes for the member on that key; the access.set if the log does not
   have the level yet. It can go when: the member is active in the log, the folder
   `may_seal`, the folder here is on the log's current key and the key opens, and the rules
   take the access.set (`team_log_records`). Otherwise it waits. If the member already
   holds the key at that level in an envelope sealed for their log key, nothing is sealed.
   A kept grant the log has overtaken is dropped with a warning: the member was removed or
   waits for removal here, the folder is deleted or no folder of the log, this account is no
   longer the admin (as a grant the rules refuse is withdrawn in `_push_team_grants`).

Two small things make "without the user running anything" true:
- A push while a grant waits pulls first (`pull_for_waiting_grants` in `push()`, and once
  inside the step right after an undo when the folder here is not on the log's key): a push
  alone refreshes the log but not the folder keys. Before, the pull after the server's
  refusal did this. A pull that fails leaves the grant waiting and the push goes on (as
  `grant_member` decides without a pull when it fails).
- `push_with_queued_revocations` pushes once more when it has just re-keyed a folder and a
  grant waits, so one 'sezam push' re-keys and sends the grant.

What the member sees:
- Key replaced, new key sealable (the run sa92): all in the same push. In sa92 itself m7
  already held the current key at 'write', so nothing is sealed and the grant is done.
- Folder waits: the member keeps the envelope and the level they had. The re-key is made by
  this device's push (then the grant goes in the same 'sezam push') or by another device of
  the admin (then with this device's next push). No window without an envelope.

### Probes of the new design (out/rk/probes_v2/, all pass)
- reviewer_test_rv_sa92b.py (the reviewer's file, unchanged): q3b, q3c, q4 pass.
- test_more.py: identity rotation of the device while a grant waits (the grant goes on the
  new key with the rotated identity, Carol reads); full resync while a grant waits; a grant
  by hand on the other device while one waits (the waiting one is then found done); status
  line, and a new client object after lock/unlock.
- test_more2.py: the member removed on the other device (grant dropped, no envelope for
  them); a second removal landing between the pull and the send of the MADE batch (the
  server refuses it, it is undone again, this device re-keys, the grant goes on the newest
  key, all in one 'sezam push'); the reply of the made batch lost (recovers).
- test_p5.py on program d9-sa92: "cannot go under its key (the team log replaced it)", no
  batch and no waiting grant on any device after the settle, m7 at 'write' on the current key.

## 3. Regression tests, red on 959a2a1

In a clean worktree of 959a2a1 with only the two test files added (logs out/rk/v2/red_*.log):

    python -m pytest -q tests/test_r13_rekey_batch_without_its_folder.py   -> exit 1: 1 failed, 2 passed
      AssertionError: the batch went out: (the folder its key names, the log's key for the folder is it) = [(None, True)]
      (the 2 that pass there are guards)
    python -m pytest -q tests/test_r13_grant_batch_follows_log_key.py      -> exit 1: 8 failed
      8 x RuntimeError: Atomic re-key batch conflict; it stays pending for the next sync (if it keeps failing: 'sezam abandon-rekey')
      (none fails on a missing name: every test reaches the push first)

With the patch: 3 passed, 8 passed. The eight:
- a raise made offline goes on the key another device's re-key gave the folder (one push);
- a raise the other device made too is done once the key moved (nothing more sealed);
- an envelope on the current key the member cannot open does not count as held;
- a raise made offline does not hold back the re-key its folder waits for (one push
  re-keys and raises);
- a raise whose folder waits is not sent in parts: after a plain push no batch, no queued
  access.set, the withdrawn envelope back locally with its sender and not queued, status
  names the state, the server's envelope and the log unchanged, Carol's own device reads;
  then the other device's re-key lands and the next push makes the raise (the reviewer's q4
  order, without the gap);
- the other device's re-key lands after the raise's send failed (q3b);
- the other device's re-key lands between the raise's pull and its send (q3c);
- a waiting raise of a member removed meanwhile is dropped.
The three before the last end by checking the member's OWN vault reads the folder, the server holds
exactly one live envelope for her (current key, 'write'), and both admin devices hold it.

## 4. What I ran with the final patch (worktree code on PYTHONPATH, node 24)

- zzh/test_prog.py d9-sa90, d9-sa92 -> 2 passed.
- tests/test_sync_state_machine.py -k saved_program -> 74 passed, 3 skipped (out/rk/v2/saved_final.log).
- tests/test_r12_known_open.py -> 7 xfailed (tl among them).
- 279 test files naming rekey, grant, revoke, abandon, relevel, pending_states,
  push_with_queued_revocations (out/rk/v2/near.txt) -> 887 passed, 25 skipped, 7 xfailed
  and 1144 passed, 139 skipped; none failed (near_aa.log, near_ab.log; the skips: Flutter
  and PySide6 are not installed). This ran before three last small edits (the result merge
  of the follow-up push, reading the waiting list inside the transaction, the INV-6
  inventory entry); after them the 29 files about level changes, batch grants, status and
  the push report ran again -> 268 passed, 2 skipped (near_batchgrant.log), plus the new
  tests, all probes, the saved programs and the mutants.
- tests/test_review6_sync_client_split.py, tests/test_authority_map.py,
  tests/test_inv6_every_writer_locked.py, tests/test_review10_team_queue.py -> pass.
  The INV-6 inventory needed one new entry (pending_states.set_waiting_grants,
  oplock.require): added, as the test asks for a new lock site.
- Default (derandomized) runs: test_sync_state_machine_second_admin passes;
  test_sync_state_machine_team_log fails with "A holds a forged log record", the same steps
  as on 959a2a1 (only hashes differ; out/rk/default_machines_base.log vs
  out/rk/v2/default_machines.log): the known d10-tl-forged, another case.
- scripts/mutants.py --only RK1 GK1 ... GK9 -> 10 of 10 killed (out/rk/v2/mutants_final.log).
- ruff check src tests scripts -> clean. sync_push.py 1295 lines (limit 1300).
- git apply --check of the patch on a clean 959a2a1 -> applies; zzh/ is not in it.

## 5. Mutants (scripts/mutants.py, all killed by the named test file)

- RK1 revert (sync_push.py): a batch whose folder a pull took back is sent as it is
- GK1 revert (sync_push.py): the grant step is not called
- GK2 branch: a batch whose folder waits is taken as fine (holds back the re-key)
- GK3 open (the review's blocker): the access.set of a grant that waits goes without its envelope
- GK4 open: a waiting grant is sealed under the key of a folder that waits for a re-key
- GK5 branch: the envelope the undone grant had withdrawn does not come back
- GK6 branch: an envelope the member cannot open counts as the current key held
- GK7 branch: the raise on the current key leaves the envelope at the old level
- GK8 revert (sync_push.py): a push never fetches the key a waiting grant's folder moved to
- GK9 branch: a waiting grant of a removed member is never dropped

## 6. What stays open

1. `TeamLogMachine-r12-run48687804982-tl` stays known-open (strict xfail still xfails) and
   is NOT covered by this patch; it needs its own case. It does not raise 'Atomic re-key
   batch conflict' on 959a2a1 (fixed in R13). It fails with "W: <id> cannot be decrypted in
   the page". My probe of the first round (zzh/pr/test_tl.py, out/rk/tl_probe2.log; the
   reviewer did not verify this analysis): three folders the page created below a folder
   deleted elsewhere were deleted by m6 while it was the admin; at the log's head m6 is a
   member with 'read' and `former_admins` is empty, so the page blocks the three tombstones
   (`authority_unauthorized_writes`: all by_team_log) and shows its own earlier copies under
   a retired key. Not x1 (no key lost, no device locked).
2. Vaults already damaged by sa90 before this fix (the log names a key the devices hold
   unbound) are not repaired; a separate change. The state machine no longer reaches it.
3. sa92, what a waiting grant costs: the raise takes effect only once the folder is
   re-keyed. If the re-key cannot be made (open conflicts in the folder, and no other admin
   device sends its own), the grant waits with it; the member keeps what they had, the
   device syncs normally, 'sezam status' shows the line. One push makes one waiting grant;
   several (rare: each needs its own offline raise) take one push each.
4. A kept grant that the log overtook is dropped with a log warning only (not a line in the
   push report). The cases: member removed, folder deleted or not in the log, this account
   no longer the admin.
5. Batches made by an older version carry no `created_by` in their tombstones; if such a
   batch is undone, the envelope it withdrew comes back as this account's (as
   `abandon_pending_rekey` does for old batches). New batches record the sender.
6. Phone and web: not touched, not probed. Neither makes grants.
7. The server accepts a folder.key whose DEK object names no folder (sa90's damage needed
   that). A server-side refusal would be defence in depth; not in this patch (the reviewer
   noted it as not required).
8. Process: the worktree holds local commits "tmp: mutant check ..." (needed by
   scripts/mutants.py, not for delivery; the patch is the diff against 959a2a1). For the
   red check I made and removed a worktree /tmp/claude-0/s/307991339862/scratchpad/wt/rekey-batch-red.

## 7. Checklist (docs/ROOT_CAUSE_PLAN.md section 6)

sa90 (rekey_abandon.drop_superseded_rekey, called from sync_push._push_once): unchanged
from the first version.
1. Authority: unchanged. The device drops and remakes its own unsent re-key; the server judges the new one as any re-key.
2. Exception: none. The existing rule (a batch no folder is on is dropped and made again) is asked before every send instead of before the first one only.
3. Unsigned server data: none added. The check reads this device's rows.
4. Missing value / failure: no batch, no new key, a rotation's batch -> nothing happens. If the drop fails the push fails as any push and nothing was sent.
5. Atomicity: abandon_pending_rekey is one transaction under the push's oplock.
6. Emergency path: what 'sezam abandon-rekey' does, run where the batch's key names no folder here; the member is queued again in the same transaction. No server answer triggers it.
7. Stuck user: this was the stuck state; it is no longer reached.
8. Core vs client: desktop only; the page and the phone keep no key per folder and no batch across pulls.
9. Property test: program sa90, tests/test_r13_rekey_batch_without_its_folder.py, mutant RK1.

sa92 (grant_follows_key):
1. Authority: unchanged. An envelope is sealed only by the admin, for an active member not queued for removal, for the key the log names for them, on the log's current key of a folder that may be sealed, with the access.set the admin's own grant carried; the server judges it as any envelope and any access.set.
2. Exception: none. The decisions are the core's (current_key, may_seal, is_admin, the log's rules for the access.set). A grant on a folder that waits is not made, as `grant_member` refuses one asked for now.
3. Unsigned server data: none. Decided on the replayed log before sending; the kept grant is this device's own record, written under the oplock.
4. Missing value / failure: no log, locked vault, the key not held or not bound here, the rules refuse the record -> the grant waits, nothing is sealed (mutants GK4, GK6). The pull for a waiting grant may fail: the grant waits, the push goes on. A member the log removed gets nothing (GK9).
5. Atomicity (INV-6): the undo is one BEGIN IMMEDIATE (envelope, restored withdrawals, batch closed, grant kept); the made grant is one BEGIN IMMEDIATE locally and one atomic request on the server (envelope, withdrawals, access.set). Envelope and access.set are never sent apart (mutant GK3). The oplock is the push's; set_waiting_grants requires it (INV-6 inventory updated).
6. Emergency path: none; 'sezam abandon-rekey' is unchanged and no longer needed here.
7. Stuck user: the device pushes again without a command; the grant is kept and shown by 'sezam status'; it ends by being made, or by the log overtaking it (warning).
8. Core vs client: desktop only (only the desktop makes grants).
9. Property test: program sa92, tests/test_r13_grant_batch_follows_log_key.py (8 tests), mutants GK1-GK9.

Grep patterns of section 6 in the diff: no `except Exception`; no default allow or default
"write"; no INSERT OR REPLACE; no is_admin/owner_id of the server (is_admin is the log's,
teamlog.is_admin); the waiting list is read and rewritten inside one transaction.
`except (RuntimeError, OSError)` appears twice, around a pull and a follow-up push that are
not checks (the grant then simply waits).

## 8. Draft commit messages

Two independent fixes; they can go as two commits (files below) or as one (then:
`Red on 959a2a1: python -m pytest -q tests/test_r13_rekey_batch_without_its_folder.py tests/test_r13_grant_batch_follows_log_key.py`).

### Commit 1
Files: src/sezam/vault/rekey_abandon.py, src/sezam/vault/sync_push.py (the import of
drop_superseded_rekey and its call), tests/test_r13_rekey_batch_without_its_folder.py,
scripts/mutants.py (RK1), tests/property_programs.json (sa90), docs/ZNAME_OBMEDZENIA.md.

    R13-záver: a re-key batch no folder is on is dropped before every send (d9 sa90)

    Deep run d9 on 959a2a1, sa90 (SecondAdminMachine): "C: push raised
    RuntimeError('Atomic re-key batch conflict; it stays pending for the next
    sync (if it keeps failing: 'sezam abandon-rekey')')" on every push, and
    abandon-rekey queued the same re-key again: a device that never syncs again.

    C was not at fault. B had removed m6 and its re-key of the folder was not
    sent yet (the push failed). A's identity rotation landed meanwhile: every
    folder key went up wrapped again, the folder's old key too, still naming the
    folder on the server. B took the account keys over and pulled; that wrap is
    the log's current key until B's batch lands, so it took the folder back
    (_bind_team_folder_dek) and the batch's new key named no folder any more.
    "No folder is on the batch's key" is the client's own sign of a batch to drop
    and make again (superseded_rekey), but it was asked only before a batch's
    first send (meet_server) and after the server refused one. B's batch was sent
    as it was, and with no item of the folder in it the server took it: a new key
    that names no folder, and a folder.key that moved the team log on to it. No
    device used the log's key for the folder. Every new item in it was refused
    from every device ('sealed with an old key generation'), and C, which still
    held m6's envelope, re-keyed from the old key, which the log refuses for good
    (folder_key_moved). A plain password change on the other device does the same.

    The batch is now looked at before every send (rekey_abandon.
    drop_superseded_rekey, in _push_once after close_rekey_if_landed): one no
    folder is on is dropped, the member is queued and re-keyed on what the device
    holds now. In the run B's second re-key withdraws both of m6's envelopes (the
    rotation had sealed one again) and lands with its key naming the folder.

    Not repaired: a vault already in that state (the log names a key the devices
    hold unbound). docs/ZNAME_OBMEDZENIA.md lists it.

    Mutant RK1 (scripts/mutants.py) reverts the fix; the new test kills it.

    Red on 959a2a1: python -m pytest -q tests/test_r13_rekey_batch_without_its_folder.py -> 1 failed: the batch went out: (the folder its key names, the log's key for the folder is it) = [(None, True)]

    Ran: the new tests -> 3 passed; programs d9-sa90 and all pinned programs
    (tests/test_sync_state_machine.py -k saved_program); tests/test_r12_known_open.py
    -> 7 xfailed; the 279 test files naming rekey, grant, revoke, abandon or pending states;
    tests/test_review6_sync_client_split.py; mutant RK1 killed; ruff clean.

    Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
    1. Authority: unchanged. The device drops and remakes its own unsent re-key; the server judges the new one as any re-key.
    2. Exception: none. The existing rule (a batch no folder is on is dropped and made again) is asked before every send, not only before the first.
    3. Unsigned server data: none added; the check reads this device's rows.
    4. Missing value / failure: no batch, no new key, a rotation's batch: nothing happens. If the drop fails the push fails and nothing was sent.
    5. Atomicity: abandon_pending_rekey is one transaction under the push's oplock, as where it is called today.
    6. Emergency path: what 'sezam abandon-rekey' does, run where the batch's key names no folder here; the member is queued again in the same transaction. No server answer triggers it.
    7. Stuck user: the folder unwritable on every device and the device that cannot push are no longer reached.
    8. Core vs client: desktop; the page and the phone keep no key per folder and no batch across pulls.
    9. Property test: program r13-d9-sa90 and tests/test_r13_rekey_batch_without_its_folder.py.

### Commit 2
Files: src/sezam/vault/grant_follows_key.py, src/sezam/vault/pending_states.py,
src/sezam/vault/crud.py, src/sezam/vault/revocation.py, src/sezam/vault/sync_push.py (the
import and the two calls of grant_follows_key), tests/test_r13_grant_batch_follows_log_key.py,
tests/test_inv6_every_writer_locked.py, scripts/mutants.py (GK1-GK9),
tests/property_programs.json (sa92), docs/ZNAME_OBMEDZENIA.md.

    R13-záver: a grant waiting in an atomic batch follows its folder's key (d9 sa92)

    Deep run d9 on 959a2a1, sa92 (SecondAdminMachine): "C: push raised
    RuntimeError('Atomic re-key batch conflict ...')" on every push until 'sezam
    abandon-rekey', which also dropped the access the admin had given.

    The batch held no re-key. C had given m7 a folder again while its pull failed
    (the account keys had changed elsewhere): the new envelope, the withdrawal of
    the old one and the access.set wait as one atomic batch
    (_withdraw_dead_envelopes), under the key the folder had on C. A's hand-over
    re-key had replaced that key. The team log gives nobody a key it replaced
    (may_hold_key), so the server refused the envelope (team_log_envelope) and
    with it the batch. The rebase has nothing to do for a batch without a new
    key, and _grant_again_on_successors does nothing while a batch waits.

    The same dead end one step earlier (found by the probe): the folder still
    waits for the re-key of a removal made on another device. The server refuses
    the envelope ('folder waits for a re-key') and the waiting batch holds back
    the re-key this device would make; with the other device gone it waited for
    good.

    Every push now looks at such a batch on the log before collecting it
    (grant_follows_key). One whose unsent envelope cannot go under its key is
    undone as the unit it is: the envelope is deleted, the envelopes it withdrew
    come back as the server holds them, and the grant (member, folder, level) is
    kept ('sezam status' lists it). It is made again as one atomic batch on the
    folder's current key, for the key the log names for the member, once that
    key may be sealed and this device holds it; the push pulls for it. Until then
    the member keeps what they held, and the re-key the folder waits for is no
    longer held back. A kept grant the log overtook (member removed, folder
    deleted, this account no longer the admin) is dropped with a warning.

    A first version sent the withdrawal and the access.set of a waiting folder's
    grant without the envelope. If another device's re-key landed first, the
    access.set met that re-key's envelope at the old level, which every client
    refuses, and the member lost the folder without a word (review; the tests
    'the other device's re-key lands after / between' and mutant GK3 hold it).

    Mutants GK1-GK9 (scripts/mutants.py); the new tests kill them.

    Red on <commit 1>: python -m pytest -q tests/test_r13_grant_batch_follows_log_key.py -> 8 failed: Atomic re-key batch conflict; it stays pending for the next sync

    Ran: the new tests -> 8 passed; programs d9-sa92 and all pinned programs;
    tests/test_r12_known_open.py -> 7 xfailed; the 279 test files naming rekey,
    grant, revoke, abandon or pending states; tests/test_review6_sync_client_split.py;
    tests/test_inv6_every_writer_locked.py; mutants GK1-GK9 killed; ruff clean.

    Checklist (docs/ROOT_CAUSE_PLAN.md section 6)
    1. Authority: unchanged. An envelope is sealed only by the admin, for an active member, for the key the log names for them, on the log's current key of a folder that may be sealed, with the access.set of the admin's own grant; the server judges both as always.
    2. Exception: none. The decisions are the core's (current_key, may_seal, is_admin, the rules for the access.set); a grant on a folder that waits is not made, as grant_member refuses one asked for now.
    3. Unsigned server data: none. Decided on the replayed log before sending; the kept grant is this device's own record.
    4. Missing value / failure: no log, a locked vault, a key not held here, a record the rules refuse: the grant waits and nothing is sealed. A failed pull leaves it waiting.
    5. Atomicity: the undo is one transaction; the made grant is one transaction and one atomic request. Envelope and access.set never go apart (mutant GK3). Under the push's oplock; the new lock site is in the INV-6 inventory.
    6. Emergency path: none; 'sezam abandon-rekey' is unchanged.
    7. Stuck user: the device pushes again without a command; the grant is kept, shown by 'sezam status', and ends made or overtaken by the log.
    8. Core vs client: desktop; only the desktop makes grants.
    9. Property test: program r13-d9-sa92 and tests/test_r13_grant_batch_follows_log_key.py.
