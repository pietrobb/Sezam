# Sezam R13: brief for agents fixing open state-machine counterexamples

Sezam is an end-to-end encrypted password vault: Python desktop/CLI (`src/sezam`), FastAPI server (`server/`, tests use an in-memory mock DB), web client (`web/static/js/app.js` + wasm core in `web/static/js/vendor/`), Flutter phone (`mobile/`), Rust core (`core/`, used from Python via the `sezam_sync_core` binding). A signed, hash-chained **team log** decides who may read and write team folders; folder keys (DEKs) are re-keyed when a member is removed.

The owner's priority: **no user is ever locked out of their data and no data is lost or silently invisible because some operation went wrong.** Security rules (who may write what) must not be loosened to get there.

## Where things are

- Scratch root: `S=/tmp/claude-0/s/307991339862/scratchpad`
- Git repo: `/home/user/Sezam` (do NOT change its checked-out branch or working tree).
- Base commit for all work: `894d183` (branch `r13fix` on origin). Read `git log -9 894d183` messages: they explain the last fixes and the commit rules.
- Python env: `$S/venv13/bin/python` (has the built Rust binding and all deps). Node 24 is needed for web tests: `export PATH=/opt/node24/bin:$PATH` (node 22 is the default and makes web tests skip or misbehave).
- Flutter/Dart are NOT installed: do not change `mobile/`. If a fix needs the phone, say so in your report.
- Rust core changes need a rebuild of the Python binding and of the web wasm bundle; avoid them. If the right fix is in the core, describe it precisely in your report instead of doing it, unless you can do it completely (binding built with `pip install --no-deps --target <dir> ./core/py`, wasm bundle rebuilt the way the repo documents it) and prove both sides.

## Your own worktree

Create it yourself (the prompt names the path `WT`):

    git -C /home/user/Sezam worktree add --detach "$WT" 894d183
    cp -r $S/harness "$WT/zzh"          # debugging harness; never commit it

Run everything from `$WT` with the worktree's code on the path (the venv's installed copy points elsewhere):

    cd "$WT" && export PATH=/opt/node24/bin:$PATH && \
    PYTHONPATH="$WT/src:$WT" $S/venv13/bin/python -m pytest -q -p no:cacheprovider <tests>

Other agents work in sibling worktrees at the same time on a 4-core machine. Do not run the whole suite (70 minutes). Run the program(s) of your case, the tests near the code you touch, and the checks listed under "Before you report". Stop only processes you started. Use `timeout` on long commands.

## The state machine and its programs

`tests/test_sync_state_machine.py` (8000 lines) is a Hypothesis rule-based state machine (`SecondAdminMachine`, `TeamLogMachine`) driving desktop devices A, B, C of one admin account, member desktops m6, m7, a web tab W, a lying/forgetful server and an operator. Its asserts are the **oracle**. Counterexamples are kept as step programs (rule names + recorded draws):

- `tests/property_programs.json`: fixed cases, must pass.
- `tests/known_open_programs.json`: known open, strict xfail in `tests/test_r12_known_open.py`; described in `docs/ZNAME_OBMEDZENIA.md` (Slovak).
- `zzh/programs/*.json`: new counterexamples not yet in the repo (see "State of the work" below for which are fixed and which are open).

Harness (`zzh/`):

- `PROGS="d9-sa90 seed120504-x2" ... pytest zzh/test_prog.py` replays programs exactly as the suite does (a name is a file in `zzh/programs`, or a key or unique substring of a key in the two JSON files). `SEZAM_SM_TRACE=2000` prints the whole step trace instead of the last 60 lines.
- `zzh/dbg.py` `run_program(name, loopback_server, inspect, before_step=...)` runs a program and hands you the live machine before teardown: `run.devices["A"].vault / .client`, `run.members`, `run.db._storage` (the mock server's tables, e.g. `vault_objects`, `users`), `run.web` (see `zzh/examples/test_dbg_sa2.py` for evaluating JS in the page), `run.log` (the trace). `zzh/examples/` holds the probes used for the last fixes (sa0: divergence between devices; sa2: web state; sa3: the oracle's event bookkeeping; d9: retrying pushes and the named way out). Copy and adapt them. Use `-s` and print.
- `zzh/rec.py` + `zzh/test_rec.py` turn a `@reproduce_failure` blob (`zzh/blobs.txt`) into a program.
- Logging: add `caplog.set_level(logging.DEBUG)` in a probe test and print the records that name an object id.

Useful facts learnt so far:

- The harness often fails in the settle of `teardown`; then `exc` is None in `inspect` and you call `run._settle(lambda _o: "server")` yourself.
- The default run of the two machines is derandomized. Any behaviour change shifts its path and can surface another old bug; that is how `d10-tl-forged` appeared.
- Many tests extract functions of `app.js` by name into a bare JS context. A new helper function called from an existing function breaks them ("X is not defined"): put new logic inline in the existing function, or check every test that extracts it (`grep -rl <functionName> tests/`).
- `tests/test_review6_sync_client_split.py`: each `sync_*.py` module of the client and `team_log_local.py` must stay at or under 1300 lines (several are within 10 lines of it; `wc -l` before adding). Put new code in a module with room (`personal_root.py`, `sync_apply.py`, `sync_writers.py`, `rekey_abandon.py`, ...) or a new non-mixin module.
- The server and every client share the rules of the Rust core (`core/src/teamlog/rules.rs`, `core/src/authority.rs`) through `sezam.teamlog` / `sync_core.call(...)`.

## Rules of the repo you must respect

Read `docs/ROOT_CAUSE_PLAN.md` sections 2 (invariants INV-1..INV-10) and 6 (checklist) before designing a fix.

- Find the **root cause** and prove it with a probe (state of the devices and the server at the failing point), not with a guess from the message.
- Decide honestly what it is: a **product bug** (fix the product), an **oracle fault or harness gap** (the product is right; fix the test model), or both.
- Operator rule: a case where a member loses a folder key, or a device is locked out or cannot sync for good, after a reseed, a restore or a lost team log ("x1 class") must be FIXED, never declared known-open. Other cases are fixed too unless that is impossible here; then say exactly why.
- Never skip, xfail, delete or weaken a test to get green. Never add `except Exception` around a check, a default of "allow", or trust in unsigned server data (see the grep patterns at the end of section 6).
- A change that loosens the oracle (removes/changes an assert, adds an escape `continue/return/except/skip`, changes a condition) in `tests/test_sync_state_machine.py` or a `tests/*.py` helper it imports must be justified: state the invariant it narrows (`INV-n ...`), add an **attack test outside the oracle** that fails on the base commit and checks what the narrowing relies on (see `tests/test_r13_restore_sends_what_does_not_wait.py` and `tests/test_r13_review_zz11_programs.py`), and name a **mutant** in `scripts/mutants.py` (existing or new) that the narrowed oracle or the attack test still kills.
- A product fix needs a **regression test that fails on 894d183** (`python -m pytest -q tests/<file>` must exit 1 there; a failure only because a new name is missing does not count) and passes with the fix. Prefer a small focused test (see `tests/test_r13_pulled_move_takes_target_key.py`, `tests/test_r13_web_item_in_queued_folder.py`); the replayed program is the second proof.
- Add a mutant to `scripts/mutants.py` that reverts the heart of the fix and is killed by the regression test (format: see the last entries; the `old` text must occur exactly once in the file). Check with `PYTHONPATH=... $S/venv13/bin/python scripts/mutants.py --only <NAME>` (it works on HEAD, so it needs a temporary local commit in your worktree; that is fine, the commit is not used).
- Do not commit for delivery and do not push. Deliver a patch (below). The integrator writes the commits.

## Before you report

1. The program(s) of your case pass with your change (`zzh/test_prog.py`), and you have added them to `tests/property_programs.json` under a descriptive key (format of the existing entries: `file`, `target`, `why`, `steps`; write the file with `json.dumps(d, indent=1, ensure_ascii=False) + "\n"`). If the case was in `tests/known_open_programs.json`, remove it there and adjust `tests/test_r12_known_open.py`'s docstring and `docs/ZNAME_OBMEDZENIA.md`.
2. `PROGS` of the other known programs still behave: run `tests/test_r12_known_open.py` (known-open must still xfail unless you fixed them; a strict xfail that now passes must move to property_programs) and `tests/test_sync_state_machine.py -k saved_program` (all pinned programs, about 10 minutes).
3. The tests near your change pass (grep the tests directory for the functions you touched), plus `tests/test_review6_sync_client_split.py`, and `$S/venv13/bin/python -m ruff check src tests scripts`.
4. Write the patch: `cd $WT && git add -A -- . ':!zzh' && git diff --cached 894d183 > $S/out2/<case>.patch` (check that `zzh/` is not in it), and a report `$S/out2/<case>.md` with: root cause (with the evidence from your probe), what you changed and why it is safe (go through the 9 checklist questions of section 6), the red command (failing on 894d183) and what you ran, the mutant, what stays open, and a draft commit message in the style of `git log 894d183`.

If you conclude that nothing should change (not reproducible, or the right fix is out of reach here), still write the report with the evidence.


## State of the work (read this; it replaces what the text above says about what is open)

`894d183` already contains the fixes of: sa0, sa2, r13-d8-sa3, the restore oracle (959a2a1 and before), then tl4 / d10-tl-forged (oracle), d9-sa91, d9-sa93, run48915015061-sa3, local-ph5. Read their commit messages (`git log -9 894d183`) and `docs/ZNAME_OBMEDZENIA.md`; they show the expected depth, test style, mutants and message format.

Five sibling fixes are finished or nearly finished but NOT in `894d183` yet; another team is verifying them. Do not redo them and do not depend on them:

- `$S/out/rekey-batch.patch` (d9-sa90, d9-sa92: "Atomic re-key batch conflict"; new `grant_follows_key.py`, `rekey_abandon.py`, `sync_push.py`, `pending_states.py`, `crud.py`, `revocation.py`)
- `$S/out/x2.patch` (seed120504-x2; new `sync_reask.py`, `sync_pull.py`, `sync_push.py`, `sync_resync.py`, `reseed.py`)
- `$S/out/web-writer.patch` (items left under a former key by a folder move; new `moved_items.py`, `app.js`, `sync_apply.py`, `personal_root.py`, `crud.py`)
- `$S/out/r12-sa.patch` (run48687804982-sa: envelope without access; `sync_apply.py`, `sync_writers.py`, `sync_resync.py`, `revocation.py`, the oracle)
- `$S/out/sa4.patch` (run48930588678-sa4: second top-level root after a full resync; `personal_root.py`, `sync_resync.py`, `sync_pull.py`)

They were made against 959a2a1; all five applied together on 894d183 do NOT fix any of the programs handed out in this round (checked). If you need to know whether one of them touches your area, read its patch; if your fix must change the same lines, say so in your report under "merge notes" so the integrator can order the commits.

`sync_pull.py` and `sync_push.py` will be at 1298 of 1300 lines once the siblings land: put new code elsewhere (a module that is not in the SPLIT list of `tests/test_review6_sync_client_split.py`, or one with room) and add at most one or two lines to those two files.

Open programs in `zzh/programs` handed out in this round (each fails on 894d183):
`d11-saq1`, `d11-saq2`, `sar2`, `d11-saq3`, `tldk3`, `d11-tlq1`, `tldk1`, `sadk2`, and the known-open `run48687804982-tl`. Probes left by earlier reviewers are named in the case text; copy them into your worktree's `zzh/` to run them (they import from `zzh` and sometimes from a test file named in their header).

Deliver to `$S/out2/<case>.patch` and `$S/out2/<case>.md` (patch against 894d183). Keep your probes and logs under `$S/out2/<case>_logs/`.
