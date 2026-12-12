# R13 handoff work on r13fix (after 321b276)

Four commits were made on top of 321b276 (sa3, sa0, sa2, and an oracle fix the default run then needed). This folder holds what is not in those commits.

## New deep-run counterexamples (local stateful-deep on the fixed tree)

Local run with `SEZAM_STATEFUL_EXAMPLES=300`: TeamLogMachine passed (tl1 did not come back), SecondAdminMachine found 4 failures. All four fail the same way on 321b276, so the fixes did not cause them.

| Program | Failure | Probe (`test_dbg_d9.py`) |
|---|---|---|
| `rec_d9_sa90.json` | `C: push raised RuntimeError("Atomic re-key batch conflict; it stays pending ...")` after the server lost the team log and A rotated the identity | 3 more pushes fail; `abandon-rekey` requeues and the push fails again; C reads everything, 8 changes stay unsent |
| `rec_d9_sa91.json` | `C: push raised RuntimeError("The queued team changes were refused again and again; see 'sezam team-log queue'.")` | pushes keep failing; no re-key is pending; 3 changes stay unsent (`team-log queue` not tried) |
| `rec_d9_sa92.json` | `C: push raised RuntimeError("Atomic re-key batch conflict ...")` | `abandon-rekey` clears it and the next push goes through (the known `tl` class) |
| `rec_d9_sa93.json` | `B: push raised ServerError 409 Atomic batch conflict: envelope for a key the team log does not know` (B's identity rotation after the server lost the team log) | pushes keep failing; `abandon-pending-change` not tried |

The blobs are in `blobs.txt` (names `sa90`..`sa93`; they fit the state machine of 959a2a1 and of 321b276).

## Files

- `rec.py`, `test_rec.py`: turn a `reproduce_failure` blob into a named-step program (the format of `tests/property_programs.json`).
- `test_prog.py`: replay recorded programs (`PROGS="sa90 sa92"`).
- `dbg.py`: run a program and inspect the machine before teardown.
- `test_probe_web_writer.py`: the sa0 race with the web as the writer. The laptop shows the entry, a new device does not (listed as open in `docs/ZNAME_OBMEDZENIA.md`).

Copy the folder into the repo root as `zz13/` (with an empty `__init__.py`), put Node 24 on PATH, and run e.g. `python -m pytest -q -p no:cacheprovider zz13/test_prog.py`.
