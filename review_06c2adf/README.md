# Review 06c2adf: replay data and probes

Run from a checkout of 06c2adf, with Node 24 on PATH, by copying the files into a scratch folder in the repo root.

Deep state machine run (SEZAM_STATEFUL_EXAMPLES=300): 2 failed, 292 passed. Both are test-model false positives:

- `test_zz11_replay.py[0]` (SecondAdminMachine): C, a new device of A connected before A changed the password, shows F2/E3–E5 as "DEK not found". A and B read them. After `adopt_rotated_key_material` (the user types the new password) and a pull, C reads all 4 (`test_zz11_probe0.py`). The invariant does not exempt a device with a stale key epoch.
- `test_zz11_replay.py[1]` (TeamLogMachine): the differing key is on a folder that is deleted on the server (tombstone). Each new device mints its own random local key for it; neither key is on the server, and neither is the retired one (`test_zz11_probe1.py`).

Full suite: 1 failed (`test_commit_discipline`), caused by the shallow clone. It passes (42 passed) on full history.

Probes from the review agents:

- `test_probe_import_after_rotation.py`: an unsent-changes file saved before an identity rotation imports nothing (queued 0, skipped 1).
- `probe_depth_move.py`: the depth limit is checked only for the moved folder, not for its subtree.
- `fuzz_ops.py`: fuzzing of the FFI core; no panic.
- `probe_m5_race.py`, `probe_prejoin2.py`: the update_entry race (not reproduced) and the pre-join data (fixed).
