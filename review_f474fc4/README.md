# Review f474fc4 – deep state machine (SEZAM_STATEFUL_EXAMPLES=300, node on PATH)

Replay: put `zz_r10_replay.py` in a non-`tests/` dir of a f474fc4 checkout and run
`PATH=/opt/node24/bin:$PATH python -m pytest <dir>/zz_r10_replay.py`. All 9 replay (`replay_f474fc4.log`).

| # | Machine | Failure |
|---|---------|---------|
| 0 | SecondAdmin | no settle: B keeps a set-aside folder.key (folder_key_moved); 'team-log retry' cannot clear it |
| 1 | SecondAdmin | web: create folder refused "folder waits for a re-key" |
| 2 | SecondAdmin | after the server is lost and a device reseeds: pushes conflict 'unknown target user' forever, reseed never finishes |
| 3 | SecondAdmin | B pull raises TofuKeyChangeError during settle (whole pull blocked) |
| 4 | SecondAdmin | web rename refused "folder waits for a re-key", then C keeps 1 unpushed change |
| 5 | SecondAdmin | new admin m6 (after hand-over) sync raises raw CryptoError in _revive_folders_of_unsent (sync_state.py:551 -> dek.py:411); revoke stays RekeyPending |
| 6 | TeamLog | A push 409 key_vouchers_incomplete (rotation vouchers leave out an object signed by the retired key) |
| 7 | TeamLog | after the server lost the log, admin create_invitation -> raw 403 "Admin required" |
| 8 | TeamLog | after a lie in VerifyResponse.token, B stays on 401 token_invalid |

Probes: `probe_sibling_fork.py` (honest backup restore + admin's second device adds a member -> A went_back, m7 stuck),
`probe_prejoin.py` (member data created before joining never pushes). Both need the m10 tests package on the path.
