"""R12 known open (stop rule, #553): counterexamples R12 did not fix, each
present already on d70aba5 (review 12), so R12 did not cause them.
docs/ZNAME_OBMEDZENIA.md lists them for review 13. A program named below that is
no longer in property_programs.json went when the old recovery did
(tests/test_the_old_recovery_is_gone.py); the story stays readable in git.

Seed 120504, the deciding run (bisect for capability finding 1063: the same
failure on d70aba5 and on every R12 commit):
  x1  fixed in R13; property_programs.json SecondAdminMachine-r13-x1-reseed.
  x2  fixed in R13 (sync did not settle: a copy held back for a retired key
      and the true copy behind B's cursor); property_programs.json
      SecondAdminMachine-r13-x2-held-copy-behind-the-cursor.

Manual stateful-deep run 48687804982 on 5daefb7 (the same failure replayed
on d70aba5):
  sa  m6 held an envelope of a folder's current key the log gave it no
      access to (SecondAdminMachine); an oracle gap, closed in R13 (the grant
      a followed fork left behind waits in its device's queue), with the
      product fault its probe found fixed (a refused envelope waits for the
      log): property_programs.json
      SecondAdminMachine-r13-r12sa-remade-grant-waits-in-the-queue.
  tl  m6's sync raised 'Atomic re-key batch conflict' (TeamLogMachine);
      fixed in R13 (test_r13_tl_reseal_new_version.py). It then failed
      later (the admin's page could not open folders below a folder deleted
      elsewhere, whose server copies were deleted under a key the hand-over
      retired); fixed by plan WP3 (an unsent delete goes out on the folder's
      current key): property_programs.json
      TeamLogMachine-r12-run48687804982-tl.

Manual stateful-deep run 48905873841 on cac9fbf (R13's final check; each
fails the same way on 06c2adf, review 13, so R13 did not cause them):
  sa2   m6 lost a shared folder after two reseeds (SecondAdminMachine); fixed
        (capability run 1106), property_programs.json
        SecondAdminMachine-r13-sa2-reseed-subfolder-key.
  tl-a  fixed (capability finding 1116): B's full resync with a key change
        pending pruned the folder key it made at the hand-over, which the
        server lost and the log names; property_programs.json
        TeamLogMachine-r13-tl-a-resync-keeps-log-named-key-during-key-change.
  tl-b, tl-c  fixed (capability finding 1114), property_programs.json
        TeamLogMachine-r13-tl-b/tl-c-restore-rotation-rekey-lock.

Manual stateful-deep run 48915015061 on e4c47a2 (R13's second final check;
each fails the same way on 06c2adf):
  sa3   fixed: after two identity rotations, a revocation and a reseed,
        m6's desktop kept waiting (held_for_retired_key) for copies only the
        lost server had served; a pull from checkpoint 0 no longer judges
        them again (test_r13_sa3_rejoin_drops_lost_servers_holds.py).
        property_programs.json
        SecondAdminMachine-r13-run48915015061-sa3-holds-of-a-lost-server-not-judged-again.
  tl4   'A holds a forged log record' (TeamLogMachine); an oracle fault,
        fixed. The record is the admin's appointment of m6 that the 'stolen
        admin key' forgery signed with the admin's real key; B's honest
        handover to m6 on the same log tip signs the same bytes (a record is
        deterministic). The server refused the forgery. The oracle now calls
        a record a forger signed forged unless a device signed it too and
        its author is the admin by the records before it.
        property_programs.json
        TeamLogMachine-r13-tl4-handover-signs-the-record-a-forger-signed.

Manual stateful-deep run 48930588678 on f4b58dd (R13's third final check;
each fails the same way on 06c2adf and on e4c47a2):
  sa4   C connected while the server had lost the team log; after a reseed,
        C's full resync left it a second top-level folder 'Root' (its own
        root from before it connected) no device wrote (SecondAdminMachine);
        fixed: a full resync adopts the served root this device opens, as
        a pull does, and drops the own root the server never held.
        property_programs.json
        SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root.
  tl5   restoring the page's set-aside changes failed with '[object Object]'
        (TeamLogMachine); fixed: the page keeps an edit the server refused
        in an atomic batch (409) queued as a conflict. property_programs.json
        TeamLogMachine-r13-tl5-restored-set-aside-atomic-conflict.

Local default run with the phone on f4b58dd (fails the same way with the
phone off, on 06c2adf and on e4c47a2):
  ph5   fixed: A's full resync held back a copy of an entry a retired key
        signed and left A's unsent tombstone in its place, no longer queued;
        it outranked the server's copy, and nothing asked for that copy after
        'pull --drop-held' (test_r13_resync_hold_gives_way_to_servers_copy.py).
        property_programs.json
        TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy.

Known open on ebed27d, not caused by WP8 (review B3-1 of WP8, B3):
  sadk2  fixed in R13 (an oracle false positive): on ebed27d W's rename gets
        error.session_ended (reseed-authority, c48dc15) and waits in the
        page's set-aside record under the old KEK (D2); the saved-copy check
        (b) counted it lost, and with the set-aside-check package its own
        check did, after the settle's "use the server's version" for that
        very object: the restore seals the rename again from the kept key
        under the folder's current key and posts it, the restored server's
        copy, re-keyed above the rename's base, is newer (a conflict), and
        the user's choice discards it. The choice for that object discharges
        the held write (_web_use_server); property_programs.json
        SecondAdminMachine-r13-sadk2-web-restore-reseals-from-the-kept-key,
        tests/test_r13_web_set_aside_held_not_lost.py (the path with its own
        eyes; a dropped rename is still named gone).

The programs live in known_open_programs.json, not property_programs.json,
whose programs must pass. Strict xfail: once a fix makes one pass, this
fails, and the program moves to property_programs.json.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAMS = json.loads(Path(__file__).with_name("known_open_programs.json").read_text(encoding="utf-8"))
MACHINES = {m.__name__: m for m in (SecondAdminMachine, TeamLogMachine)}


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="known open, present before the fix round; docs/ZNAME_OBMEDZENIA.md")
@pytest.mark.parametrize("name", sorted(PROGRAMS))
def test_r12_known_open(loopback_server, name):  # noqa: F811
    machine = MACHINES[PROGRAMS[name]["target"]]
    machine.server = loopback_server
    property_seeds.replay_program(machine, dict(PROGRAMS[name], name=name))
