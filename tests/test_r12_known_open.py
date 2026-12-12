"""R12 known open (stop rule, #553): counterexamples R12 did not fix, each
present already on d70aba5 (review 12), so R12 did not cause them.
docs/ZNAME_OBMEDZENIA.md lists them for review 13.

Seed 120504, the deciding run (bisect for capability finding 1063: the same
failure on d70aba5 and on every R12 commit):
  x1  fixed in R13; property_programs.json SecondAdminMachine-r13-x1-reseed.
  x2  sync does not settle in 6 rounds; B keeps one unpushed change and one
      held because it carries a key the team log retired (held_for_retired_key).

Manual stateful-deep run 48687804982 on 5daefb7 (the same failure replayed
on d70aba5):
  sa  m6 holds an envelope of a folder's current key the log gives it no
      access to (SecondAdminMachine).
  tl  m6's sync raised 'Atomic re-key batch conflict' (TeamLogMachine);
      fixed in R13 (test_r13_tl_reseal_new_version.py). It now fails later:
      the admin's page cannot open folders below a folder deleted elsewhere,
      whose server copies are deleted under a key the hand-over retired.

Manual stateful-deep run 48905873841 on cac9fbf (R13's final check; each
fails the same way on 06c2adf, review 13, so R13 did not cause them):
  sa2   m6 lost a shared folder after two reseeds (SecondAdminMachine); fixed
        (capability run 1106), property_programs.json
        SecondAdminMachine-r13-sa2-reseed-subfolder-key.
  tl-a  after a server restore from before A's identity rotation, A's push
        gets 403 key_rotation_required (TeamLogMachine).
  tl-b, tl-c  the same start; A's pull / push raises AccountLostOnServer.

Manual stateful-deep run 48915015061 on e4c47a2 (R13's second final check;
each fails the same way on 06c2adf):
  sa3   after two identity rotations, a revocation and a reseed, m6's
        desktop keeps waiting: changes signed by a key the log retired are
        held back (held_for_retired_key) (SecondAdminMachine).
  tl4   'A holds a forged log record' (TeamLogMachine). The record is the
        admin's appointment of m6 that the 'stolen admin key' forgery signed
        with the admin's real key; B's honest handover to m6 on the same log
        tip signs the same bytes (a record is deterministic), so the oracle
        counts an honest record as forged. The server refused the forgery.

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
