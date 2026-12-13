"""Review 13 (06c2adf), middle: the 'tl' program stopped on 'Atomic re-key
batch conflict' and only 'sezam abandon-rekey' got the device going again.

The admin hand-over re-key queued a folder whose own key changed (the
folder's row names the key) while its name stays sealed with its parent's
key, below a folder deleted elsewhere: queued at the version the server
holds. Before the push the parent's key had a successor in the log, so the
name was sealed again (sync_rekey._reseal_under_successors) at that same
version: the server refused the batch on every push. A new seal now goes
above the server's copy.

The program went on past m6's sync and failed later; plan WP3 fixed that
too (an unsent delete goes out on the folder's current key), and the
program moved to property_programs.json. This test holds only the conflict.
"""

from __future__ import annotations

import json
from pathlib import Path

from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAMS = json.loads(Path(__file__).with_name("property_programs.json").read_text(encoding="utf-8"))
NAME = "TeamLogMachine-r12-run48687804982-tl"


def test_the_hand_over_re_key_is_not_refused_as_a_batch_conflict(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    # Before: m6's sync raised RuntimeError('Atomic re-key batch conflict; it
    # stays pending ... sezam abandon-rekey') out of the replay.
    try:
        property_seeds.replay_program(TeamLogMachine, dict(PROGRAMS[NAME], name=NAME))
    except AssertionError as exc:
        # The later failure the known-open test keeps (not the conflict).
        assert "re-key batch conflict" not in str(exc), exc
