"""R13 x1 follow-up, capability run 1096: what the pull after a rejoin lets
the server's copy replace is saved and reported, never lost silently.

4072435 let the server's copy win over a copy the rejoin's closing pull held
back (reseed._note_copies_held_back_at_rejoin). That held copy may be the only
one left of what the lost server had taken; the replacement only logged a
line, the copy stayed in the pruned snapshots alone and no pull result named
it. As rule (b) (reseed._server_copies_win), the rejoin saves the vault to a
file outside the snapshots, and the pull that replaces such a copy reports it
with that file.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import tests.test_sync_state_machine as smm
from sezam.vault import pending_states, sync_pull
from sezam.vault.sync_apply import ApplyMixin
from sezam.vault.sync_common import pull_warnings
from sezam.vault.sync_pull import PullMixin
from tests.property_seeds import _run_program
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401

PROGRAM = "SecondAdminMachine-r13-x1-reseed"


def _row(path, kind: str, obj_id: str):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(f"SELECT * FROM {'nodes' if kind == 'node' else 'entries'} WHERE id = ?",
                           (obj_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def test_a_copy_the_rejoin_held_back_is_saved_and_reported_when_replaced(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(smm, "coverage_event", lambda _name: None)
    program = json.loads(Path(smm.__file__).with_name("property_programs.json").read_text())[PROGRAM]
    program = {**program, "name": PROGRAM}
    SecondAdminMachine.server = loopback_server
    replaced, results = [], []
    keeps, pull = ApplyMixin._keeps_held_copy, PullMixin.pull

    def spy_keeps(self, kind, obj_id, existing, local_hash, version, payload_hash):
        held = obj_id in (self._db.get_meta_json(pending_states.REJOIN_HELD_META) or [])
        before = self._db.fetchone(
            f"SELECT * FROM {'nodes' if kind == 'node' else 'entries'} WHERE id = ?", (obj_id,))
        kept = keeps(self, kind, obj_id, existing, local_hash, version, payload_hash)
        if held and not kept:
            # Checked now: the machine's teardown removes its directories.
            key = getattr(pending_states, "REJOIN_HELD_SAVED_META", None)  # absent before the fix
            saved = self._db.get_meta(key) if key else None
            in_file = bool(saved) and Path(saved).exists() and _row(saved, kind, obj_id) == dict(before)
            replaced.append((kind, obj_id, in_file))
        return kept

    def spy_pull(self, *args, **kwargs):
        result = pull(self, *args, **kwargs)
        results.append(result)
        return result

    monkeypatch.setattr(ApplyMixin, "_keeps_held_copy", spy_keeps)
    monkeypatch.setattr(PullMixin, "pull", spy_pull)
    # B is asked as before package 3.2: else its unsent delete goes above m6's
    # re-key of the item without a question, lands, and the program meets
    # another story than the rejoin's.
    settle = sync_pull.answer_what_says_the_same
    monkeypatch.setattr(sync_pull, "answer_what_says_the_same", lambda client: (
        None if Path(client._db.path).parent.name == "B" else settle(client)))
    _run_program(SecondAdminMachine, program)

    assert replaced, "the x1 program no longer replaces a copy the rejoin held back"
    reported = {r["id"]: r for result in results for r in result.get("replaced_at_rejoin", [])}
    for kind, obj_id, in_file in replaced:
        assert obj_id in reported, f"{kind} {obj_id} replaced without a report"
        saved_to = reported[obj_id]["saved_to"]
        assert saved_to and "snapshots" not in Path(saved_to).parts, saved_to
        assert in_file, f"{saved_to} lacks the copy of {kind} {obj_id} replaced"
    warned = [w for result in results for w in pull_warnings(result)]
    for _kind, obj_id, _in_file in replaced:
        assert any(obj_id in w and "saved to" in w for w in warned), warned
