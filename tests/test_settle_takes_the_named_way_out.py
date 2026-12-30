"""Plan WP0 (b), R13 deep d9-sa92: the settle takes the way out a refused re-key batch names.

C's grant of a folder to m7 waited as one atomic batch (the envelope, the
old envelope's withdrawal, the access.set) under the key the folder had on
C. A re-key from another device replaced that key and the server refused the
batch on every push: "Atomic re-key batch conflict; it stays pending for the
next sync (if it keeps failing: 'sezam abandon-rekey')". The state machine's
settle raised on that refusal. It now waits one round, and when the push
refuses the batch again it runs the way out the refusal names, then pushes;
the settle still has to converge with nothing pending, and the log must
still give every access the dropped batch carried.

These tests replay the pinned program and check, with their own eyes, what
that relies on: the refusal is the product's own and names that way out
(mutant AB1 takes the name away and the program fails again), the abandon
runs only after a second refusal, on the device whose batch it is, and the
access the batch carried is in the server's log after the settle (here A's
own earlier grant of the same folder to m7, at the same level, stands); the
dropping device queues nothing more and agrees with the others.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.vault.pending_states import rekey_batch
from sezam.vault.team_log_state import queued_changes
from tests import property_seeds
from tests import test_sync_state_machine as machine_module
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401  (fixture)

PROGRAM = "SecondAdminMachine-r13-d9-sa92-settle-takes-the-named-abandon-rekey"
WAY_OUT = "'sezam abandon-rekey'"


def _replay(monkeypatch) -> dict:
    seen: dict = {"refusals": [], "abandons": [], "end": None}
    real_abandon = machine_module.abandon_pending_rekey

    def abandon(client):
        db = client._db
        seen["abandons"].append({
            "account": db.get_meta("user_id"),
            "batch": rekey_batch(db),
            "refusals_before": sum("push refused the re-key" in line for line in seen["machine"].log),
        })
        return real_abandon(client)

    monkeypatch.setattr(machine_module, "abandon_pending_rekey", abandon)

    class Watched(SecondAdminMachine):
        def __init__(self):
            seen["machine"] = self
            super().__init__()

        def _push(self, device, failure=None):
            before = len(self.log)
            try:
                return super()._push(device, failure)
            finally:
                seen["refusals"] += [(device, line) for line in self.log[before:] if "push refused the re-key" in line
                                     or ("push raised" in line and WAY_OUT in line)]

        def _check_members(self):
            seen["end"] = {
                "log": self._server_log(),
                "views": {name: machine_module._live(machine_module.snapshot(dev.vault))
                          for name, dev in self.devices.items()},
                "queued": {name: queued_changes(dev.vault.db) for name, dev in self.devices.items()},
                "batches": {name: rekey_batch(dev.vault.db) for name, dev in self.devices.items()},
                "dirty": {name: dev.client.dirty_object_count() for name, dev in self.devices.items()},
            }
            super()._check_members()

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.update(refusals=[], abandons=[], end=None)
        property_seeds._run_program(Watched, program)

    once()
    return seen


def test_the_settle_drops_the_refused_batch_by_the_way_out_it_names(loopback_server, monkeypatch):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    seen = _replay(monkeypatch)
    assert len(seen["abandons"]) == 1, seen["abandons"]
    # Refused twice, by the product's own message naming the way out, on the
    # device whose batch it is; dropped only after the second.
    assert len(seen["refusals"]) == 2 and seen["abandons"][0]["refusals_before"] == 2, seen["refusals"]
    assert {device for device, _ in seen["refusals"]} == {"C"}, seen["refusals"]
    assert all(WAY_OUT in line and "Atomic re-key batch conflict" in line for _, line in seen["refusals"])
    end = seen["end"]
    assert end is not None, "the settle did not reach its checks"
    # Nothing waits any more and every device holds the same tree.
    assert not any(end["queued"].values()) and not any(end["batches"].values()), (end["queued"], end["batches"])
    assert not any(end["dirty"].values()), end["dirty"]
    assert len({repr(sorted(v.items())) for v in end["views"].values()}) == 1


def test_the_log_still_gives_what_the_dropped_batch_granted(loopback_server, monkeypatch):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    seen = _replay(monkeypatch)
    assert seen["abandons"] and seen["end"] is not None
    batch = seen["abandons"][0]["batch"]
    granted = [change for kind, change in batch.get("team_changes") or [] if kind == "access.set"]
    assert granted, f"the dropped batch carried no grant: {batch}"
    state = teamlog.replay(seen["end"]["log"])
    for change in granted:
        assert state.members[change["user_id"]].active, change
        assert state.access[change["folder"]][change["user_id"]] == change["level"], (
            f"the abandon dropped {change} and the log does not give it: "
            f"{state.access.get(change['folder'])}")
    # The grant the batch withdrew an envelope for: the member holds a live
    # envelope of the folder's current key, signed by the admin, in the log's terms.
    folder = granted[0]["folder"]
    current, _author = state.folders[folder][-1]
    assert teamlog.may_hold_key(state, granted[0]["user_id"], current), (folder, current)
