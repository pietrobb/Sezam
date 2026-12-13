"""R12 known open 'sa' (manual stateful-deep 48687804982): a grant made again
after a followed fork waits in its device's queue (the narrowed oracle).

A shared a folder with m6: the envelope and its access.set in one request. The
server lost its team log; B, another device of the admin that had not pulled
the grant, put back its shorter copy and wrote on it. A's pull followed the
server's log (team_log_fork.follow_fork): its grant's record left its copy and
the access.set was queued to go out again with A's next push. The state machine
let a grant wait in a device's copy of the log, not in its queue: 'm6 has an
envelope of the folder's current key the log gives them no access to'.

It now lets it wait there too. This test replays the program and checks what
that relies on, at the point where the envelope has no access in the log:

* the access.set is queued (not set aside) on one device, of the admin that
  signed the envelope, and that device withdrew a record the server lost;
* the grant was in the log the server lost;
* the member's desktop, syncing now, stores no envelope and opens nothing;
* that device's next push makes the grant again, at the envelope's level,
  after which the invariant holds with no exception;
* and then the member's desktop opens the folder (it had refused the envelope
  while the log lacked the grant; on 959a2a1 it forgot it for good).
"""

from __future__ import annotations

import sys

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.vault import team_log_withdrawn
from sezam.vault.team_log_state import queued_changes, set_aside_changes
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server, snapshot  # noqa: F401  (fixture)

PROGRAM = "SecondAdminMachine-r13-r12sa-remade-grant-waits-in-the-queue"


def _without_access(run) -> list[tuple[dict, str]]:
    """The server's live envelopes of a folder's current key to a member the
    log gives no access to that folder, each with its folder."""
    state = teamlog.replay(run._server_log())
    found = []
    for obj in run.db._storage["vault_objects"]:
        target = obj.get("target_user_id")
        if obj["object_type"] != "envelope" or obj.get("is_deleted") or target not in run.members:
            continue
        folder, gen = state.dek_index.get(obj.get("parent_ref"), (None, None))
        if folder is None or gen != len(state.folders[folder]) - 1:
            continue
        member = state.members.get(target)
        if member is not None and member.active and not teamlog.is_admin(state, target) and not state.access.get(
                folder, {}).get(target):
            found.append((obj, folder))
    return found


def _opened(vault, entries: set[str]) -> set[str]:
    return {obj for obj, (_alive, name, _parent) in snapshot(vault).items()
            if obj in entries and not name.startswith("<unreadable")}


def test_the_grant_made_again_waits_in_the_queue_of_the_device_that_made_it(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    seen = {}

    def check(run) -> None:
        ((envelope, folder),) = _without_access(run)
        member, signer, level = envelope["target_user_id"], envelope["signature_user_id"], envelope["access_level"]
        grant = {"folder": folder, "user_id": member, "level": level}

        def queued(vault) -> list[dict]:
            return [{k: v for k, v in data.items() if not k.startswith("_")}
                    for kind, data in queued_changes(vault.db) if kind == "access.set"]

        holders = [name for name, dev in sorted(run.devices.items()) if grant in queued(dev.vault)]
        assert len(holders) == 1, (holders, run._trace())
        maker = run.devices[holders[0]].vault
        state = teamlog.replay(run._server_log())
        assert maker.db.get_meta("user_id") == signer and teamlog.is_admin(state, signer)
        assert not set_aside_changes(maker.db)
        assert team_log_withdrawn.withdrawn(maker.db) & run.lost_by_restore
        assert (signer, folder, member) in run.grants_lost_by_restore

        desktop = run.members[member].vault
        entries = {row["id"] for row in maker.db.fetchall(
            "SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0", (folder,))}
        assert entries
        run._member_sync(member)
        assert not desktop.db.fetchall("SELECT 1 FROM access_envelopes WHERE id = ?", (envelope["id"],))
        assert not _opened(desktop, entries), run._trace()
        assert _without_access(run), "the member's sync changed what the log gives\n" + run._trace()

        run._push(holders[0])
        state = teamlog.replay(run._server_log())
        assert state.access.get(folder, {}).get(member) == level, run._trace()
        assert not queued(maker) and not set_aside_changes(maker.db), run._trace()
        assert not _without_access(run)
        run.an_envelope_goes_with_its_access(settled=True)

        run._member_sync(member)
        assert _opened(desktop, entries) == entries, (
            "the member's desktop does not open the folder the log gives it\n" + run._trace())
        seen["done"] = True

    class Run(SecondAdminMachine):
        def teardown(self):
            failed = sys.exc_info()[0] is not None  # a step or an invariant raised: that is the failure
            try:
                if not failed:
                    check(self)
            finally:
                super().teardown()

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.clear()
        property_seeds._run_program(Run, program)

    once()
    assert seen.get("done")
