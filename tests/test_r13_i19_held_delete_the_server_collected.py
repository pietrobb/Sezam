"""R13 i19 (TeamLogMachine, seed 170002, the longer blob): "member m6's desktop
keeps waiting: held_for_retired_key".

A, behind B's key change, reseeded the emptied server; a member's desktop holds
back what A signed (a key the team log retired) until B's change is there. The
folder A had deleted was among it, and the server collected the deletes
(tombstone GC) before B synced. B's change let the rest in; the collected
deletes are on no server and nobody sends them again, so the desktop waited
for good and said they come in with the next pull. A list from 0 that no
longer has a held delete of something this device does not hold now ends that
wait. Whatever else such a list leaves out waits on: the list is unsigned.

The GC comes after 90 days and a desktop syncs daily, so the one list a held
copy was asked for is used up long before (review 1 of i19). The server's GC
floor reaching the delete has it asked for again.
"""

from __future__ import annotations

import asyncio

import pytest

import tests.test_sync_state_machine as sm
from server.app.main import _cleanup_tombstones
from sezam.vault import pending_states, sync_reask
from sezam.vault.sync_client import SyncClient
from tests.test_sync_state_machine import TeamLogMachine, _Scripted, loopback_server  # noqa: F401


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    run = TeamLogMachine()
    yield run
    run.track_member_keys()  # an invariant: Hypothesis runs it, a script does not
    run.teardown()


def _held(vault) -> dict:
    return vault.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META) or {}


def _waiting(vault) -> set[str]:
    return {s.key for s in pending_states.pending_states(vault)}


def _member_behind_the_key_change(machine, shared: bool):
    """The member's desktop holds back A's deletes; ``shared``: of a folder
    the member has. Returns the user, the vault and the ids deleted."""
    (user_id, member), = machine.members.items()
    top = machine._folders("A")[0]
    if shared:
        machine._grant("A", user_id, top, "write")
        machine._member_sync(user_id)
        assert member.vault.db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (top,))
    machine.delete_folder(_Scripted(device="A", folder=top))
    machine.rotate_identity(_Scripted(device="B"), None)
    machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
    assert machine._rotation_the_log_waits_for() == "B", machine._trace()
    if shared:
        machine._member_sync(user_id)
    deleted = {i for i, o in _held(member.vault).items() if o["is_deleted"]}
    assert top in deleted, (machine._trace(), _held(member.vault))
    return user_id, member.vault, deleted


def _the_named_way_out_works(machine, user_id, vault, deleted):
    machine._new_client(vault).drop_retired_key_holds()  # 'sezam pull --drop-held'
    machine._member_sync(user_id)
    assert not _held(vault) and "held_for_retired_key" not in _waiting(vault), machine._trace()
    machine._new_client(vault).full_resync(confirmed=True)
    assert not {"held_for_retired_key", "not_in_servers_full_list"} & _waiting(vault), _waiting(vault)
    assert not [i for i in deleted if vault.db.fetchone(
        "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (i,))]


@pytest.mark.parametrize("synced_before", [0, 2])
def test_a_member_does_not_wait_for_deletes_the_server_collected(machine, synced_before):
    user_id, vault, deleted = _member_behind_the_key_change(machine, shared=False)
    for _ in range(synced_before):
        machine._member_sync(user_id)
        assert deleted <= set(_held(vault)), machine._trace()
    machine.gc_tombstones()
    assert not deleted & {o["id"] for o in machine.db._storage["vault_objects"]}
    # Before B's change: the rest is held back still, the deletes are not.
    machine._member_sync(user_id)
    assert _held(vault) and "held_for_retired_key" in _waiting(vault), machine._trace()
    machine._push("B")
    for _ in range(2):
        machine._member_sync(user_id)
    assert not _held(vault) and "held_for_retired_key" not in _waiting(vault), (machine._trace(), _held(vault))


def test_a_folder_collected_after_its_last_item_is_not_waited_for(machine):
    """The server keeps a deleted folder until everything under it is
    collected: the floor passes the folder while the list still has it. The
    last item's delete is another writer's, so only the folders are held."""
    user_id, vault, deleted = _member_behind_the_key_change(machine, shared=False)
    machine._member_sync(user_id)
    rows = {o["id"]: o for o in machine.db._storage["vault_objects"] if o["id"] in deleted}
    last = max(rows.values(), key=lambda o: o["commit_seq"])
    folders, above = [], last["parent_ref"]
    while above in rows:
        folders.append(rows[above])
        above = rows[above]["parent_ref"]
    waits = {last["id"], *(f["id"] for f in folders)}
    for row in rows.values():
        row["modified_at"] = 2 ** 62 if row is last else 0
    asyncio.run(_cleanup_tombstones(machine.db, 0))
    floor = machine.db._storage["commit_counter"][0]["gc_floor_seq"]
    left = {o["id"] for o in machine.db._storage["vault_objects"]}
    assert folders and waits == deleted & left
    assert all(f["commit_seq"] <= floor for f in folders) and floor < last["commit_seq"]
    machine._member_sync(user_id)
    assert waits == deleted & set(_held(vault)), machine._trace()
    vault.db.set_meta_json(pending_states.RETIRED_KEY_HELD_META, {
        i: o for i, o in _held(vault).items() if i != last["id"]})

    machine.gc_tombstones()
    machine._push("B")
    for _ in range(2):
        machine._member_sync(user_id)
    assert not _held(vault), (machine._trace(), _held(vault))


def test_a_delete_that_waits_on_is_asked_for_once_per_floor(machine, monkeypatch):
    user_id, vault, deleted = _member_behind_the_key_change(machine, shared=True)
    machine._member_sync(user_id)
    lists = []
    real = SyncClient._fetch_pull_pages
    monkeypatch.setattr(SyncClient, "_fetch_pull_pages", lambda self, since, **k: (
        lists.append(since), real(self, since, **k))[1])
    for _ in range(3):
        machine._member_sync(user_id)
    assert lists and 0 not in lists, lists
    machine.gc_tombstones()
    for _ in range(3):
        machine._member_sync(user_id)
    assert deleted <= set(_held(vault)) and lists.count(0) == 1, lists

    machine._push("B")
    machine._member_sync(user_id)
    _the_named_way_out_works(machine, user_id, vault, deleted)


def test_deletes_the_server_still_holds_come_in(machine):
    user_id, vault, deleted = _member_behind_the_key_change(machine, shared=False)
    machine._member_sync(user_id)
    assert deleted <= set(_held(vault)), machine._trace()  # asked for from 0, listed, held on
    machine._push("B")
    machine._member_sync(user_id)
    assert not _held(vault), machine._trace()


def test_a_delete_of_what_the_member_holds_waits_on(machine):
    """The list proves no delete (R12-N1): the folder stays, is named, and the
    delete waits on, so a server that only left it out of the list does not
    end it. The way out 'sezam status' names works."""
    user_id, vault, deleted = _member_behind_the_key_change(machine, shared=True)
    machine.gc_tombstones()
    machine._push("B")
    for _ in range(2):
        machine._member_sync(user_id)
    assert deleted <= set(_held(vault)), (machine._trace(), _held(vault))
    assert {"held_for_retired_key", "not_in_servers_full_list"} <= _waiting(vault), machine._trace()
    _the_named_way_out_works(machine, user_id, vault, deleted)


@pytest.mark.parametrize(("obj", "listed", "stays"), [
    ({"object_type": "node", "is_deleted": 1}, False, False),
    ({"object_type": "entry", "is_deleted": 1}, False, False),
    ({"object_type": "node", "is_deleted": 1}, True, True),
    ({"object_type": "node", "is_deleted": 0}, False, True),  # content: a server may withhold it
    ({"object_type": "entry", "is_deleted": 0}, False, True),
    ({"object_type": "envelope", "is_deleted": 1}, False, True),  # never collected
])
def test_only_a_collected_delete_ends(machine, obj, listed, stays):
    db = machine.devices["A"].vault.db
    held = {"X": {"id": "X", **obj}}
    assert bool(sync_reask.without_collected(db, held, [{"id": "X" if listed else "Y"}])) is stays
