"""Plan WP6 (deep run d11, saq1): a key this device does not hold is a named
wait, not a crash.

The second admin m6 re-keyed the folders (it removed m7), so the admin's
devices hold their keys only through m6's envelopes. The role went back and
device A removed m6: its push re-keyed those folders onto keys of the admin's
own and put both records in the team log. The server went back to a backup
from before that push; A's pull put the log's records back (INV-7), not the
objects. Device B, which had not seen any of it, pushed.

B's push re-keys the folders m6 made (it still reads the log from before),
and the log, fetched with that push, refuses the batch: the folders are on
A's keys, which only A holds. On 894d183 the rebase of the refused batch then
opened the batch's old keys, m6's: their envelopes no longer count once the
log names m6 removed, and the archive that opens such a key lies under A's
key. Every push of B raised KeyError 'DEK not found: <A's key>'. Since plan
WP2 B keeps m6's keys in its key store; a device that kept no copy (a vault
from before the key store, simulated here by a store that opens nothing of
m6's) still raised.

Checked (mutants MK1-MK16 in scripts/mutants.py):

- unlock_dek raises KeyUnavailable (MK8) naming the key and who may hold it
  by the log, never a removed member (MK7, MK16); the rebase maps it to the
  wait (MK1), recorded for its batch only (MK9) and until the key is here
  (MK10; a quarantined kept copy is not, MK15); a rebase that goes through
  drops that record (MK12); an identity rotation never waits so (MK14);
- push and 'sezam status' say for which key, with the way out (sync the
  account's device that holds it) in one state, waits_for_key_held_elsewhere
  (MK6; MK2: the push made inside the handover re-key tells it too; MK13:
  not next to a rollback warning, whose way out is the full resync);
- what is outside the batch's folders goes out meanwhile (MK4), nothing of
  the batch does (MK5);
- an unsent change of this device under a key held elsewhere waits with the
  same state instead of going out under a key it cannot open (MK3), and only
  this device's unsent changes are counted (MK11);
- the settle follows the way out (A syncs, its full resync sends the key the
  server lost); both devices of the account open the old key afterwards.
"""

from __future__ import annotations

import re

import pytest

from sezam import teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import key_store, oplock
from sezam.vault.crud import Vault
from sezam.vault.pending_states import clear_rekey_batch, rekey_batch, set_rekey_batch
from sezam.vault.team_log_local import local_team_state
from tests import test_sync_state_machine as sm
from tests.test_integration_client_server import PARAMS, PASSWORD
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401  (fixture)

WAIT_STATE = "waits_for_key_held_elsewhere"


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    run = SecondAdminMachine()
    try:
        yield run
    finally:
        run.teardown()


def _the_log_names_keys_only_a_holds(machine) -> dict[str, str]:
    """The steps of the module docstring up to B's push. Returns folder ->
    the key m6 made for it, for the folders A re-keyed after it."""
    second = machine._second_admins()[0]
    member = next(u for u in machine._active_members() if u != second)
    machine.second_admin_revokes(_Scripted(admin=second, member=member), None)
    machine._pull("A")
    machine._pull("B")
    b = machine.devices["B"].vault.db
    made_by_m6 = {
        folder: gens[-1][0] for folder, gens in local_team_state(b).folders.items() if gens[-1][1] == second
    }
    assert made_by_m6, machine._trace()
    machine.server_backup()
    machine.revoke(_Scripted(device="A", member=second), None)
    machine.server_restore()
    machine._pull("A")  # puts the lost records back; the objects wait for A's full resync
    log = teamlog.replay(machine._server_log())
    for folder, key in made_by_m6.items():
        current = teamlog.current_key(log, folder)
        assert current != key, machine._trace()
        assert machine.devices["A"].vault.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (current,)), machine._trace()
        assert not b.fetchone("SELECT 1 FROM deks WHERE id = ?", (current,)), machine._trace()
        assert not [o for o in machine.db._storage["vault_objects"] if o["id"] == current], machine._trace()
    return made_by_m6


def _kept_no_copy(monkeypatch, vault, keys):
    """``vault`` kept no copy of ``keys`` (a vault from before the key store:
    nothing of them opens from it). Returns the real key_store.open_held."""
    real = key_store.open_held

    def open_held(dek_mgr, dek_id, team):
        if dek_mgr._db is vault.db and dek_id in keys:
            return None
        return real(dek_mgr, dek_id, team)

    monkeypatch.setattr(key_store, "open_held", open_held)
    return real


def _sealing_key(obj: dict) -> str:
    payload = bytes(obj["payload"])
    if obj["object_type"] == "entry":
        payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
    return bytes_to_ulid(parse_envelope(payload).dek_id)


def _waits(vault) -> list:
    return [s for s in sm.pending_states(vault) if s.key == WAIT_STATE]


def _check_waits_for_a_key_of_a(machine, made_by_m6) -> set[str]:
    b = machine.devices["B"]
    assert "B: push raised" not in machine._trace(), machine._trace()
    batch = rekey_batch(b.vault.db)
    assert set(batch.get("dek_map") or {}) == set(made_by_m6.values()), machine._trace()
    log = teamlog.replay(machine._server_log())
    waited_for = {teamlog.current_key(log, folder) for folder in made_by_m6}
    told = [line for line in machine.log if line.startswith("B: the re-key waits for A's folder key ")]
    assert told and told[-1].rsplit(" ", 1)[1] in waited_for, machine._trace()
    # 'sezam status' names the wait, its key and the way out: the device of
    # this account that holds it syncs (not "'sezam push' sends it").
    states = _waits(b.vault)
    assert states and any(key in states[0].summary for key in waited_for), states
    assert "other device that holds it" in states[0].summary, states
    assert not [s for s in sm.pending_states(b.vault) if s.key == "rekey"], states
    return waited_for


def test_unlock_names_the_key_and_its_holders(machine, monkeypatch):
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    b = machine.devices["B"]
    machine._pull("B")  # the log names A's keys now; B holds none of them
    real = _kept_no_copy(monkeypatch, b.vault, set(made_by_m6.values()))
    log = teamlog.replay(machine._server_log())
    admin = machine.devices["A"].vault.db.get_meta("user_id")
    for folder, old in made_by_m6.items():
        current = teamlog.current_key(log, folder)
        for key in (current, old):  # the old key opens only through the current one's archive
            with pytest.raises(KeyError) as missing:
                b.vault._dek_mgr.unlock_dek(key)
            assert getattr(missing.value, "key", None) == current, (key, missing.value)
            holders = getattr(missing.value, "holders", ())
            assert holders and holders[0] == admin, holders
        # m6 made the old key and is removed: who may hold it by the log
        # never names m6 (its device cannot sync with the team).
        author = next(a for key, a in log.folders[folder] if key == old)
        assert not log.members[author].active, machine._trace()
        named = type(missing.value)(old, log).holders
        assert author not in named, named
    monkeypatch.setattr(key_store, "open_held", real)  # the teardown's settle reads B's copies


def test_the_rekey_waits_for_the_key_and_says_so(machine):
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    b = machine.devices["B"]
    machine._push("B")
    waited_for = _check_waits_for_a_key_of_a(machine, made_by_m6)
    # Every later push waits the same way; the pull between them works.
    machine._pull("B")
    machine._push("B")
    assert "B: push raised" not in machine._trace(), machine._trace()
    assert rekey_batch(b.vault.db), machine._trace()
    # The settle follows the way out: A syncs (its full resync sends the
    # keys the server lost); B's batch is superseded and goes.
    machine._settle(lambda _obj: "server")
    assert any(line.startswith("B: waits for key ") and line.endswith("; A syncs") for line in machine.log), (
        machine._trace())
    assert not rekey_batch(b.vault.db) and not _waits(b.vault), machine._trace()
    for folder in made_by_m6:
        row = b.vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))
        assert row["dek_id"] in waited_for, machine._trace()


def test_a_device_that_kept_no_copy_of_the_old_key_waits(machine, monkeypatch):
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    b = machine.devices["B"]
    _kept_no_copy(monkeypatch, b.vault, set(made_by_m6.values()))
    machine._push("B")
    _check_waits_for_a_key_of_a(machine, made_by_m6)
    machine._pull("B")
    machine._push("B")
    assert "B: push raised" not in machine._trace(), machine._trace()
    machine._settle(lambda _obj: "server")
    assert not rekey_batch(b.vault.db) and not _waits(b.vault), machine._trace()


def test_the_rebases_wait_ends_when_the_rebase_goes_through(machine, monkeypatch):
    """Review 1 (MX6, MX3): the wait a rebase recorded is the record of that
    rebase only, and a push after a server rollback names the full resync,
    not the key's holder."""
    from sezam.vault import key_wait
    from sezam.vault.revocation import push_with_queued_revocations

    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    b = machine.devices["B"]
    real = _kept_no_copy(monkeypatch, b.vault, set(made_by_m6.values()))
    machine._push("B")
    waited_for = _check_waits_for_a_key_of_a(machine, made_by_m6)
    batch = rekey_batch(b.vault.db)
    # The rebase's own record (team None: not the log's SM26c reading).
    recorded = key_wait.rekey_wait(b.vault.db, None, batch)
    assert recorded is not None and recorded["dek_id"] in waited_for, (recorded, machine._trace())
    # RC1 rule (b): after a real server rollback the way out is the full
    # resync; the push does not also name a key's holder (MK13).
    push = b.client.push
    monkeypatch.setattr(b.client, "push", lambda *_a, **_k: {
        "accepted": [], "conflicts": [], "rollback_warning": "the server went back"})
    result = push_with_queued_revocations(b.vault, b.client)
    assert result.get("rollback_warning") and "rekey_waits" not in result, result
    monkeypatch.setattr(b.client, "push", push)
    # B gets its copies of m6's keys back: the rebase goes through and its
    # record goes with it (MK12). The batch still waits, by the log (SM26c).
    monkeypatch.setattr(key_store, "open_held", real)
    machine._push("B")
    assert "B: push raised" not in machine._trace(), machine._trace()
    batch = rekey_batch(b.vault.db)
    assert batch and key_wait.rekey_wait(b.vault.db, None, batch) is None, (
        b.vault.db.get_meta_json(key_wait.KEY_WAITS_META), machine._trace())
    by_log = key_wait.rekey_wait(b.vault.db, local_team_state(b.vault.db), batch)
    assert by_log is not None and by_log["folder"] in made_by_m6, by_log
    machine._settle(lambda _obj: "server")
    assert not rekey_batch(b.vault.db) and not _waits(b.vault), machine._trace()


def test_what_is_outside_the_waiting_rekey_goes_out(machine):
    # A folder of the admin's own that no re-key touches.
    machine.create_folder(_Scripted(device="B", parent="ROOT"))
    b = machine.devices["B"]
    outside = b.vault.db.fetchone("SELECT id FROM nodes ORDER BY id DESC LIMIT 1")["id"]
    machine._push("B")
    machine._pull("A")
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    machine._push("B")  # makes the batch; it waits
    batch = rekey_batch(b.vault.db)
    assert batch, machine._trace()
    new_keys = set(batch["dek_map"].values())
    inside = next(
        row["id"] for row in b.vault.db.fetchall("SELECT id, node_id FROM entries WHERE is_deleted = 0")
        if row["node_id"] in made_by_m6
    )
    before = {o["id"]: o["version"] for o in machine.db._storage["vault_objects"]}
    machine.create_entry(_Scripted(device="B", folder=outside))
    new_entry = b.vault.db.fetchone("SELECT id FROM entries ORDER BY id DESC LIMIT 1")["id"]
    machine.edit_entry(_Scripted(device="B", entry=inside))
    machine._push("B")
    assert "B: push raised" not in machine._trace(), machine._trace()
    assert machine.log[-1].startswith("B: the re-key waits for A's folder key "), machine._trace()
    server = {o["id"]: o for o in machine.db._storage["vault_objects"]}
    # The entry outside went out; the edit inside the waiting folders did not.
    assert new_entry in server and new_entry not in sm._dirty_ids(b.vault), machine._trace()
    assert server[inside]["version"] == before[inside] and inside in sm._dirty_ids(b.vault), machine._trace()
    # Nothing of the batch reached the server: none of its objects (new keys,
    # archives, envelopes, sealed-again copies), nothing below or sealed with
    # a new key.
    unit = {i: server[i]["version"] for i in batch["object_ids"] if i in server}
    assert unit == {i: before[i] for i in unit if i in before}, machine._trace()
    assert not new_keys & set(server), machine._trace()
    leaked = [o["id"] for o in server.values() if o.get("parent_ref") in new_keys or (
        o["object_type"] in ("node", "entry") and o.get("parent_ref") and _sealing_key(o) in new_keys)]
    assert not leaked, (leaked, machine._trace())
    assert rekey_batch(b.vault.db), machine._trace()
    machine._settle(lambda _obj: "server")
    assert not rekey_batch(b.vault.db), machine._trace()


def test_an_unsent_change_under_a_key_held_elsewhere_waits(machine, monkeypatch):
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    b = machine.devices["B"]
    machine._pull("B")  # the log names A's keys; B's folders stay bound to m6's
    # B's edits, one in each of those folders, are sealed with m6's keys.
    edited = {}
    for row in b.vault.db.fetchall("SELECT id, node_id FROM entries WHERE is_deleted = 0 ORDER BY id"):
        if row["node_id"] in made_by_m6 and row["node_id"] not in edited.values():
            machine.edit_entry(_Scripted(device="B", entry=row["id"]))
            edited[row["id"]] = row["node_id"]
    for entry, folder in edited.items():
        sealed = b.vault.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (entry,))
        assert bytes_to_ulid(parse_envelope(bytes(sealed["encrypted_meta"])).dek_id) == made_by_m6[folder]
    real = _kept_no_copy(monkeypatch, b.vault, set(made_by_m6.values()))
    log = teamlog.replay(machine._server_log())
    # Where m6's key opens only through the archive under A's key, which B
    # does not hold, the edit cannot be sealed again here: it waits.
    waiting = set()
    for entry, folder in edited.items():
        try:
            b.vault._dek_mgr.unlock_dek(made_by_m6[folder])
        except KeyError:
            waiting.add(entry)
    assert waiting, machine._trace()
    waited_for = {teamlog.current_key(log, edited[e]) for e in waiting}
    before = {o["id"]: o["version"] for o in machine.db._storage["vault_objects"]}
    unsent = set(sm._dirty_ids(b.vault))
    result = b.client.push()  # the push without the hand-over re-key
    reseal_waits = set(result.get("reseal_waits") or {})
    # Exactly this device's unsent changes wait (review 1 MX2, MK11): another
    # writer's item under such a key is not this device's to send.
    assert waiting <= reseal_waits <= unsent, (reseal_waits - unsent, result, machine._trace())
    server = {o["id"]: o["version"] for o in machine.db._storage["vault_objects"]}
    for entry in waiting:
        assert server.get(entry) == before.get(entry) and entry in sm._dirty_ids(b.vault), machine._trace()
    assert not [c for c in result.get("conflicts") or [] if c.get("id") in waiting], result
    states = _waits(b.vault)
    assert states and any(key in s.summary for s in states for key in waited_for), states
    assert "other device that holds it" in states[0].summary, states
    told = [int(n) for s in states for n in re.findall(r"^(\d+) unsent change\(s\) wait", s.summary)]
    assert sum(told) == len(reseal_waits), (told, states)
    # Named by a waiting re-key they are not the sender's: the seal after a pull names them,
    # and what it names does not go out under the old key (the re-key waits with it).
    with oplock.exclusive(b.vault.db.path):
        set_rekey_batch(b.vault.db, {"object_ids": sorted(waiting)})
        named = b.client._reseal_under_successors()
        sent = {obj["id"] for obj in b.client._to_send(named)}
        clear_rekey_batch(b.vault.db)
    assert waiting <= named.keys() and not waiting & sent
    # Without a copy B reads nothing under m6's keys either; the settle (the
    # state machine checks every view on every step) runs with its store.
    monkeypatch.setattr(key_store, "open_held", real)
    machine._settle(lambda _obj: "server")
    assert not _waits(b.vault), machine._trace()
    server = {o["id"]: o["version"] for o in machine.db._storage["vault_objects"]}
    assert all(server[e] > before[e] for e in waiting), machine._trace()


def test_a_delete_sealed_with_the_former_admins_key_opens_everywhere(machine):
    made_by_m6 = _the_log_names_keys_only_a_holds(machine)
    a, b = machine.devices["A"], machine.devices["B"]
    # B, still on the log from before, deletes a folder below a re-keyed one:
    # the tombstone is sealed with the key m6 made (R18-H3).
    below = next(
        row["id"] for row in b.vault.db.fetchall("SELECT id, parent_id FROM nodes WHERE is_deleted = 0")
        if row["parent_id"] in made_by_m6
    )
    machine.delete_folder(_Scripted(device="B", folder=below))
    # B is stopped once it was sent: the pull that ends a push brings the log,
    # and what follows it replaces the key the server lost.
    assert below in {o["id"] for o in b.client._push()["accepted"]}, machine._trace()
    sealed_with = _sealing_key(next(o for o in machine.db._storage["vault_objects"] if o["id"] == below))
    assert sealed_with in made_by_m6.values(), machine._trace()
    machine._push("A")
    machine._pull("A")
    assert "A" in machine.resync_due, machine._trace()
    machine._full_resync("A")
    for old in made_by_m6.values():
        a.vault._dek_mgr.unlock_dek(old)  # raises when nothing opens it
    # The delete (the settle keeps the server's copy) opens on both devices of
    # the account: each kept m6's keys (plan WP2), no archive is needed.
    machine._settle(lambda _obj: "server")
    for old in made_by_m6.values():
        for dev in (a, b):
            dev.vault._dek_mgr.unlock_dek(old)


def test_a_recorded_wait_ends_with_its_batch_or_its_key(tmp_path):
    """A key the rebase found missing makes only that batch wait, and only
    until the key is here (a row of it, or a kept copy)."""
    from sezam.vault import key_wait

    vault = Vault.create(tmp_path / "v", PASSWORD, PARAMS)
    db = vault.db
    held = db.fetchone("SELECT id FROM deks LIMIT 1")["id"]
    batch = {"dek_map": {"OLD": "NEW1"}}
    with db.transaction():
        db.set_meta_json(key_wait.KEY_WAITS_META, {"rekey": {
            "MISSING": {"holders": ["someone"], "batch": ["NEW1"]},
        }})
    found = key_wait.rekey_wait(db, None, batch)
    assert found and found["dek_id"] == "MISSING" and "member(s) someone" in found["message"], found
    assert [w["dek_id"] for w in key_wait.waiting(db, None, batch)] == ["MISSING"]
    # Another batch (made after this one went) does not wait for it.
    assert key_wait.rekey_wait(db, None, {"dek_map": {"OLD": "NEW2"}}) is None
    assert key_wait.rekey_wait(db, None, {}) is None
    # Review 1 N2: a quarantined kept copy opens nothing; the key has not
    # arrived and the batch still waits (MK15).
    with db.transaction():
        db.execute(
            "INSERT INTO key_store (id, wrapped, kek_id, key_mac, source, kept_at, state, why) "
            "VALUES (?, ?, ?, ?, 'envelope', 1, 'quarantined', 'a second key under this id')",
            ("MISSING", b"x" * 40, "k", "m"),
        )
    with pytest.raises(KeyError):
        vault._dek_mgr.unlock_dek("MISSING")
    found = key_wait.rekey_wait(db, None, batch)
    assert found and found["dek_id"] == "MISSING", found
    # The key arrived: nothing waits.
    with db.transaction():
        db.set_meta_json(key_wait.KEY_WAITS_META, {"rekey": {held: {"holders": [], "batch": ["NEW1"]}}})
    assert key_wait.rekey_wait(db, None, batch) is None
