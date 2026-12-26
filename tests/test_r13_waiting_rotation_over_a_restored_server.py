"""R13 i14 (TeamLogMachine): "took DEK v2 (was v3) that its KEK no longer opens".

A rotated the account's identity and B learnt it (every key wrapped at v2);
the server was restored to a backup from before (v1). B makes the rotation
again (v3, unsent), is told that the server went back, and its full resync
re-wraps the server's v1 as v2. The keys open on B with the account password
and the next push sends them. The oracle counted from the version the server
had acknowledged before the restore; it now counts from the one the restored
server holds, in exactly this case (_wraps_follow_the_restored_server).

Here, against the real server and the page: the way out to its end, and what
the oracle still reports.
"""

from __future__ import annotations

import copy

import pytest

import tests.test_sync_state_machine as sm
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import ulid_to_bytes
from tests.node_support import requires_node
from tests.test_sync_state_machine import PASSWORD, TeamLogMachine, _Scripted, loopback_server  # noqa: F401
from tests.web_tab import WebTab

NOT_OPEN = "that its KEK no longer opens"
LOWER = "at a lower version"


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    run = TeamLogMachine()
    yield run
    run.devices.clear()  # every test settles by itself
    run.teardown()


def _held(machine, device: str) -> dict[str, tuple[int, bool]]:
    """key -> (version, whether this device's KEK opens it), the account's own."""
    vault = machine.devices[device].vault
    foreign = set(vault.db.get_meta_json("foreign_dek_ids") or [])
    return {row["id"]: (row["version"], vault.dek_mgr.can_unwrap(row["id"], bytes(row["encrypted_dek"]), row["version"]))
            for row in vault.db.fetchall("SELECT id, encrypted_dek, version FROM deks") if row["id"] not in foreign}


def _served(machine, keys) -> dict[str, int]:
    return {o["id"]: o["version"] for o in machine.db._storage["vault_objects"] if o["id"] in keys}


def _lost_rotation(machine, rotations: int = 1) -> dict[str, tuple[int, bool]]:
    """B waits with the rotation the restored server lost: made again, unsent."""
    machine.server_backup()
    for _ in range(rotations):
        machine.rotate_identity(_Scripted(device="A"), None)
    machine._pull("B")
    machine.server_restore()
    machine._pull("B")  # takes the server's keys over with the password: the rotation goes out again
    held = _held(machine, "B")
    assert machine.devices["B"].client.has_pending_key_change(), machine._trace()
    assert set(held.values()) == {(rotations + 2, True)}, machine._trace()
    assert set(_served(machine, held).values()) == {1}, machine._trace()
    return held


def _full_resync(machine, trigger: str = "gone", old_wraps: bool = True) -> None:
    machine.server_lies_into_full_resync(_Scripted(device="B"), trigger, old_wraps)


@requires_node
@pytest.mark.parametrize(("rotations", "trigger", "old_wraps"), [(1, "gone", True), (2, "check_token", False)])
def test_the_waiting_rotation_goes_out_and_every_device_opens_every_key(machine, rotations, trigger, old_wraps):
    before = _lost_rotation(machine, rotations)
    names = {state[1] for state in machine._observe("B").values() if state[0]}
    _full_resync(machine, trigger, old_wraps)
    # Nothing is lost: every key opens on B, at the version after the server's.
    assert _held(machine, "B") == {key: (2, True) for key in before}, machine._trace()
    assert set(machine.wraps_restore_took["B"]) == set(before), machine._trace()

    machine._push("B")  # the way out the user is told of
    assert not machine.devices["B"].client.has_pending_key_change(), machine._trace()
    assert _served(machine, before) == dict.fromkeys(before, 2), machine._trace()
    # A held wraps of the rotation the server lost, at that version or above.
    machine._settle(lambda _obj: "server")
    served = _served(machine, before)
    for device in ("A", "B"):
        held = _held(machine, device)
        assert {key: held[key] for key in before} == {key: (served[key], True) for key in before}, machine._trace()
    machine._check_new_device_matches()
    tab = WebTab(machine.url, machine.tmp / "web.log")
    try:
        page = tab.do("login", username="admin", password=PASSWORD, confirm=True)
    finally:
        tab.kill()
    assert page["error"] is None, page["error"]
    assert names <= {i["name"] for i in page["view"]["nodes"] + page["view"]["entries"] if not i["undecryptable"]}


def _wrap_after_the_resync(machine, monkeypatch, version: int, kek: bytes | None = None, done: bool | None = True,
                           runs: bool = True):
    """A broken client: its full resync (``runs``) leaves every own key
    wrapped at ``version`` (under ``kek``, else its own)."""
    real = machine._full_resync

    def broken(device, lie=None):
        if done and runs:
            assert real(device, lie), machine._trace()
        vault = machine.devices[device].vault
        for key in _held(machine, device):
            raw = vault.dek_mgr.unlock_dek(key)
            vault.db.execute("UPDATE deks SET encrypted_dek = ?, version = ? WHERE id = ?", (encrypt_dek_wrap(
                raw, kek or vault.dek_mgr._kek, ulid_to_bytes(key), ulid_to_bytes(key), version), version, key))
        return done

    monkeypatch.setattr(machine, "_full_resync", broken)


def test_a_wrap_not_above_the_restored_servers_is_reported(machine, monkeypatch):
    _lost_rotation(machine)
    _wrap_after_the_resync(machine, monkeypatch, 1)
    with pytest.raises(AssertionError, match=rf"v1 \(was v2\) {LOWER}"):
        _full_resync(machine)


def test_a_wrap_its_key_does_not_open_is_reported_on_a_restored_server_too(machine, monkeypatch):
    _lost_rotation(machine)
    _wrap_after_the_resync(machine, monkeypatch, 2, kek=b"\7" * 32)
    with pytest.raises(AssertionError, match=rf"v2 \(was v2\) {NOT_OPEN}"):
        _full_resync(machine)


def test_a_lower_wrap_without_a_full_resync_is_reported(machine, monkeypatch):
    """Something kept the full resync from starting: the user confirmed none."""
    _lost_rotation(machine)
    _wrap_after_the_resync(machine, monkeypatch, 2, done=None)
    with pytest.raises(AssertionError, match=rf"v2 \(was v3\) {LOWER}"):
        _full_resync(machine)


@pytest.mark.parametrize("waits", [True, False])
def test_a_lower_wrap_on_a_server_that_only_lies_is_reported(machine, monkeypatch, waits):
    """The old failure, with no restore: the server holds v2 and serves the v1
    it kept. Neither a waiting change nor the made-up notice excuses it."""
    machine._pull("B")  # v1 goes over the wire
    machine.change_password(_Scripted(device="A"), None)
    machine._pull("B")
    if waits:
        machine.change_password(_Scripted(device="B"), "before")
    held = _held(machine, "B")
    assert set(held.values()) == {(3 if waits else 2, True)} and set(_served(machine, held).values()) == {2}, (
        machine._trace())
    acked = machine.devices["B"].vault.db.get_meta_json("pushed_dek_versions")
    assert machine._own_wraps_the_restore_took(held, acked) == {}
    _wrap_after_the_resync(machine, monkeypatch, 2 if waits else 1, runs=False)
    with pytest.raises(AssertionError, match=LOWER):
        _full_resync(machine, "check_token")
    assert not machine.wraps_restore_took


def test_a_lower_wrap_without_a_waiting_change_is_reported(machine, monkeypatch):
    """A restored server, but nothing of the device's own waits to be sent:
    its newer wraps stay and go back to the server (review 7c10379 H1)."""
    machine._pull("B")
    machine.server_backup()
    for _ in range(2):
        machine.change_password(_Scripted(device="B"), None)
    machine.server_restore()
    machine.rotate_identity(_Scripted(device="B"), None)  # not started: its sync sees the server went back
    held = _held(machine, "B")
    assert set(held.values()) == {(3, True)} and set(_served(machine, held).values()) == {1}, machine._trace()
    assert not machine.devices["B"].client.has_pending_key_change(), machine._trace()
    _wrap_after_the_resync(machine, monkeypatch, 2, runs=False)
    with pytest.raises(AssertionError, match=rf"v2 \(was v3\) {LOWER}"):
        _full_resync(machine)


def test_a_full_resync_the_user_was_not_told_about_is_reported(machine, monkeypatch):
    _lost_rotation(machine)
    monkeypatch.setattr(sm.SyncClient, "pull", lambda _self: {"rollback_warning": "run a full resync"})
    with pytest.raises(AssertionError, match="DEK versions untold: run a full resync"):
        _full_resync(machine)


def test_a_wrap_on_the_server_the_device_does_not_open_fails_the_settle(machine, monkeypatch):
    held = _lost_rotation(machine)
    storage = machine.db._storage["vault_objects"]
    before = copy.deepcopy([o for o in storage if o["id"] in held])
    _full_resync(machine)
    real = machine._check_served_blobs_have_served_keys

    def server_goes_back_unseen():
        real()
        for old in before:
            next(o for o in machine.db._storage["vault_objects"] if o["id"] == old["id"]).update(old)

    monkeypatch.setattr(machine, "_check_served_blobs_have_served_keys", server_goes_back_unseen)
    with pytest.raises(AssertionError, match="B: the server's DEK .* v1 does not open after the settle"):
        machine._settle(lambda _obj: "server")


def test_a_change_that_still_waits_fails_the_settle(machine):
    _lost_rotation(machine)
    _full_resync(machine)
    with pytest.raises(AssertionError, match="B: its key change still waits after the settle"):
        machine._check_the_wraps_the_restore_took()
    machine._settle(lambda _obj: "server")
    assert not machine.wraps_restore_took
