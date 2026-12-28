"""R13 i14 (TeamLogMachine): "took DEK v2 (was v3) that its KEK no longer opens".

A rotated the account's identity and B learnt it (every key wrapped at v2); the
server was restored to a backup from before (v1). Since step 3.1 B's next sync
asks for the password and puts the change back at once, so nothing waits and
no full resync wraps a key at a version below the one B held.

Here, against the real server and the page: the way out to its end, and what
the oracle still reports about a key whose wrap goes back.
"""

from __future__ import annotations

import copy

import pytest

import tests.test_sync_state_machine as sm
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import ulid_to_bytes
from tests.key_changes import server_has_the_keys_of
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
    """The server lost the rotation B had learnt; B's next pull put it back."""
    machine.server_backup()
    for _ in range(rotations):
        machine.rotate_identity(_Scripted(device="A"), None)
    machine._pull("B")
    machine.server_restore()
    machine._pull("B")  # takes the server's keys over with the password: the rotation goes out again
    # The version the server has now comes with the pull after the full resync.
    held = _held(machine, "B")
    assert set(held.values()) == {(rotations + 1, True)}, machine._trace()
    assert _served(machine, held) == dict.fromkeys(held, rotations + 2), machine._trace()
    assert server_has_the_keys_of(machine.db, machine.devices["B"].vault), machine._trace()
    return held


def _full_resync(machine, trigger: str = "gone", old_wraps: bool = True) -> None:
    machine.server_lies_into_full_resync(_Scripted(device="B"), trigger, old_wraps)


@requires_node
@pytest.mark.parametrize("rotations", [1, 2])
def test_the_lost_rotation_goes_out_again_and_every_device_opens_every_key(machine, rotations):
    before = _lost_rotation(machine, rotations)
    names = {state[1] for state in machine._observe("B").values() if state[0]}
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


def test_a_wrap_its_key_does_not_open_is_reported_on_a_restored_server_too(machine, monkeypatch):
    held = _lost_rotation(machine)
    (version, _opens), = set(held.values())
    _wrap_after_the_resync(machine, monkeypatch, version + 1, kek=b"\7" * 32)
    with pytest.raises(AssertionError, match=rf"v{version + 1} \(was v{version}\) {NOT_OPEN}"):
        _full_resync(machine)


def test_a_lower_wrap_on_a_server_that_only_lies_is_reported(machine, monkeypatch):
    """The old failure, with no restore: the server holds v2 and serves the v1
    it kept. The made-up notice does not excuse it."""
    machine._pull("B")  # v1 goes over the wire
    machine.change_password(_Scripted(device="A"), None)
    machine._pull("B")
    held = _held(machine, "B")
    assert set(held.values()) == {(2, True)} == {(v, True) for v in _served(machine, held).values()}, machine._trace()
    _wrap_after_the_resync(machine, monkeypatch, 1, runs=False)
    with pytest.raises(AssertionError, match=LOWER):
        _full_resync(machine, "check_token")


def test_a_lower_wrap_on_a_restored_server_is_reported(machine, monkeypatch):
    """This device's newer wraps stay and go back to the server (review 7c10379 H1)."""
    machine._pull("B")
    machine.server_backup()
    for _ in range(2):
        machine.change_password(_Scripted(device="B"), None)
    machine.server_restore()
    machine.rotate_identity(_Scripted(device="B"), None)  # not started: its sync sees the server went back
    held = _held(machine, "B")
    assert set(held.values()) == {(3, True)} and set(_served(machine, held).values()) == {1}, machine._trace()
    _wrap_after_the_resync(machine, monkeypatch, 2, runs=False)
    with pytest.raises(AssertionError, match=rf"v2 \(was v3\) {LOWER}"):
        _full_resync(machine)


def test_a_wrap_on_the_server_no_device_opens_fails_the_run(machine):
    held = _held(machine, "B")
    before = copy.deepcopy([o for o in machine.db._storage["vault_objects"] if o["id"] in held])
    machine.change_password(_Scripted(device="B"), None)
    machine._settle(lambda _obj: "server")
    for old in before:  # the server goes back, unseen by anybody
        next(o for o in machine.db._storage["vault_objects"] if o["id"] == old["id"]).update(old)
    with pytest.raises(AssertionError, match="a new device sees a different vault"):
        machine._check_new_device_matches()
