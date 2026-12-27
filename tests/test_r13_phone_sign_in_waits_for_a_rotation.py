"""R13 i19 (TeamLogMachine with SEZAM_SM_PHONE=1, seed 170002): a new phone
signs in while the server waits to get an identity rotation again.

B rotated the only admin's identity and pushed; the server lost its database;
A, which had not learned the rotation, reseeded it on the old identity; the
log B put back retires that key until B's next push. The page and the
account's other desktop are refused meanwhile (test_r13_sign_in_waits_for_a_
rotation.py), and so is a new phone. Here, against the real server and the
unmodified phone, what the state machine's narrowed oracle
(_phone_sign_in_waits_for_a_rotation) relies on: the user is told which device
to sync, the refused phone keeps nothing that refuses it later, and both ways
out the refusal names work on that very phone. And what the oracle still
reports.
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as sm
from sezam.vault.reseed import reseed_server
from tests.phone_device import PhoneDevice
from tests.test_sync_state_machine import TeamLogMachine, _phone_or_skip, _Scripted, loopback_server  # noqa: F401

LOST = "If that device is lost for good:"
REFUSAL = (
    "connect: ConnectOutcome.error Pripojenie k uctu zlyhalo, telefon zostal bez zmeny: This key was retired by an "
    "identity rotation the server has yet to get again. Open Sezam on the device where the keys were changed and "
    "sync it ('sezam push'), then try again here. If that device is lost for good: ...")


class _Phone:
    """Stands in for the phone: always this answer."""

    def __init__(self, error: str = REFUSAL, **view):
        self.answer = {"error": error, "view": {"unlocked": False, "open": False, "session": False, **view}}

    def do(self, _action, **_step) -> dict:
        return self.answer

    def close(self) -> None:
        pass


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(sm, "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    run = TeamLogMachine()
    yield run
    run.devices.clear()  # every test settles by itself
    run.teardown()


def _begin_the_wait(machine) -> None:
    machine.rotate_identity(_Scripted(device="B"), None)
    machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
    assert machine._rotation_the_log_waits_for() == "B", machine._trace()


def _refused(phone: PhoneDevice, password: str) -> str:
    answer = phone.do("connect", username="admin", password=password)
    error, view = answer["error"], answer["view"]
    assert error and "retired by an identity rotation" in error, error
    assert not (view["unlocked"] or view["open"] or view["session"]), view
    # What ends the wait, before what to do about a device lost for good.
    todo, lost = error.split(LOST)
    assert "the device where the keys were changed" in todo and "'sezam push'" in todo, error
    assert "try again here" in todo and "sezam server reseed" in lost, error
    return error


def _signed_in(machine, phone: PhoneDevice, password: str, desktop: str) -> None:
    """The phone shows what the desktop holds, and what it writes arrives."""
    answer = phone.do("connect", username="admin", password=password)
    assert answer["error"] is None and answer["view"]["session"], answer["error"]
    held = {state[1] for state in machine._observe(desktop).values() if state[0]}
    shown = {item["name"] for item in answer["view"]["nodes"] + answer["view"]["entries"]}
    assert held and held <= shown, (held, shown)
    folder = next(iter(machine._folders(desktop)))
    assert phone.do("create_entry", parent=folder, name="by-phone", value="p")["error"] is None
    sent = phone.do("sync", keep="server")
    assert sent["error"] is None and not sent["view"]["dirty"], sent["error"]
    machine.devices[desktop].client.pull()
    assert "by-phone" in {state[1] for state in sm.snapshot(machine.devices[desktop].vault).values() if state[0]}


@pytest.mark.parametrize("pinned", [False, True])
def test_the_phone_is_told_what_ends_the_wait_and_signs_in_right_after_it(machine, pinned):
    """``pinned``: the account keys name the team log (a password change puts
    it there), so the refused sign-in had taken a pin from them."""
    _phone_or_skip()
    if pinned:
        machine.change_password(_Scripted(device="A"), None)
        machine._settle(lambda _obj: "server")
    password = machine._account_password()
    _begin_the_wait(machine)
    phone = PhoneDevice(machine.url, machine.tmp / "phone")
    try:
        for _ in range(2):
            _refused(phone, password)
        machine._push("B")  # 'sezam push' on the device the refusal names
        _signed_in(machine, phone, password, "B")
    finally:
        phone.close()


def test_the_phone_signs_in_after_the_rotated_device_was_lost_for_good(machine):
    """The other way out the refusal names, start to end on the refused phone:
    B is gone, the operator starts a new empty database, A reseeds it. (The
    members' part: test_r13_sign_in_waits_for_a_rotation.py.)"""
    _phone_or_skip()
    password = machine._account_password()
    _begin_the_wait(machine)
    phone = PhoneDevice(machine.url, machine.tmp / "phone")
    try:
        _refused(phone, password)
        del machine.devices["B"]
        machine.db = machine.server.reset()
        result = reseed_server(machine.devices["A"].vault, machine.url, password)
        assert not result["conflicts"], result
        _signed_in(machine, phone, password, "A")
    finally:
        phone.close()


# ── what the state machine's oracle still reports ──


def test_the_wait_is_judged_at_each_sign_in(machine):
    _begin_the_wait(machine)
    machine.phone = _Phone()
    assert not machine._phone_sign_in() and machine.phone_waits and not machine._phone_quiet()
    machine.phone_create_folder(_Scripted(parent="ROOT"))  # tries again, writes nothing
    assert machine.phone_waits and not machine.phone_signed_in_once
    # B's rotation is there: a phone still refused is locked out.
    machine._push("B")
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine.phone_sync("server")


def test_a_refusal_no_desktop_ends_is_reported(machine, monkeypatch):
    _begin_the_wait(machine)
    monkeypatch.setattr(machine, "_rotation_the_log_waits_for", lambda skip=None: None)
    machine.phone = _Phone()
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


def test_a_refusal_while_the_servers_log_retired_nothing_is_reported(machine):
    """B holds a rotation it has not sent; the server's log still names the
    account's key, so the server has no reason to refuse it."""
    machine.rotate_identity(_Scripted(device="B"), "before")
    assert machine._rotation_the_log_waits_for() == "B", machine._trace()
    machine.phone = _Phone()
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


@pytest.mark.parametrize("error", [
    "connect: ConnectOutcome.wrongPassword Nespravne heslo.",
    "connect: ConnectOutcome.error SyncException(auth, 403): Scoped JWT (key_retired) not allowed on this endpoint",
])
def test_another_failure_during_the_wait_is_reported(machine, error):
    _begin_the_wait(machine)
    machine.phone = _Phone(error)
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


def test_a_phone_that_holds_the_vault_does_not_wait(machine):
    """It opens what it holds and says at the sync what it waits for."""
    _begin_the_wait(machine)
    machine.phone, machine.phone_signed_in_once = _Phone(), True
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


@pytest.mark.parametrize("left", [{"unlocked": True}, {"open": True}, {"session": True}])
def test_a_refused_sign_in_that_leaves_something_is_reported(machine, left):
    _begin_the_wait(machine)
    machine.phone = _Phone(**left)
    with pytest.raises(AssertionError, match="left a session or an open vault"):
        machine._phone_sign_in()


@pytest.mark.parametrize("cut", [" Open Sezam", ", then try again"])
def test_a_user_not_told_what_to_wait_for_is_reported(machine, cut):
    _begin_the_wait(machine)
    machine.phone = _Phone(REFUSAL.split(cut)[0])
    with pytest.raises(AssertionError, match="does not say what to wait for"):
        machine._phone_sign_in()
