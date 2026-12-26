"""R13 i17 (TeamLogMachine with SEZAM_SM_PHONE=1): a new phone signs in while
the server has lost its team log.

The account keys name the log (every invited member's do, and the admin's
since a password change), so the phone refuses to join until the server serves
it, and an admin's desktop puts it back with its next pull. Here, against the
real server, the unmodified phone, desktop and page: what the user is told,
that the sign-in works once the log is back, and that it works when the log is
lost for good and the team founded a new one, also on a phone that tried
before. And what the state machine's narrowed oracle (_phone_sign_in_waits)
still reports.
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as sm
from sezam import cli
from sezam.vault.team_log_forget import forget_team_log_pin
from sezam.vault.team_log_local import publishable_anchor
from sezam.vault.team_migration import found_team_log
from tests.node_support import requires_node
from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    NEW_PASSWORD, PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_sync_state_machine import TeamLogMachine, _phone_or_skip, _Scripted, loopback_server  # noqa: F401
from tests.web_tab import WebTab

pytestmark = requires_node
NEWEST_PASSWORD = "Third-Master-Pw-2026!"
WAIT = 'spusti "sezam pull"'
OLD_TEXT = (
    "connect: ConnectOutcome.error Pripojenie k uctu zlyhalo, telefon zostal bez zmeny: SyncIntegrityException: "
    "TEAM LOG MISMATCH: the server's team log does not match the independently confirmed genesis. RISK: ... "
    'Settings → "Zabudnúť pripnutý tímový denník" leaves it on this phone')
NEW_TEXT = (
    "connect: ConnectOutcome.error Pripojenie k uctu zlyhalo, telefon zostal bez zmeny: server teraz neposkytuje "
    "timovy dennik, ktory menuju kluce tvojho uctu (does not match the independently confirmed genesis). Pockaj, kym "
    'ho tam admin vrati: staci, ak na svojom desktope spusti "sezam pull". Potom sa prihlas znova.')


def _lose_the_log(db) -> None:
    from server.app import team_log

    db._storage["team_log"] = []
    db._storage["vault_team_log_copy"] = []  # else the server repairs itself
    team_log.forget_cache()


def _publish(vault, url: str, old: str, new: str) -> str:
    """'sezam team-log publish-anchor': the trusted genesis goes into the
    account keys together with a new password."""
    anchor = publishable_anchor(vault.db, vault.db.get_meta("user_id"), vault.keypair)
    proof = vault.change_password(old, new)
    proof[:] = bytes(len(proof))
    vault.unlock(new)
    assert not _client(vault, url).push()["conflicts"]
    return anchor


@pytest.fixture
def desk(server, tmp_path):  # noqa: F811
    _phone_or_skip()
    url, _ = server
    vault = _vault(tmp_path / "desk", "admin")
    vault.create_entry(vault.create_node("Ops"), "E1", [{"key": "password", "value": "s", "sensitive": True}])
    cli._server_connect_flow(url, vault, PASSWORD)
    _logged_member(url, tmp_path, vault, "bob")
    genesis = _publish(vault, url, PASSWORD, NEW_PASSWORD)
    assert genesis and _client(vault, url).team_state().genesis_hash == genesis
    yield vault
    vault.lock()


def _sign_in(phone: PhoneDevice, password: str) -> dict:
    return phone.do("connect", username="admin", password=password)


def _refused_with_the_wait_named(answer: dict) -> None:
    error, view = answer["error"], answer["view"]
    assert error and WAIT in error and "Zabudnúť" not in error, error
    assert not (view["unlocked"] or view["open"] or view["session"]), view


def _signed_in(phone: PhoneDevice, password: str) -> None:
    answer = _sign_in(phone, password)
    assert answer["error"] is None and answer["view"]["session"], answer["error"]
    assert {e["name"]: e["value"] for e in answer["view"]["entries"]} == {"E1": "s"}, answer["view"]
    (folder,) = [n["id"] for n in answer["view"]["nodes"] if n["name"] == "Ops"]
    assert phone.do("create_entry", parent=folder, name="by-phone", value="p")["error"] is None
    sent = phone.do("sync", keep="server")
    assert sent["error"] is None and not sent["view"]["dirty"], sent["error"]


def _lost_for_good(monkeypatch, vault, url: str, genesis: str) -> str:
    """No device puts the log back (another server, say); the admin leaves it
    on the desktop and founds a new one."""
    from server.app import team_log as server_log

    async def refuse(cur, records, user_id, **_):
        raise server_log.ApiError(400, server_log.TEAM_LOG_REFUSED, {"message": "no"})

    monkeypatch.setattr(server_log, "restore", refuse)
    client = _client(vault, url)
    forget_team_log_pin(vault, genesis, client)
    found_team_log(vault, client, confirm_fingerprint=lambda _user, _fp: True)
    new = client.team_state().genesis_hash
    assert new != genesis
    return new


def test_the_phone_is_told_what_to_wait_for_and_signs_in_once_the_log_is_back(server, desk, tmp_path):  # noqa: F811
    url, db = server
    _lose_the_log(db)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        for _ in range(2):
            _refused_with_the_wait_named(_sign_in(phone, NEW_PASSWORD))
        assert not db._storage["team_log"]
        _client(desk, url).pull()  # 'sezam pull' on the admin's desktop
        assert db._storage["team_log"]
        _signed_in(phone, NEW_PASSWORD)
        _client(desk, url).pull()
        (ops,) = [n["id"] for n in desk.list_nodes() if n["name"] == "Ops"]
        assert {e["name"] for e in desk.list_entries(ops)} == {"E1", "by-phone"}
    finally:
        phone.close()


@pytest.mark.parametrize("other", ["desktop", "page"])
def test_a_phone_that_tried_signs_in_after_the_team_founded_a_new_log(
    server, desk, tmp_path, monkeypatch, other,  # noqa: F811
):
    """The way out the refusal names for a log lost for good, from the
    account's other device: the desktop's publish-anchor, or the page's Team
    trust (forget, confirm the founder, publish). The phone had taken the old
    log's pin with its first try and kept it: with the right password it then
    read "Nespravne heslo", on no screen of its own to be ended."""
    url, db = server
    genesis = _client(desk, url).team_state().genesis_hash
    tab = WebTab(url, tmp_path / "web.log")
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True)["error"] is None
        _lose_the_log(db)
        _refused_with_the_wait_named(_sign_in(phone, NEW_PASSWORD))
        new = _lost_for_good(monkeypatch, desk, url, genesis)
        _refused_with_the_wait_named(_sign_in(phone, NEW_PASSWORD))  # its keys still name the old log
        if other == "desktop":
            assert _publish(desk, url, NEW_PASSWORD, NEWEST_PASSWORD) == new
        else:
            tab.do("refresh", confirm=True)
            tab.do("founder", open=True)
            left = tab.do("forget_pin", typed=genesis, password=NEW_PASSWORD, confirm=True)
            assert not left["error"], left["error"]
            told = tab.do("founder", open=True, fingerprint=desk.keypair.fingerprint,
                          password=NEW_PASSWORD, new_password=NEWEST_PASSWORD)
            assert not told["error"], told["error"]
        _signed_in(phone, NEWEST_PASSWORD)
    finally:
        phone.close()
        tab.kill()


def test_a_sign_in_that_ends_without_the_account_leaves_the_trust_as_it_was(server, desk, tmp_path):  # noqa: F811
    from tests.test_cross_client_password_change import _phone

    url, db = server
    _lose_the_log(db)
    (bob,) = [u["id"] for u in db._storage["users"] if u["username"] == "bob"]
    _phone(url, tmp_path, {
        "username": "admin", "user_id": desk.db.get_meta("user_id"), "password": NEW_PASSWORD,
        "genesis": _client(desk, url).team_state().genesis_hash,
        "other": "bob", "other_id": bob, "other_password": PASSWORD,
    }, {"log_back": lambda: _client(desk, url).pull()}, "test/r13_phone_first_sign_in_lost_log_test.dart")


# ── what the state machine's oracle still reports ──


class _Phone:
    """Stands in for the phone: always this answer."""

    def __init__(self, error: str | None = NEW_TEXT, **view):
        self.answer = {"error": error, "view": {
            "unlocked": False, "open": False, "session": False, **view}}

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
    if isinstance(run.phone, _Phone):
        run.phone = None
        run.devices.clear()  # what a stand-in shows is not settled
    run.teardown()


def test_the_wait_is_judged_at_each_sign_in(machine):
    machine.operator_loses_the_log()
    machine.phone = _Phone()
    assert not machine._phone_sign_in() and machine.phone_waits and not machine._phone_quiet()
    machine.phone_create_folder(_Scripted(parent="ROOT"))  # tries again, writes nothing
    machine.phone_sync("server")
    assert machine.phone_waits and not machine.phone_signed_in_once
    machine._pull("A")
    assert machine._server_log(), machine._trace()
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine.phone_sync("server")


def test_a_wait_no_desktop_can_end_is_reported(machine):
    machine.operator_loses_the_log()
    for device in machine.devices.values():
        device.vault.db.execute("DELETE FROM team_log")
    machine.phone = _Phone()
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


def test_another_failure_while_the_log_is_lost_is_reported(machine):
    machine.operator_loses_the_log()
    machine.phone = _Phone("connect: ConnectOutcome.wrongPassword Nespravne heslo.")
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


def test_a_phone_that_holds_the_vault_does_not_wait(machine):
    machine.operator_loses_the_log()
    machine.phone, machine.phone_signed_in_once = _Phone(), True
    with pytest.raises(AssertionError, match="P: sign in .* failed"):
        machine._phone_sign_in()


@pytest.mark.parametrize("left", [{"unlocked": True}, {"open": True}, {"session": True}])
def test_a_refused_sign_in_that_leaves_something_is_reported(machine, left):
    machine.operator_loses_the_log()
    machine.phone = _Phone(**left)
    with pytest.raises(AssertionError, match="left a session or an open vault"):
        machine._phone_sign_in()


@pytest.mark.parametrize("text", [
    OLD_TEXT, NEW_TEXT + ' Settings → "Zabudnúť pripnutý tímový denník"', NEW_TEXT.split(" Pockaj")[0],
])
def test_a_user_not_told_what_to_wait_for_is_reported(machine, text):
    machine.operator_loses_the_log()
    machine.phone = _Phone(text)
    with pytest.raises(AssertionError, match="does not say what to wait for"):
        machine._phone_sign_in()
