"""R13 deep d26-tl (TeamLogMachine on 86b9f2a): a sign-in while the account
waits for an identity rotation the server lost.

B rotated the only admin's identity and pushed; the server lost its database;
A, which had not learned the rotation, reseeded it on the old identity; the
log B put back retires that key until B's next push. Meanwhile the account's
page and its other desktop are refused (identity_key_retired). Here, against
the real server and the page, what the state machine's narrowed oracle
(_web_sign_in_waits) relies on: the wait ends with B's push, the page then
signs in with the same password and shows everything, its unsent work too;
the refusal says so, and names a way out this account has when B is gone.
And what the oracle still reports.
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as sm
from sezam.vault import revocation
from sezam.vault.pending_states import pending_states
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_common import ServerError, TofuKeyChangeError
from sezam.vault.team_log_fork import follow_server
from sezam.vault.team_log_local import TeamLogMismatch
from tests.node_support import requires_node
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_review10_readmit import _lost_rotated_device
from tests.test_review9_team_identity import _rotate
from tests.test_sync_state_machine import PASSWORD, WEB, TeamLogMachine, _Scripted, loopback_server  # noqa: F401
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)
from tests.web_tab import WebTab

pytestmark = requires_node
QUEUE_NOT_LOADED = "The offline queue of this session is not loaded yet"
LOST = "If that device is lost for good:"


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


def _sign_in(tab: WebTab) -> dict:
    return tab.do("login", username="admin", password=PASSWORD, confirm=True)


def _names(view: dict) -> set[str]:
    return {item["name"] for item in view["nodes"] + view["entries"] if not item["undecryptable"]}


def test_the_page_is_told_what_ends_the_wait_and_signs_in_right_after_it(machine):
    machine.open_web_tab()
    machine.web_create_entry(_Scripted(folder=machine._folders("A")[0]), "before")
    unsent = [e for e in machine.events.values() if e.device == WEB]
    assert len(unsent) == 1 and machine.web_view["dirty"], machine._trace()
    machine.web_idb = machine.web.close()
    _begin_the_wait(machine)

    machine.web = WebTab(machine.url, machine.tmp / "web.log", machine.web_idb)
    refused = _sign_in(machine.web)
    assert "retired by an identity rotation" in refused["error"], refused["error"]
    # What ends the wait, before what to do about a device lost for good.
    assert LOST in refused["error"], refused["error"]
    todo, lost = refused["error"].split(LOST)
    assert "the device where the keys were changed" in todo and "'sezam push'" in todo, refused["error"]
    assert "sezam server reseed" in lost and "allow-key-reset" not in lost, refused["error"]
    assert not refused["view"]["unlocked"] and not refused["view"]["token"]

    machine._push("B")
    signed_in = _sign_in(machine.web)
    assert signed_in["error"] is None and signed_in["view"]["unlocked"], signed_in["error"]
    # The rotation drew a new KEK: what the browser held unsent under the old
    # one is offered back with the password, and goes out.
    if signed_in["view"]["set_aside"]:
        machine.web.do("restore_set_aside", password=PASSWORD, confirm=True)
    retried = machine.web.do("retry", confirm=True)
    assert retried["error"] is None and not retried["view"]["dirty"], retried["error"]
    name = unsent[0].state[1]
    assert name in _names(retried["view"])
    machine._pull("B")
    held = {state[1] for state in machine._observe("B").values() if state[0]}
    assert name in held and held <= _names(retried["view"]), machine._trace()


def test_the_only_admin_without_the_rotated_device_gets_everything_back(machine):
    """The way out the refusal names, start to end: B is gone for good. The
    members' part is what their own refusals name (follow-server, the new
    fingerprint)."""
    _begin_the_wait(machine)
    admin = machine.devices["A"].vault
    tab = machine.web = WebTab(machine.url, machine.tmp / "web.log")
    assert "retired by an identity rotation" in _sign_in(tab)["error"]
    held = {state[1] for state in machine._observe("A").values() if state[0]}
    del machine.devices["B"]
    (user_id, member), = machine.members.items()
    machine._new_client(member.vault).pull()  # the member saw the log B put back

    machine.db = machine.server.reset()  # the operator: a new empty database
    result = reseed_server(admin, machine.url, PASSWORD)
    assert not result["conflicts"], result
    client = machine._new_client(admin)
    client.pull()
    signed_in = _sign_in(tab)
    assert signed_in["error"] is None and held <= _names(signed_in["view"]), signed_in["error"]

    with pytest.raises(TeamLogMismatch):
        rejoin_server(member.vault, machine.url, PASSWORD)
    top = machine._folders("A")[0]
    revocation.grant_member(admin, client, user_id, top, "write", confirm_fingerprint=lambda _fp: True)
    with pytest.raises(TeamLogMismatch, match="follow-server"):
        rejoin_server(member.vault, machine.url, PASSWORD)
    follow_server(machine._new_client(member.vault), admin.keypair.fingerprint)
    assert not rejoin_server(member.vault, machine.url, PASSWORD)["conflicts"]
    member_client = machine._new_client(member.vault)
    with pytest.raises(TofuKeyChangeError) as changed:
        member_client._get_signing_pk(admin.db.get_meta("user_id"))
    member_client.confirm_tofu_key_change(changed.value, admin.keypair.fingerprint)
    member_client.pull()
    # As after any grant of the folder (F2's own entry is under its own key).
    assert {state[1] for state in machine._member_snap(member).values()} == {"F2", "E3", "E4"}, (
        pending_states(member.vault))
    member.vault.create_entry(top, "by-the-member", [{"key": "password", "value": "x"}])
    assert not machine._new_client(member.vault).push()["conflicts"]
    machine._new_client(admin).pull()
    assert "by-the-member" in _names(tab.do("refresh", confirm=True)["view"])
    # The old keys are the account's again; the user rotates once more.
    assert not _rotate(admin, machine._new_client(admin), machine.url).push()["conflicts"]
    signed_in = _sign_in(tab)
    assert signed_in["error"] is None and "by-the-member" in _names(signed_in["view"]), signed_in["error"]


def test_a_member_is_told_of_the_admins_key_reset(team, server, tmp_path):  # noqa: F811
    """For a member the way out is the admin's (test_review10_readmit runs it
    start to end); nobody empties a server for one."""
    url, _ = server
    _, laptop, *_ = _lost_rotated_device(team, url, tmp_path)
    with pytest.raises(ServerError) as refused:
        _client(laptop, url).pull()
    assert LOST in str(refused.value), refused.value
    todo, lost = str(refused.value).split(LOST)
    assert "'sezam push'" in todo
    assert "allow-key-reset" in lost and "team-log readmit" in lost and "server reseed" not in lost, lost


def test_the_settle_is_not_quiet_while_the_page_waits_to_sign_in(machine, monkeypatch):
    _begin_the_wait(machine)
    machine.open_web_tab()
    monkeypatch.setattr(machine, "_web_settle", lambda: None)  # nobody signs in again
    with pytest.raises(AssertionError, match="sync did not settle.*'session ended': True"):
        machine._settle(lambda _obj: "server")


def test_a_refused_sign_in_without_a_device_that_ends_it_fails_the_oracle(machine, monkeypatch):
    _begin_the_wait(machine)
    with monkeypatch.context() as patch:
        patch.setattr(machine, "_rotation_the_log_waits_for", lambda skip=None: None)
        with pytest.raises(AssertionError, match="W: cannot sign in with the account password.*retired"):
            machine.open_web_tab()
    # The page never had a session: the settle signs it in, and reports no
    # Retry of a queue nothing loaded as a second failure.
    machine._settle(lambda _obj: "server")
    assert not [line for line in machine.log if QUEUE_NOT_LOADED in line], machine._trace()
    assert machine.web_view["unlocked"] and not machine.web_ended


@pytest.mark.parametrize(("change", "reported"), [
    ({"error": "error.wrong_password"}, "W: cannot sign in with the account password"),
    ({"view": {"unlocked": True}}, "W: a refused sign-in left a session"),
    ({"view": {"token": "left"}}, "W: a refused sign-in left a session"),
])
def test_only_the_refusal_itself_is_excused_during_the_wait(machine, monkeypatch, change, reported):
    """B holds the rotation, but the sign-in fails for another reason, or the
    refused page keeps a session: no wait."""
    _begin_the_wait(machine)
    real = WebTab.do

    def changed(tab, action, **step):
        result = real(tab, action, **step)
        if action != "login":
            return result
        assert "retired by an identity rotation" in result["error"], result["error"]
        return {**result, **change, "view": {**result["view"], **change.get("view", {})}}

    monkeypatch.setattr(WebTab, "do", changed)
    with pytest.raises(AssertionError, match=reported):
        machine.open_web_tab()


def test_a_page_still_refused_after_the_rotation_landed_fails_the_settle(machine, monkeypatch):
    _begin_the_wait(machine)
    machine.open_web_tab()
    assert machine.web_ended and not machine.web_view["unlocked"], machine._trace()
    refusal, real = machine.log[-2], WebTab.do
    assert "retired by an identity rotation" in refusal, machine._trace()

    def still_refused(tab, action, **step):
        result = real(tab, "refresh" if action == "login" else action, **step)
        return {**result, "error": refusal.split(" -> ", 1)[1]} if action == "login" else result

    monkeypatch.setattr(WebTab, "do", still_refused)
    with pytest.raises(AssertionError, match="W: cannot sign in with the account password"):
        machine._settle(lambda _obj: "server")


def test_a_signed_in_page_that_cannot_load_its_queue_is_reported(machine, monkeypatch):
    """The second error of d26-tl alone: only a page without a session is
    excused. One that is signed in and holds unsent work is not."""
    machine.open_web_tab()
    machine.web_create_entry(_Scripted(folder=machine._folders("A")[0]), "before")
    assert machine.web_view["dirty"] and not machine.web_ended, machine._trace()
    real = WebTab.do

    def queue_not_loaded(tab, action, **step):
        result = real(tab, "refresh" if action == "retry" else action, **step)
        return {**result, "error": QUEUE_NOT_LOADED} if action == "retry" else result

    monkeypatch.setattr(WebTab, "do", queue_not_loaded)
    with pytest.raises(AssertionError, match=f"W: retry failed: {QUEUE_NOT_LOADED}"):
        machine._settle(lambda _obj: "server")
