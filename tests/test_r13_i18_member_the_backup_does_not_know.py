"""I18 (TeamLogMachine, seed 140002): a grant waits for a member whose account
the backup does not have.

A member joins and a folder is shared with her after the last backup; the
whole server is restored from it. The admin's full resync sends the folder's
key and items again, and her envelope waits: the server has no account for her
('envelopes_wait_for_rejoin'). The state machine's settle never ran her
'sezam server rejoin', the way out the wait names, and ended with "sync did
not settle".

The wait is right. Against the real server: everything else goes out
meanwhile, the admin is told whom the grant waits for and both ways out, and
each of them ends it - her rejoin from the desktop or the phone, or, for a
member with only the page (the server held her keys) and one who never comes
back, her removal and a new invitation. The notice said the server "lost its
database and was reseeded" and named the desktop's command alone. Then the
settle's own step: what it does, and what it still reports.
"""

from __future__ import annotations

import copy
import dataclasses
import sys
from types import SimpleNamespace

import pytest
from nacl.exceptions import CryptoError

import tests.test_sync_state_machine as sm
from sezam import teamlog
from sezam.vault import outbox, pending_states, revocation
from sezam.vault.crud import Vault
from sezam.vault.reseed import ReseedError, rejoin_server
from sezam.vault.sync_common import AccountLostOnServer, TofuKeyChangeError
from tests.node_support import requires_node
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_phone_member_shared_folder import _register
from tests.test_r13_restore_requeued_rekey import _grant, _key, _on_server, _pw, _reads, _resync, _restored, _team
from tests.test_review9_team_identity import _rotate
from tests.test_sync_state_machine import TeamLogMachine, _Scripted, loopback_server  # noqa: F401
from tests.web_tab import WebTab

WAIT = "envelopes_wait_for_rejoin"


def _waits(vault):
    return next((s for s in pending_states.pending_states(vault) if s.key == WAIT), None)


def _levels(team, name, key) -> list[str]:
    return [o["access_level"] for o in team.db._storage["vault_objects"]
            if o["object_type"] == "envelope" and o["parent_ref"] == key and not o["is_deleted"]
            and o["target_user_id"] == team.ids[name]]


def _reopened(path) -> Vault:
    vault = Vault(path)
    vault.unlock(PASSWORD)
    return vault


@pytest.fixture
def forgotten(server, tmp_path, monkeypatch):  # noqa: F811
    """``forgotten(client)``: Mia registers on ``client`` after the backup and
    folder G (item g, by the admin) is shared with her and Dave; the server is
    restored and both of the admin's desktops and Dave do the full resync."""
    team = _team(server, tmp_path, monkeypatch)
    closing = []

    def make(client):
        backup = copy.deepcopy(team.db._storage)
        team.ids["mia"], password, phone = _register(
            client, team.url, team.db, tmp_path, team.laptop, monkeypatch, name="mia")
        if phone is not None:
            closing.append(phone.close)
        laptop = _client(team.laptop, team.url)
        folder = team.laptop.create_node("G")
        item = team.laptop.create_entry(folder, "g", _pw("in G"))
        laptop.push()
        _grant(team, team.laptop, "mia", folder)
        _grant(team, team.laptop, "dave", folder)
        for vault in (team.laptop, team.second, team.vaults["dave"]):
            _sync(vault, team.url)
        story = SimpleNamespace(team=team, folder=folder, g=item, password=password, phone=phone)

        def restore():
            _restored(team, backup)
            for vault in (team.laptop, team.second, team.vaults["dave"]):
                _client(vault, team.url).pull()  # says that the server went back
                _resync(team, vault)
                _sync(vault, team.url)
        story.restore = restore
        return story
    yield make
    for close in closing:
        close()


def _wait_is_told(story) -> None:
    team = story.team
    state = _waits(team.laptop)
    assert state is not None and team.ids["mia"] in state.summary, state
    assert "restored from a backup" in state.summary and "'sezam server rejoin'" in state.resolve
    assert "phone" in state.resolve and "'sezam revoke-user USER_ID'" in state.drop
    assert "web page" in state.drop and "invite" in state.drop


def _everything_else_goes_out(story) -> tuple[str, str, str]:
    """New work in the very folder whose grant waits, by both desktops and by
    Dave, and an edit; nothing but the grant stays on any device."""
    team, folder = story.team, story.folder
    team.laptop.update_entry(story.g, fields=_pw("in G, later"))
    made = tuple(vault.create_entry(folder, name, _pw(name)) for vault, name in (
        (team.laptop, "of the laptop"), (team.second, "of the second"), (team.vaults["dave"], "of Dave")))
    for _ in range(2):
        for vault in (team.laptop, team.second, team.vaults["dave"]):
            _sync(vault, team.url)
    assert all(_on_server(team, i) for i in (folder, story.g, *made))
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        assert not outbox.items(vault.db, outbox.WRITE)
        assert [_reads(vault, i) for i in (story.g, *made)] == [
            "in G, later", "of the laptop", "of the second", "of Dave"]
        assert "unpushed" not in {s.key for s in pending_states.pending_states(vault)}
    assert not _levels(team, "mia", _key(team, folder))
    return made


@pytest.mark.parametrize("meanwhile", ["ordinary work", "a removal", "an identity rotation"])
def test_her_desktop_rejoins_and_the_grant_arrives(forgotten, tmp_path, meanwhile):  # noqa: F811
    story = forgotten("desktop")
    team, folder = story.team, story.folder
    mia = _reopened(tmp_path / "mia")
    _sync(mia, team.url)
    assert _reads(mia, story.g) == "in G"
    story.restore()
    _wait_is_told(story)
    made = _everything_else_goes_out(story)
    first_key = _key(team, folder)
    if meanwhile == "a removal":
        revocation.revoke_member(team.laptop, _client(team.laptop, team.url), team.ids["dave"])
        assert _key(team, folder) != first_key
    elif meanwhile == "an identity rotation":
        _rotate(team.laptop, _client(team.laptop, team.url), team.url).push()
        assert not pending_states.key_change_journal(team.laptop.db)
    _wait_is_told(story)
    with pytest.raises(AccountLostOnServer, match="sezam server rejoin"):
        _client(mia, team.url).pull()

    assert rejoin_server(mia, team.url, PASSWORD)["conflicts"] == []
    _sync(team.laptop, team.url)
    assert _waits(team.laptop) is None and not outbox.items(team.laptop.db, outbox.ENVELOPE)
    if meanwhile == "an identity rotation":
        client = _client(mia, team.url)
        with pytest.raises(TofuKeyChangeError) as changed:
            client._get_signing_pk(team.laptop.db.get_meta("user_id"))
        client.confirm_tofu_key_change(changed.value, team.laptop.keypair.fingerprint)
    _sync(mia, team.url)
    assert _levels(team, "mia", _key(team, folder)) == ["write"]
    assert [_reads(mia, i) for i in (story.g, *made)] == [
        "in G, later", "of the laptop", "of the second", "of Dave"]
    hers = mia.create_entry(folder, "of Mia", _pw("of Mia"))
    _sync(mia, team.url)
    if meanwhile != "an identity rotation":
        _sync(team.second, team.url)
        assert _reads(team.second, hers) == "of Mia"
    _sync(team.laptop, team.url)
    assert _reads(team.laptop, hers) == "of Mia"


def test_a_member_with_only_the_phone_rejoins_there(forgotten):
    story = forgotten("phone")
    team, phone = story.team, story.phone

    def step(action, **args) -> dict:
        result = phone.do(action, **args)
        assert result["error"] is None, result
        return {e["name"]: e["value"] for e in result["view"]["entries"]}
    assert step("sync")["g"] == "in G"
    story.restore()
    _wait_is_told(story)
    _everything_else_goes_out(story)
    lost = phone.do("sync")["error"]
    assert "AccountLostOnServer" in lost or "restored from a backup older than the account" in lost, lost

    step("rejoin", password=PASSWORD)
    _sync(team.laptop, team.url)
    assert _waits(team.laptop) is None
    shown = step("sync")
    assert {"g": "in G, later", "of Dave": "of Dave"}.items() <= shown.items()
    made = phone.do("create_entry", parent=story.folder, name="of Mia", value="of Mia")
    assert made["error"] is None and step("sync")
    _sync(team.laptop, team.url)
    assert "of Mia" in {_reads(team.laptop, e["id"]) for e in made["view"]["entries"] if e["name"] == "of Mia"}


@requires_node
@pytest.mark.parametrize("remover", ["the laptop that waits", "the second desktop", "the page"])
def test_a_member_with_only_the_page_is_removed_and_invited_again(
    forgotten, tmp_path, monkeypatch, remover,  # noqa: F811
):
    """The server held her sealed keys: nothing of her account is left. Her
    removal ends the wait, and a new invitation gives her the folder. The same
    removal is the way out for a member who never comes back."""
    story = forgotten("page")
    team, folder = story.team, story.folder
    tab = WebTab(team.url, tmp_path / "before.log")
    assert tab.do("login", username="mia", password=story.password, confirm=True)["error"] is None
    story.restore()
    assert tab.do("refresh", confirm=True)["error"] == "error.session_ended"
    assert tab.do("login", username="mia", password=story.password, confirm=True)["error"] == "error.wrong_password"
    tab.kill()
    _wait_is_told(story)
    made = _everything_else_goes_out(story)
    gone, first_key = team.ids["mia"], _key(team, folder)

    if remover == "the page":
        admin = WebTab(team.url, tmp_path / "admin.log")
        assert admin.do("login", username="admin", password=PASSWORD, confirm=True)["error"] is None
        removed = admin.do("revoke", user_id=gone, confirm=True)
        assert removed["error"] is None and not [a for a in removed["alerts"] if a.startswith("admin.")], removed
        admin.kill()
    else:
        vault = team.laptop if remover.startswith("the laptop") else team.second
        revocation.revoke_member(vault, _client(vault, team.url), gone)
    for _ in range(2):
        for vault in (team.laptop, team.second, team.vaults["dave"]):
            _sync(vault, team.url)
    assert _waits(team.laptop) is None and not outbox.items(team.laptop.db, outbox.ENVELOPE)
    state = _state(team.db)
    assert not state.members[gone].active and teamlog.may_seal(state, folder) and _key(team, folder) != first_key

    (tmp_path / "again").mkdir()
    team.ids["mia"], password, _ = _register(
        "page", team.url, team.db, tmp_path / "again", team.laptop, monkeypatch, name="mia")
    assert team.ids["mia"] != gone
    _grant(team, team.laptop, "mia", folder)
    tab = WebTab(team.url, tmp_path / "after.log")
    shown = tab.do("login", username="mia", password=password, confirm=True)
    names = {e["name"]: e["password"] for e in shown["view"]["entries"]}
    assert {"g": "in G, later", "of Dave": "of Dave"}.items() <= names.items(), shown["error"]
    tab.kill()
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        assert [_reads(vault, i) for i in (story.g, *made)] == [
            "in G, later", "of the laptop", "of the second", "of Dave"]


def test_her_old_desktop_does_not_come_back_after_the_removal(forgotten, tmp_path):
    story = forgotten("desktop")
    mia = _reopened(tmp_path / "mia")
    _sync(mia, story.team.url)
    story.restore()
    revocation.revoke_member(story.team.laptop, _client(story.team.laptop, story.team.url), story.team.ids["mia"])
    with pytest.raises(ReseedError):
        rejoin_server(mia, story.team.url, PASSWORD)


# The settle's own step (_bring_back_who_a_device_waits_for).


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    """A shares a new folder with m, who joined after the backup; the restore."""
    events = []
    monkeypatch.setattr(sm, "coverage_event", events.append)
    TeamLogMachine.server = loopback_server
    run = TeamLogMachine()
    run.server_backup()
    run.create_folder(_Scripted(device="A", parent="ROOT"))
    run.folder = next(f for f in run._folders("A") if run._folders("B").count(f) == 0)
    run._invite_member("A")
    run.member = next(reversed(run.members))
    run._grant("A", run.member, run.folder, "read")
    run.server_restore()
    run.events_seen = events
    yield run
    run.devices.clear()  # every test settles by itself
    run.teardown()


def _settle(machine) -> None:
    machine.track_member_keys()  # an invariant: after every step of a real run
    machine._settle(lambda _obj: "server")


def test_the_settle_walks_the_rejoin_and_the_member_has_the_folder(machine):
    assert machine._member_status(machine.member) is None
    checks, check, before = [], machine._check_who_was_brought_back, len(machine.log)
    machine._check_who_was_brought_back = lambda: (checks.append(dict(machine.brought_back)), check())
    _settle(machine)
    key = teamlog.current_key(teamlog.replay(machine._server_log()), machine.folder)
    assert machine.brought_back == {machine.member: {key}} and checks == [machine.brought_back]
    # The waiting envelope itself went out: nobody shared the folder again.
    assert not [line for line in machine.log[before:] if ": grant " in line], machine._trace()
    assert "the settle brings back a member whose account a restore took" in machine.events_seen
    assert machine._member_status(machine.member) == "active"
    assert machine.members[machine.member].vault.dek_mgr.unlock_dek(key)
    assert not [d for d in machine.devices.values() if _waits(d.vault)]


def test_a_folder_shared_before_that_did_not_wait_is_shared_again(machine):
    """Step 4 of the recovery, once her account is back: a grant of a folder
    the backup has is not queued, the admin makes it again."""
    old = next(f for f in machine._folders("B") if machine.devices["B"].vault.db.fetchone(
        "SELECT 1 FROM nodes n JOIN deks d ON d.id = n.dek_id AND d.node_id = n.id WHERE n.id = ?", (f,)))
    machine.granted[machine.member].add(old)
    dek = machine.devices["B"].vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (old,))["dek_id"]
    machine.envelopes_lost_by_restore = machine.envelopes_lost_by_restore | {(machine.member, dek)}
    _settle(machine)
    assert machine.members[machine.member].vault.dek_mgr.unlock_dek(dek)


@pytest.mark.parametrize("missing", ["she never comes back", "no restore took the account", "the log gives her no key"])
def test_any_other_wait_still_does_not_settle(machine, monkeypatch, missing):
    if missing == "she never comes back":
        monkeypatch.setattr(machine, "_rejoin", lambda _user_id: None)
    elif missing == "no restore took the account":
        machine.accounts_lost_by_restore.clear()
    else:
        may = teamlog.may_hold_key
        here = sm.__file__

        def gives(state, user_id, dek_id):
            asked_by_the_oracle = sys._getframe(1).f_code.co_filename == here
            return False if asked_by_the_oracle and user_id == machine.member else may(state, user_id, dek_id)
        monkeypatch.setattr(teamlog, "may_hold_key", gives)
    with pytest.raises(AssertionError, match=f"sync did not settle.*{WAIT}"):
        _settle(machine)


def test_a_wait_for_an_account_the_server_has_is_not_walked(machine, monkeypatch):
    _settle(machine)
    machine.brought_back = {}
    monkeypatch.setattr(pending_states, "envelopes_waiting_for_rejoin", lambda db: {
        r["id"]: machine.member for r in db.fetchall(
            "SELECT id FROM access_envelopes WHERE user_id = ?", (machine.member,))})
    monkeypatch.setattr(machine, "_rejoin", lambda _user_id: pytest.fail("she has an account"))
    machine._bring_back_who_a_device_waits_for("A")
    assert not machine.brought_back


def test_a_server_without_its_log_is_no_reason_to_rejoin(machine, monkeypatch):
    monkeypatch.setattr(pending_states, "envelopes_waiting_for_rejoin", lambda _db: {"E": machine.member})
    monkeypatch.setattr(machine, "_rejoin", lambda _user_id: pytest.fail("no log names her"))
    machine.db._storage["team_log"] = []
    machine._bring_back_who_a_device_waits_for("A")
    machine.db._storage["team_log"] = copy.deepcopy(machine.backup[0]["team_log"])


@pytest.mark.parametrize(("part", "told"), [
    ("summary", "A grant waits: the server lost an account (it was restored from a backup older than that)."),
    ("summary", "The server has no account yet for {user} (it lost its database and was reseeded)."),
    ("resolve", "'sezam push' sends the grants."),
    ("drop", ""),
])
def test_a_wait_the_user_is_not_told_of_is_reported(machine, monkeypatch, part, told):
    real = sm.pending_states

    def changed(vault):
        return [s if s.key != WAIT else dataclasses.replace(s, **{part: told.format(user=machine.member)})
                for s in real(vault)]
    monkeypatch.setattr(sm, "pending_states", changed)
    with pytest.raises(AssertionError, match="waits for m.*'s account and does not say what to do"):
        _settle(machine)


@pytest.mark.parametrize("left", ["the wait", "a folder she does not open"])
def test_a_way_out_that_does_not_heal_is_reported(machine, monkeypatch, left):
    _settle(machine)
    machine._check_who_was_brought_back()
    if left == "the wait":
        monkeypatch.setattr(pending_states, "envelopes_waiting_for_rejoin", lambda _db: {"E": machine.member})
        expected = "still wait for m.*, who came back"
    else:
        def sealed(_dek_id):
            raise CryptoError("No authorized team envelope")
        monkeypatch.setattr(machine.members[machine.member].vault.dek_mgr, "unlock_dek", sealed)
        expected = "came back and does not open"
    with pytest.raises(AssertionError, match=expected):
        machine._check_who_was_brought_back()


def test_a_folder_taken_back_meanwhile_is_not_asked_for(machine):
    _settle(machine)
    machine.revoke(_Scripted(device="A", member=machine.member), None)
    machine._check_who_was_brought_back()
