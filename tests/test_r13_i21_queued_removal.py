"""R13 i21: a member's removal that could not be sent waits on the desktop that ordered it.

TeamLogMachine (300 example deep run on 6954a64): "the rejoin of a current
member was refused". C had ordered m6's removal while another device's identity
rotation, or the network, kept it from the server. The server lost its database,
C's reseed put the team log back and sent the removal with it, and m6's rejoin
was refused. That is right: the admin ordered it, was told that it waits, and
the log C put back holds it signed. Only the machine did not know.

Without the reseed the same queue lost data. Before C pushed again the member
was the admin for a while and re-keyed the shared folders. revoke_member pulls
before it removes a former admin (R16-N10); the queue did not: the push sent the
removal first, which ended the only envelope of the new keys, and no device of
the admin opened those folders again.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

import tests.test_sync_state_machine as sm
from sezam import teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.reseed import ReseedError, rejoin_server, reseed_server
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import KEY_ROTATION_REQUIRED, AccountLostOnServer, ServerError, TofuKeyChangeError
from sezam.vault.team_log_state import _set_queued_changes, queued_changes
from sezam.vault.team_migration import hand_over_admin
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_requeued_rekey import _grant, _key, _pw, _reads, _resync, _team, _yes
from tests.test_review9_team_identity import _rotate
from tests.test_sync_state_machine import TeamLogMachine, _Scripted, loopback_server  # noqa: F401
from tests.test_team_log_desktop import _forget_server_cache

REMOVE = "member.remove"


def _cut(client) -> None:
    """The network fails for what goes to the team log."""
    real = client._request

    def request(method, path, *args, **kwargs):
        if (method, path) == ("POST", "/api/team-log"):
            raise OSError("the network is down")
        return real(method, path, *args, **kwargs)
    client._request = request


class Story:
    """The laptop is up to date; the second desktop orders Carol's removal and
    cannot send it (``cause``)."""

    def __init__(self, team, cause: str):
        self.team, self.cause, self.url = team, cause, team.url
        self.laptop, self.second, self.carol, self.dave = (
            team.laptop, team.second, team.vaults["carol"], team.vaults["dave"])
        self.carol_id, self.admin_id = team.ids["carol"], team.laptop.db.get_meta("user_id")
        self.hers = self.carol.create_entry(self.carol.db.get_meta("root_node_id"), "her own", _pw("her own"))
        _sync(self.carol, self.url)
        if cause == "a rotation":
            _rotate(self.laptop, _client(self.laptop, self.url), self.url).push()
        client = SyncClient(self.second.db, self.url, self.second.keypair, self.admin_id)
        client.set_dek_manager(self.second.dek_mgr)
        if cause == "the network":
            _cut(client)
        with pytest.raises(revocation.RekeyPending, match="NOT confirmed removal.*stays queued"):
            revocation.revoke_member(self.second, client, self.carol_id)
        self.behind = client
        assert self.is_member() and self.waits()

    def is_member(self) -> bool:
        return _state(self.team.db).members[self.carol_id].active

    def waits(self) -> bool:
        """The removal is queued, and 'sezam status' names her and the push."""
        states = {s.key: s for s in pending_states.pending_states(self.second)}
        named = "queued_revocations" in states and self.carol_id in states["queued_revocations"].summary
        queued = [change[0] for change in queued_changes(self.second.db)] == [REMOVE]
        assert not queued or (named and "'sezam push'" in states["queued_revocations"].resolve
                              and REMOVE in states["team_changes_queued"].summary)
        return queued

    def new_key_of_the_admin(self, *vaults) -> None:
        if self.cause == "a rotation":
            for vault in vaults:
                client = _client(vault, self.url)
                with pytest.raises(TofuKeyChangeError) as changed:
                    client._get_signing_pk(self.admin_id)
                client.confirm_tofu_key_change(changed.value, self.laptop.keypair.fingerprint)

    def carol_is_the_admin_for_a_while(self) -> str:
        """Her push re-keys F; back as a member. No device of the admin pulls."""
        self.new_key_of_the_admin(self.carol)
        hand_over_admin(self.laptop, _client(self.laptop, self.url), self.carol_id, _yes)
        _sync(self.carol, self.url)
        made = self.carol.create_entry(self.team.folder, "y", _pw("of Carol as the admin"))
        _sync(self.carol, self.url)
        hand_over_admin(self.carol, _client(self.carol, self.url), self.admin_id, _yes)
        assert _state(self.team.db).folders[self.team.folder][-1][1] == self.carol_id
        return made

    def client(self) -> SyncClient:
        """The second desktop's next connection, past what kept the removal here."""
        if self.cause == "a rotation":
            self.behind.adopt_rotated_key_material(self.second, PASSWORD)
        return _client(self.second, self.url)

    def lose_the_server(self) -> None:
        _wipe(self.team.db)
        _forget_server_cache()

    def carol_is_out(self, items: dict[str, str]) -> None:
        """Signed in the log, no key of anything current, told so, and what she
        had stays hers; everybody else ends synced, on a key she never had."""
        client = _client(self.second, self.url)
        client.pull()
        revocation.push_with_queued_revocations(self.second, client)
        later = self.second.create_entry(self.team.folder, "later", _pw("later"))
        for _ in range(2):
            for vault in (self.second, self.laptop, self.dave):
                _sync(vault, self.url)
        state, key = _state(self.team.db), _key(self.team)
        assert not state.members[self.carol_id].active and not any(state.stale.values())
        assert not [o for o in self.team.db._storage["vault_objects"] if o["object_type"] == "envelope"
                    and not o["is_deleted"] and o["target_user_id"] == self.carol_id]
        for vault in (self.second, self.laptop, self.dave):
            assert {i: _reads(vault, i) for i in items} == items and _reads(vault, later) == "later"
            assert not {s.key for s in pending_states.pending_states(vault)} & {
                "queued_revocations", "team_changes_queued", "team_changes_set_aside", "unpushed", "rekey"}
        assert not self.carol.opens_key(key)
        with pytest.raises(AccountLostOnServer, match="removed from the team.*export your own items"):
            _client(self.carol, self.url).pull()
        assert _reads(self.carol, self.hers) == "her own" and _reads(self.carol, self.team.x) == "v1"


CAUSES = ("the network", "a rotation")


@pytest.fixture(params=CAUSES)
def story(request, server, tmp_path, monkeypatch):  # noqa: F811
    return Story(_team(server, tmp_path, monkeypatch), request.param)


# Without a reseed: the second desktop pushes.


def test_the_removal_goes_with_the_next_push(story):
    client = story.client()
    result = revocation.push_with_queued_revocations(story.second, client)
    assert result["rekeyed"] == {story.carol_id: 1} and not story.is_member() and not story.waits()
    assert any(story.carol_id in line for _warns, line in revocation.push_report(story.second, result))
    story.new_key_of_the_admin(story.dave)
    story.carol_is_out({story.team.x: "v1"})


@pytest.mark.parametrize("sends", ["sezam push", "another change of the team", "a push that knows no newer log"])
def test_the_keys_she_made_as_the_admin_are_read_before_she_goes(story, sends):
    made = story.carol_is_the_admin_for_a_while()
    client = story.client()
    if sends == "sezam push":
        revocation.push_with_queued_revocations(story.second, client)
    elif sends == "a push that knows no newer log":  # the append itself is told that the log moved on
        assert not client.team_state().former_admins.get(story.team.folder)
        client.push()
    else:
        story.new_key_of_the_admin(story.dave)
        _grant(story.team, story.second, "dave", story.second.create_node("G"))
    assert not story.is_member() and not story.waits()
    if sends != "another change of the team":
        story.new_key_of_the_admin(story.dave)
    story.carol_is_out({story.team.x: "v1", made: "of Carol as the admin"})


def _knows_the_log_alone(story) -> SyncClient:
    """The second desktop took the new log; the pull stopped before the objects."""
    client = story.client()
    client._refresh_team_log()
    assert not story.second.opens_key(_key(story.team)) and story.waits()
    return client


def test_a_server_that_went_back_is_settled_before_the_removal_goes(story, monkeypatch):
    made = story.carol_is_the_admin_for_a_while()
    client = _knows_the_log_alone(story)
    with monkeypatch.context() as patch:
        patch.setattr(client, "pull", lambda: {"rollback_warning": "the server went back: sezam pull --full-resync"})
        with pytest.raises(RuntimeError, match="--full-resync"):
            client.flush_team_log()
    assert story.is_member() and story.waits()
    _resync(story.team, story.second)
    story.new_key_of_the_admin(story.dave)
    story.carol_is_out({story.team.x: "v1", made: "of Carol as the admin"})


def test_a_rotation_the_server_lost_goes_before_the_pull(story, monkeypatch):
    """Such a session may send the rotation alone; the queue follows it."""
    story.carol_is_the_admin_for_a_while()
    client = _knows_the_log_alone(story)

    def pull():
        raise ServerError(403, json.dumps({"code": KEY_ROTATION_REQUIRED}))
    monkeypatch.setattr(client, "pull", pull)
    with monkeypatch.context() as patch:
        patch.setattr(pending_states, "key_change_pending", lambda _db: True)
        client.flush_team_log()
    with pytest.raises(ServerError):
        client.flush_team_log()
    assert story.is_member() and story.waits()


def test_a_key_the_pull_does_not_bring_holds_up_no_removal(story, monkeypatch):
    story.carol_is_the_admin_for_a_while()
    client = _knows_the_log_alone(story)
    pulls = []
    monkeypatch.setattr(client, "pull", lambda: pulls.append(1) or {})
    client.flush_team_log()
    assert pulls == [1] and not story.is_member() and not story.waits()


@pytest.mark.parametrize("first", ["she made no key", "every key is here", "another change waits"])
def test_nothing_is_pulled_without_need(story, monkeypatch, first):
    if first == "she made no key":
        client = story.client()
    elif first == "every key is here":
        story.carol_is_the_admin_for_a_while()
        client = story.client()
        client.pull()
    else:
        story.carol_is_the_admin_for_a_while()
        client = _knows_the_log_alone(story)
        with revocation.oplock.exclusive(story.second.db.path):
            _set_queued_changes(story.second.db, [["access.set", {
                "folder": story.team.folder, "user_id": story.team.ids["dave"], "level": "read"}]])
    monkeypatch.setattr(client, "pull", lambda: pytest.fail("pulled"))
    client.flush_team_log()
    assert not queued_changes(story.second.db) and story.is_member() == (first == "another change waits")


def test_who_was_never_the_admin_is_out_at_once(server, tmp_path, monkeypatch):  # noqa: F811
    """CI on 16893f6: the second desktop does not know the new password yet, so
    it can pull nothing and opens no key made since. That held back every
    removal it ordered; only a former admin's keys are worth the wait."""
    team = _team(server, tmp_path, monkeypatch)
    team.laptop.change_password(PASSWORD, "a new password 1")
    _sync(team.laptop, team.url)
    revocation.revoke_member(team.laptop, _client(team.laptop, team.url), team.ids["dave"])
    client = SyncClient(team.second.db, team.url, team.second.keypair, team.laptop.db.get_meta("user_id"))
    client.set_dek_manager(team.second.dek_mgr)
    with pytest.raises(revocation.RekeyPending, match="is revoked on the server"):
        revocation.revoke_member(team.second, client, team.ids["carol"])
    assert not team.second.opens_key(_key(team))
    assert not _state(team.db).members[team.ids["carol"]].active and not queued_changes(team.second.db)


# The reseed.


@pytest.mark.parametrize("was_admin", [False, True])
def test_a_reseed_sends_the_removal_that_waited(story, was_admin):
    items = {story.team.x: "v1"}
    if was_admin:
        items[story.carol_is_the_admin_for_a_while()] = "of Carol as the admin"
    client = story.client()
    client.pull()
    assert story.is_member() and story.waits()
    story.lose_the_server()
    assert reseed_server(story.second, story.url, PASSWORD)["conflicts"] == []
    # The log names her as removed; status names her until the re-key is made.
    assert not story.is_member()
    state = next(s for s in pending_states.pending_states(story.second) if s.key == "queued_revocations")
    assert story.carol_id in state.summary and "'sezam push'" in state.resolve

    with pytest.raises(AccountLostOnServer, match="removed from the team.*export your own items"):
        _client(story.carol, story.url).pull()
    with pytest.raises(ReseedError, match="refused the rejoin"):
        rejoin_server(story.carol, story.url, PASSWORD)
    assert pending_states.reseed_state(story.carol.db) is None
    rejoin_server(story.dave, story.url, PASSWORD)
    if story.cause == "a rotation":  # the reseed wrapped the account's keys anew
        client = SyncClient(story.laptop.db, story.url, story.laptop.keypair, story.admin_id)
        client.set_dek_manager(story.laptop.dek_mgr)
        client.adopt_rotated_key_material(story.laptop, PASSWORD)
    client = _client(story.laptop, story.url)
    client.pull()
    client.full_resync(confirmed=True)
    story.new_key_of_the_admin(story.dave)
    story.carol_is_out(items)


def test_a_reseed_without_the_keys_she_made_ends_too(story):
    """The reseeder knows the log alone, so nobody of the team holds her last
    key and what she wrote under it is gone with the server. The rest is not."""
    story.carol_is_the_admin_for_a_while()
    _knows_the_log_alone(story)
    story.lose_the_server()
    assert reseed_server(story.second, story.url, PASSWORD)["conflicts"]  # x, until F has a new key
    assert not story.is_member()
    _sync(story.second, story.url)
    assert reseed_server(story.second, story.url, PASSWORD)["conflicts"] == []
    assert _reads(story.second, story.team.x) == "v1" and story.second.opens_key(_key(story.team))
    assert not any(_state(story.team.db).stale.values())


# What the state machine takes for right, and what it still reports.


@pytest.fixture
def machine(loopback_server, monkeypatch):  # noqa: F811
    """C, behind A's rotation, orders m6's removal; ``reseed()`` is the loss."""
    events = []
    monkeypatch.setattr(sm, "coverage_event", events.append)
    TeamLogMachine.server = loopback_server
    run = TeamLogMachine()
    run._add_device("C")
    run.rotate_identity(_Scripted(device="A"), None)
    run._push("A")
    run.member = run._active_members()[0]
    run.events_seen = events
    run.order = lambda: run.revoke(_Scripted(device="C", member=run.member), None)
    run.reseed = lambda: run.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="C"))
    yield run
    run.devices.clear()  # every test settles by itself
    run.teardown()


def test_the_machine_takes_the_removal_and_settles(machine):
    machine.order()
    assert machine.removals_ordered == {machine.member} and machine.member not in machine.revoked
    machine.reseed()
    assert machine.member in machine.revoked and "a reseed sends a removal that waited" in machine.events_seen
    machine.track_member_keys()  # an invariant: after every step of a real run
    machine._settle(lambda _obj: "server")
    assert not teamlog.replay(machine._server_log()).members[machine.member].active
    assert not machine._removals_that_wait(machine.devices)


def test_a_removal_that_waited_before_is_not_judged_again(machine, monkeypatch):
    machine.order()
    machine.removals_ordered.clear()
    monkeypatch.setattr(sm, "pending_states", lambda _vault: [])
    machine.order()  # refused again; what the user was told is the first order's
    assert not machine.removals_ordered


@pytest.mark.parametrize("case", ["nobody ordered it", "it did not wait at the loss", "the log names her"])
def test_any_other_refused_rejoin_is_still_reported(machine, monkeypatch, case):
    machine.order()
    vault = machine.devices["C"].vault
    waiting = queued_changes(vault.db)
    assert [change[0] for change in waiting] == [REMOVE]

    def queue(changes):
        with revocation.oplock.exclusive(vault.db.path):
            _set_queued_changes(vault.db, changes)
    reset = machine.server.reset
    if case == "nobody ordered it":
        machine.removals_ordered.clear()
    elif case == "it did not wait at the loss":
        queue([])
        monkeypatch.setattr(machine.server, "reset", lambda: (queue(waiting), reset())[1])
    else:
        monkeypatch.setattr(machine.server, "reset", lambda: (queue([]), reset())[1])

        def refused(_user_id):
            raise ReseedError("The server refused the rejoin")
        monkeypatch.setattr(machine, "_rejoin", refused)
    with pytest.raises(AssertionError, match="m.*: the rejoin of a current member was refused"):
        machine.reseed()


@pytest.mark.parametrize("says", ["Server error 401", "you were removed from the team", "export your own items", None])
def test_a_removed_member_who_is_not_told_is_reported(machine, monkeypatch, says):
    machine.order()

    def pull():
        if says is None:
            return {}
        raise RuntimeError(says)
    real = machine._new_client
    monkeypatch.setattr(machine, "_new_client", lambda vault: SimpleNamespace(pull=pull)
                        if vault is machine.members[machine.member].vault else real(vault))
    with pytest.raises(AssertionError, match="is removed and its desktop does not say so"):
        machine.reseed()


def test_a_refused_rejoin_that_changes_the_vault_is_reported(machine, monkeypatch):
    machine.order()
    real, vault = machine._rejoin, machine.members[machine.member].vault

    def rejoin(user_id):
        try:
            return real(user_id)
        finally:
            if user_id == machine.member:
                vault.create_node("made by the refusal")
    monkeypatch.setattr(machine, "_rejoin", rejoin)
    with pytest.raises(AssertionError, match="the refused rejoin changed the vault"):
        machine.reseed()


@pytest.mark.parametrize("told", [
    "not in status", "status names nobody", "status names no push", "the error names nobody", "the error says no wait"])
def test_an_admin_who_is_not_told_that_it_waits_is_reported(machine, monkeypatch, told):
    if told.startswith("the error"):
        real, said = revocation.revoke_member, "stays queued" if told.endswith("nobody") else machine.member

        def revoke(*args):
            try:
                return real(*args)
            except revocation.RekeyPending as exc:
                raise revocation.RekeyPending(said) from exc
        monkeypatch.setattr(revocation, "revoke_member", revoke)
    else:
        state = SimpleNamespace(key="queued_revocations", resolve="'sezam push'", summary=machine.member)
        if told == "status names nobody":
            state.summary = "1 removed member"
        elif told == "status names no push":
            state.resolve = ""
        else:
            state.key = "other"
        monkeypatch.setattr(sm, "pending_states", lambda _vault: [state])
    match = "not enough values" if told == "not in status" else "waits and the user is not told"
    with pytest.raises((AssertionError, ValueError), match=match):
        machine.order()
