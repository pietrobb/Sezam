"""Review f474fc4 R18-H1: an honest server restore, and the admin's other
device goes on on the restored log.

The admin invites members, the server is backed up, the admin's device A
grants a folder to member m7, the server is restored from the backup (A's
grant is lost), and the admin's device B invites m8 on the restored log. On
f474fc4 A refused the server's log on every pull and full resync ("its
record 3 adds a member this device did not lose", went_back) and offered no
way out; m7 waited for A to make the grant again, which A never could.

A refusal that stands only on role changes or members this account added
there now names them (``TeamLogMismatch.confirm``); once the user confirms
that another device of the account made them ('sezam team-log follow-fork')
A follows the server's log, makes its lost grant again, and m7 gets it.
A record the device withdrew, or keys it does not hold, are never confirmed
(tests/vectors/team_log_fork.json).
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as smm
from tests.test_sync_state_machine import TeamLogMachine, _Scripted as D, loopback_server  # noqa: F401
from sezam.vault import team_log_withdrawn
from sezam.vault.team_log_local import TeamLogMismatch


def _step(m, name, *args):
    """One rule of the machine, then its invariants (as hypothesis runs them)."""
    getattr(m, name)(*args)
    for attr in dir(type(m)):
        rule = getattr(type(m), attr, None)
        if callable(rule) and getattr(rule, "hypothesis_stateful_invariant", None) is not None:
            pre = getattr(rule, "hypothesis_stateful_precondition", None)
            if pre is None or pre(m):
                rule(m)


def _machine(loopback_server, monkeypatch):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    _step(m, "invite_member", D(device="A"))
    _step(m, "pull", D(device="B"), None)
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    for u in m._member_desktops(active=False):
        _step(m, "member_sync", D(member=u))
    _step(m, "server_backup")
    _step(m, "grant", D(device="A", member=member, folder=folder), "write")
    _step(m, "push", D(device="A"), None)
    _step(m, "member_sync", D(member=member))  # the member saw the grant
    _step(m, "server_restore")
    _step(m, "pull", D(device="B"), None)
    _step(m, "invite_member", D(device="B"))
    _step(m, "push", D(device="B"), None)
    return m, member, folder


def test_the_refusal_names_what_the_user_may_confirm(loopback_server, monkeypatch):
    m, _member, _folder = _machine(loopback_server, monkeypatch)
    a = m.devices["A"].client
    for attempt in (lambda: a.full_resync(confirmed=True), a._refresh_team_log):
        with pytest.raises(TeamLogMismatch) as exc:
            attempt()
        assert exc.value.cause == "went_back"
        assert "adds a member this device did not lose" in str(exc.value)
        assert "sezam team-log follow-fork" in str(exc.value)
        assert [(r["type"], r["seq"]) for r in exc.value.confirm] == [("member.add", 3)]


def test_once_confirmed_the_admin_follows_and_the_member_gets_the_grant(loopback_server, monkeypatch):
    m, member, folder = _machine(loopback_server, monkeypatch)
    dev = m.devices["A"]
    refusal = dev.client.team_log_refusal()
    team_log_withdrawn.confirm(dev.vault.db, [r["hash"] for r in refusal.confirm])
    assert dev.client.team_log_refusal() is None
    _step(m, "push", D(device="A"), None)
    _step(m, "member_sync", D(member=member))
    assert "waits" not in m.log[-1], m.log[-1]
    _step(m, "settle", D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()


def test_a_withdrawn_record_is_never_confirmed_back(loopback_server, monkeypatch):
    m, _member, _folder = _machine(loopback_server, monkeypatch)
    dev = m.devices["A"]
    refusal = dev.client.team_log_refusal()
    hashes = [r["hash"] for r in refusal.confirm]
    team_log_withdrawn.withdraw(dev.vault.db, hashes)
    team_log_withdrawn.confirm(dev.vault.db, hashes)
    refusal = dev.client.team_log_refusal()
    assert refusal is not None and "one this device withdrew" in str(refusal)
    assert refusal.confirm == []
