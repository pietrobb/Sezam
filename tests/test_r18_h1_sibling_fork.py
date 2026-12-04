"""Review f474fc4 R18-H1: an honest server restore, and the admin's other
device goes on on the restored log.

The admin invites members, the server is backed up, the admin's device A
grants a folder to member m7, the server is restored from the backup (A's
grant is lost), and the admin's device B invites m8 on the restored log. On
f474fc4 A refused the server's log on every pull and full resync ("its
record 3 adds a member this device did not lose", went_back) and offered no
way out; m7 waited for A to make the grant again, which A never could.

The core now refuses a role change or member added by this account only on
proof that this device withdrew it, so every client (desktop, web, phone:
the same core, tests/vectors/team_log_fork(_follow).json) follows the
restored log. Since RC1 #528 (rule b) the full resync drops the lost grant
and the admin makes it again by hand (step 4 of the manual recovery); m7 gets it.
"""

from __future__ import annotations

import tests.test_sync_state_machine as smm
from tests.test_sync_state_machine import TeamLogMachine, _Scripted as D, loopback_server  # noqa: F401
from sezam.vault import team_log_withdrawn


def _step(m, name, *args):
    """One rule of the machine, then its invariants (as hypothesis runs them)."""
    getattr(m, name)(*args)
    for attr in dir(type(m)):
        rule = getattr(type(m), attr, None)
        if callable(rule) and getattr(rule, "hypothesis_stateful_invariant", None) is not None:
            pre = getattr(rule, "hypothesis_stateful_precondition", None)
            if pre is None or pre(m):
                rule(m)


def _machine(loopback_server, monkeypatch, sibling_writes=True):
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
    if sibling_writes:
        _step(m, "pull", D(device="B"), None)
        _step(m, "invite_member", D(device="B"))
        _step(m, "push", D(device="B"), None)
    return m, member, folder


def _manual_recovery(m, member):
    """RC1 #528 rule (b): the server's state wins. The full resync (step 3)
    drops what the server lost, A's grant too; the admin shares it again (step 4)."""
    for device in sorted(m.devices):
        m._full_resync(device)
    _step(m, "member_sync", D(member=member))
    m._share_again_what_the_server_lost("A")
    _step(m, "push", D(device="A"), None)


def test_the_admin_follows_the_restored_log_and_the_member_gets_the_grant(loopback_server, monkeypatch):
    m, member, _folder = _machine(loopback_server, monkeypatch)
    dev = m.devices["A"]
    assert dev.client.team_log_refusal() is None
    _step(m, "push", D(device="A"), None)
    _step(m, "member_sync", D(member=member))
    assert "waits" not in m.log[-1], m.log[-1]
    _manual_recovery(m, member)
    _step(m, "settle", D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()


def test_after_a_restore_nobody_wrote_on_the_admin_makes_the_lost_grant_again(loopback_server, monkeypatch):
    """probe_sibling_fork 'appoint': the restored log has no new record from B."""
    m, member, _folder = _machine(loopback_server, monkeypatch, sibling_writes=False)
    dev = m.devices["A"]
    for _ in range(2):
        _step(m, "pull", D(device="A"), None)
        _step(m, "push", D(device="A"), None)
    assert dev.client.team_log_refusal() is None
    _step(m, "member_sync", D(member=member))
    assert "waits" not in m.log[-1], m.log[-1]
    _manual_recovery(m, member)
    _step(m, "settle", D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()


def test_a_member_added_that_this_device_withdrew_is_still_refused(loopback_server, monkeypatch):
    m, _member, _folder = _machine(loopback_server, monkeypatch)
    dev = m.devices["A"]
    served = dev.client._request("GET", "/api/team-log?since=-1", auth=True)["records"]
    added = [r for r in served if '"member.add"' in r["body"]][-1]
    team_log_withdrawn.withdraw(dev.vault.db, [team_log_withdrawn.teamlog.record_hash(added)])
    refusal = dev.client.team_log_refusal()
    assert refusal is not None and "one this device withdrew" in str(refusal)
