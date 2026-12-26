"""Review 1 of d14-tl: the hand-over over a restored log, one way, with a
member of a third account that pulled the admin's lost records.

The machine's own rule (yield_the_admin_role_and_take_it_back) always takes
the role back, and the settle never discards a former admin's set-aside
changes, so it never meets this. Scripted on TeamLogMachine and its loopback
server: the admin invites m1 and m2, the server is backed up, the admin's
device A grants m2 a folder and m2 pulls that grant, the server is restored
from the backup (the grant is lost), and the admin's device B, which never
saw it, hands the role to m1 on the restored log, for good. A follows the
restored log and sets its grant aside (not_admin); m2 refused the log for
good: the grant's author makes nothing again (x1).

The ways out the devices name, as their users take them: A's user discards
the set-aside grant ('sezam team-log discard', its pending state's way out);
m2's user asks the admin who handed the role away, compares m1's fingerprint
and runs 'sezam team-log follow-server' (its refusal's and its pending
state's way out). Every device then ends synced; the machine's settle and
teardown check it.
"""

from __future__ import annotations

import pytest

import tests.test_sync_state_machine as smm
from sezam import teamlog
from sezam.vault.team_log_state import discard_set_aside, set_aside_changes
from tests.test_sync_state_machine import TeamLogMachine, _Scripted as D, loopback_server  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def _step(m, name, *args):
    """One rule of the machine, then its invariants (as hypothesis runs them)."""
    getattr(m, name)(*args)
    for attr in dir(type(m)):
        rule = getattr(type(m), attr, None)
        if callable(rule) and getattr(rule, "hypothesis_stateful_invariant", None) is not None:
            pre = getattr(rule, "hypothesis_stateful_precondition", None)
            if pre is None or pre(m):
                rule(m)


def _handed_away_over_a_restore(loopback_server, monkeypatch, back: bool):
    from sezam.vault.team_migration import hand_over_admin

    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    admin = m._admin_user_id()
    _step(m, "invite_member", D(device="A"))
    _step(m, "invite_member", D(device="A"))
    _step(m, "pull", D(device="B"), None)
    for u in m._member_desktops(active=False):
        _step(m, "member_sync", D(member=u))
    new_admin, third = [u for u in m._active_members() if u != admin][:2]
    folder = m._folders("A")[0]
    _step(m, "server_backup")
    _step(m, "grant", D(device="A", member=third, folder=folder), "read")
    _step(m, "push", D(device="A"), None)
    _step(m, "member_sync", D(member=third))  # m2 pulled the grant
    _step(m, "server_restore")
    _step(m, "pull", D(device="B"), None)
    dev = m.devices["B"]
    hand_over_admin(dev.vault, dev.client, new_admin, lambda _fp: True)
    m.log.append(f"B: hands the admin role to {m.members[new_admin].name} for good")
    assert teamlog.is_admin(teamlog.replay(m._server_log()), new_admin)
    _step(m, "member_sync", D(member=new_admin))  # the new admin follows (the previous commit)
    assert new_admin not in m.waiting, m.log[-3:]
    # A saw the server go back: its full resync (the rollback's way out)
    # follows the restored log; what it makes again (the grant, the folder keys its
    # first grant logged) is set aside there as not_admin.
    _step(m, "pull", D(device="A"), None)
    for device in sorted(m.resync_due):
        m._full_resync(device)
    _step(m, "push", D(device="A"), None)
    aside = set_aside_changes(m.devices["A"].vault.db)
    assert "access.set" in [item["change"][0] for item in aside], (aside, m.log[-6:])
    if back:
        m._member_hands_over(new_admin, admin)
    return m, admin, new_admin, third


def _the_users_take_the_ways_out(m, admin_side: str, third: str, head_admin: str) -> None:
    from sezam.vault import team_log_fork

    # A's user: the pending state's way out of the set-aside grant. The user
    # gives the grant up (A is no admin; the other way out is asking for the
    # role back and 'sezam team-log retry', which d14-tla's round trip takes):
    # it is no grant any more, m2 keeps only what its device opened (D3).
    for device in sorted(m.devices):
        if set_aside_changes(m.devices[device].vault.db):
            for item in discard_set_aside(m.devices[device].vault.db):
                kind, data = item["change"]
                if kind == "access.set" and data.get("user_id") in m.granted:
                    m.granted[data["user_id"]].discard(data["folder"])
                    m.write_granted[data["user_id"]].discard(data["folder"])
            m.log.append(f"{device}: 'sezam team-log discard --all'")
    # m2's sync waits for the grant nobody makes again; its user takes the
    # way out in the same step (the machine's invariant
    # a_waiting_member_has_a_way_out knows only the author's remake, and is
    # checked once the user has acted, after the sync below).
    m._member_sync(third)
    assert third in m.waiting, m.log[-3:]
    vault = m.members[third].vault
    waits = team_log_fork.fork_wait(vault.db) or ""
    assert "follow-server" in waits, waits
    # Review 2 of d14-tl: the pending state names the fingerprint the head
    # admin's own device shows (the author's, in a hand-over for good, is refused).
    from sezam.vault.pending_states import pending_states
    from tests.test_r13_fork_given_up_follow_server import HEAD_ADMIN_DEVICE

    state = next(s for s in pending_states(vault) if s.key == "team_log_fork_waits")
    assert HEAD_ADMIN_DEVICE in state.resolve, state
    # m2's user asks the author, compares the fingerprint of the admin at the
    # server's head with the one that admin's device shows, and follows.
    fingerprint = (m.members[head_admin].vault if head_admin in m.members else m.devices[admin_side].vault
                   ).keypair.fingerprint
    gone = team_log_fork.follow_server(m._new_client(vault), fingerprint)
    assert gone, m.log[-3:]
    m.log.append(f"{m.members[third].name}: 'sezam team-log follow-server' gave up {len(gone)} lost change(s)")
    _step(m, "member_sync", D(member=third))
    assert third not in m.waiting, m.log[-3:]


def test_the_third_member_follows_once_the_role_stays_with_the_new_admin(loopback_server, monkeypatch):  # noqa: F811
    m, _admin, new_admin, third = _handed_away_over_a_restore(loopback_server, monkeypatch, back=False)
    _the_users_take_the_ways_out(m, "A", third, new_admin)
    _step(m, "settle", D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()


def test_the_third_member_follows_once_the_author_discarded_what_it_lost(loopback_server, monkeypatch):  # noqa: F811
    m, admin, _new_admin, third = _handed_away_over_a_restore(loopback_server, monkeypatch, back=True)
    _the_users_take_the_ways_out(m, "A", third, admin)
    _step(m, "settle", D(**{"keep (n-th conflict)": ["local"] * 8}))
    m.teardown()
