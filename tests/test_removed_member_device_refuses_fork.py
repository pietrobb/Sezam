"""Plan WP0b, R13 deep tldk1: the desktop of a member the log removed keeps its older copy of the log.

The server lost its team log; the admin made the member m10 again on the
server's side and later m6 (then the admin) removed m10. m10's desktop had
pulled the first 'member.add' of itself, the one the server lost, and never
synced again: the server refuses its sign-in (revoked). Its copy forks from
the server's at that record. The state machine required every copy, settled,
to be the server's prefix ("m10's team log forks from the server's at record
3"). It now leaves out the desktop of a member the server's log removed and
the server no longer signs in, and checks what that relies on:
_removed_member_holds_its_fork.

These tests replay the pinned program and check with their own eyes:
- the server's log removes m10 by a record an admin signed, and the server
  refuses its sign-in; m10's copy is the server's up to the fork, its one
  record after the fork is the member.add the server lost (the copy the
  admin's devices held before the loss), and it holds no record of the
  server's after the fork; its sync is refused with the message that names
  the removal and its way out (export) first, and no pending state offers
  'rejoin' or 'forget-pin';
- a removed member's desktop takes a log whole or not at all: a server that
  lets it in once more (lying that it is active) serves the true log, and
  the desktop follows it whole and learns its removal; it never holds its
  own side of the fork with the server's records after it (mutant TLR1).
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.vault import pending_states as pending_store
from sezam.vault.sync_common import AccountLostOnServer
from tests import property_seeds
from tests.test_sync_state_machine import (  # noqa: F401  (fixture)
    SecondAdminMachine,
    TeamLogMachine,
    loopback_server,
)

PROGRAM = "TeamLogMachine-r13-tldk1-removed-member-keeps-its-older-log"
# R13 d13-sae1: the same after a reseed by the admin whose log removed m6;
# the reseeded server has no account for it at all (status None). The -v2
# recording: B's removal was undone by a backup restore B never synced with.
RESEEDED = "SecondAdminMachine-r13-d13-sae1-min-full-resync-exports-what-only-a-removed-member-held-v2"


def _copy(vault) -> list[dict]:
    return [{"body": r["body"], "sig": r["sig"]} for r in vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")]


def _replay(look, machine=TeamLogMachine, name: str = PROGRAM, member: str = "m10") -> dict:
    seen: dict = {}

    class Watched(machine):
        def _check_new_device_matches(self):
            # Before the settled check of the logs: the machine as the user leaves it.
            removed = [u for u, m in self.members.items() if m.name == member]
            if removed and "end" not in seen:
                seen["end"] = look(self, removed[0])
            super()._check_new_device_matches()

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == name)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.clear()
        property_seeds._run_program(Watched, program)

    once()
    assert "end" in seen, "the replay did not reach the settled check"
    return seen["end"]


def _as_it_is(machine, user_id: str) -> dict:
    vault = machine.members[user_id].vault
    out = {"server": machine._server_log(), "copy": _copy(vault), "status": machine._member_status(user_id),
           "user_id": user_id, "lost": set(getattr(machine, "lost_by_restore", set())),
           "reseed": pending_store.reseed_state(vault.db),
           "offered": [s.resolve for s in pending_store.pending_states(vault)]}
    try:
        machine._new_client(vault).pull()
        out["sync"] = None
    except AccountLostOnServer as exc:
        out["sync"] = str(exc)
    out["copy_after_sync"] = _copy(vault)
    return out


def test_the_removed_members_desktop_keeps_its_older_copy(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    end = _replay(_as_it_is)
    server, copy, user_id = end["server"], end["copy"], end["user_id"]
    state = teamlog.replay(server)
    # Removed by a record an admin signed; the server refuses its sign-in.
    removal = [teamlog.parse_body(r["body"]) for r in server]
    removal = [(i, b) for i, b in enumerate(removal) if b["type"] == "member.remove" and b["data"]["user_id"] == user_id]
    assert removal, "the server's log does not remove m10"
    seq, body = removal[-1]
    assert teamlog.is_admin(teamlog.replay(server[:seq]), body["author"])
    assert not state.members[user_id].active and end["status"] == "revoked"
    # Its copy: the server's up to the fork, after it only the record the
    # server lost (its own member.add, signed by an admin of the old log).
    hashes, own = [teamlog.record_hash(r) for r in server], [teamlog.record_hash(r) for r in copy]
    fork = next(i for i in range(min(len(own), len(hashes))) if own[i] != hashes[i])
    assert own[:fork] == hashes[:fork]
    assert set(own[fork:]) <= end["lost"] and not set(own[fork:]) & set(hashes[fork:]), (own, hashes)
    after = [teamlog.parse_body(r["body"]) for r in copy[fork:]]
    assert [(b["type"], b["data"]["user_id"]) for b in after] == [("member.add", user_id)], after
    teamlog.replay(copy)  # it replays: signed records of a log the server lost
    # Its sync is refused, as a removed account's first; nothing changes.
    assert end["sync"] is not None, "the removed member's sync was not refused"
    assert "removed from the team" in end["sync"] and "export your own items" in end["sync"], end["sync"]
    assert end["sync"].index("removed from the team") < end["sync"].index("sezam server rejoin"), end["sync"]
    assert end["copy_after_sync"] == copy
    # No pending state offers a way back in.
    assert not (end["reseed"] or "").startswith("rejoin"), end["reseed"]
    assert not [r for r in end["offered"] if "rejoin" in r or "forget-pin" in r], end["offered"]


def _let_in_once(machine, user_id: str) -> dict:
    """The server lies once that m10 is active and serves the true log."""
    vault = machine.members[user_id].vault
    before = _copy(vault)
    row = next(u for u in machine.db._storage["users"] if u["id"] == user_id)
    row["status"] = "active"
    try:
        try:
            machine._new_client(vault).pull()
            error = None
        except RuntimeError as exc:  # refusing is an answer too; what it holds after is checked
            error = f"{type(exc).__name__}: {exc}"
    finally:
        row["status"] = "revoked"
    return {"before": before, "after": _copy(vault), "server": machine._server_log(), "error": error,
            "user_id": user_id}


def test_a_removed_members_desktop_takes_a_log_whole_or_not_at_all(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    end = _replay(_let_in_once)
    server = [teamlog.record_hash(r) for r in end["server"]]
    before = [teamlog.record_hash(r) for r in end["before"]]
    after = [teamlog.record_hash(r) for r in end["after"]]
    assert before != server[:len(before)], "the program no longer leaves m10 on a fork"
    assert after in (before, server), (
        f"m10's desktop holds a log that is neither its own copy nor the server's: {after} "
        f"(its own {before}, the server's {server}; {end['error']})")
    if after == server:
        # Followed whole: it knows it was removed.
        assert not teamlog.replay(end["after"]).members[end["user_id"]].active


def test_the_message_of_a_refused_sign_in_names_the_removal_first():
    text = str(AccountLostOnServer())
    assert "removed from the team" in text and "export your own items" in text and "sezam export" in text
    assert text.index("removed from the team") < text.index("sezam server rejoin")


def test_after_a_reseed_the_removed_members_desktop_keeps_its_older_copy(loopback_server):  # noqa: F811
    """R13 d13-sae1: B reseeded the server from its log, which removes m6; m6
    has no account on that server (no 'revoked' row: status None). Its copy
    forks where A's grant, made on the server restored from a backup older
    than B's removal (B did not reach it before the database was lost), was
    lost. The state machine leaves its fork out of the log-equality
    check as for a revoked account (_removed_by_the_log) and checks the rest
    (_removed_member_holds_its_fork); this checks the same with its own eyes,
    and that the server refuses m6's sign-in."""
    SecondAdminMachine.server = loopback_server
    end = _replay(_as_it_is, SecondAdminMachine, RESEEDED, "m6")
    server, copy, user_id = end["server"], end["copy"], end["user_id"]
    state = teamlog.replay(server)
    removal = [teamlog.parse_body(r["body"]) for r in server]
    removal = [(i, b) for i, b in enumerate(removal) if b["type"] == "member.remove" and b["data"]["user_id"] == user_id]
    assert removal, "the server's log does not remove m6"
    seq, body = removal[-1]
    assert teamlog.is_admin(teamlog.replay(server[:seq]), body["author"])
    assert not state.members[user_id].active and end["status"] is None, end["status"]
    hashes, own = [teamlog.record_hash(r) for r in server], [teamlog.record_hash(r) for r in copy]
    fork = next((i for i in range(min(len(own), len(hashes))) if own[i] != hashes[i]), None)
    assert fork is not None, "the program no longer leaves m6 on a fork"
    assert own[:fork] == hashes[:fork]
    assert set(own[fork:]) <= end["lost"] and not set(own[fork:]) & set(hashes[fork:]), (own, hashes)
    teamlog.replay(copy)
    assert end["sync"] is not None, "the removed member's sync was not refused"
    assert "removed from the team" in end["sync"] and "export your own items" in end["sync"], end["sync"]
    assert end["copy_after_sync"] == copy
    assert not (end["reseed"] or "").startswith("rejoin"), end["reseed"]
    assert not [r for r in end["offered"] if "rejoin" in r or "forget-pin" in r], end["offered"]
