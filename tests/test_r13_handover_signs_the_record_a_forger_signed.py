"""R13 tl4: the record a forger signed with the admin's stolen key, signed again by the admin (the narrowed oracle).

The forgery 'stolen admin key, second admin on the way' signs "the admin
appoints the member" with the admin's real key onto the head of the log, and
"the member demotes the admin" with the member's own; the server refuses the
history. When a device of the admin later hands the role to that member on
the same head, it signs the same bytes (a record names what it follows and
the signature is deterministic): one record. The state machine took it for
the forger's wherever it was held ('A holds a forged log record'). It now
calls a record a forger signed forged unless a device signed it too and its
author is the admin by the records before it.

These tests replay the two programs and check, with their own eyes, what that
relies on: the forger's upload left the record nowhere; it is in no copy of
the log before a device of its author's account, the admin by that device's
log, made it from its own change; the forger's other record is never held
anywhere. And that the oracle still calls the forger's records forged: put
into the server's log or a device's copy before a device signed the first
one, and the forger's whole history put into the server's log after.

The last test leaves a server that takes the forger's history to the log's
invariant alone (the forging step's own check set aside): on today's server
nothing is taken and the program passes; on one that takes the history
(mutant FG1, scripts/mutants.py) the invariant is what fails.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.vault.team_log_local import TeamLogMixin
from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)

PROGRAMS = (
    "TeamLogMachine-r13-tl4-handover-signs-the-record-a-forger-signed",
    "TeamLogMachine-r13-d10-handover-signs-the-record-a-forger-signed",
)
STOLEN = "stolen admin key, second admin on the way"


def _copies(machine) -> dict[str, list[dict]]:
    copies = {"the server": machine._server_log()}
    for name, vault in machine._log_vaults():
        copies[name] = [{"body": r["body"], "sig": r["sig"]}
                        for r in vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")]
    return copies


def _server_rows(records: list[dict]) -> list[dict]:
    rows = []
    for seq, record in enumerate(records):
        body = teamlog.parse_body(record["body"])
        rows.append({"seq": seq, "prev": body["prev"], "hash": teamlog.record_hash(record), "body": record["body"],
                     "sig": record["sig"], "author": body["author"], "created_at": 0})
    return rows


def _the_server_log_is_refused_with(machine, records: list[dict]) -> None:
    """The server's log invariant fails on ``records`` as the server's log."""
    storage = machine.db._storage
    kept = storage.get("team_log", [])
    storage["team_log"] = _server_rows(records)
    try:
        with pytest.raises(AssertionError, match="the server stored a forged record"):
            machine.the_server_log_follows_the_rules()
    finally:
        storage["team_log"] = kept


def _a_device_copy_is_refused_with(machine, record: dict) -> str:
    """The devices' invariant fails on ``record`` on top of the copy of a
    device that holds the log it continues. The device's name."""
    body = teamlog.parse_body(record["body"])
    name, vault = next(
        (name, dev.vault) for name, dev in sorted(machine.devices.items())
        if (row := dev.vault.db.fetchone("SELECT seq, hash FROM team_log ORDER BY seq DESC LIMIT 1")) is not None
        and (row["seq"], row["hash"]) == (body["seq"] - 1, body["prev"]))
    vault.db.begin()
    try:
        vault.db.execute("INSERT INTO team_log (seq, body, sig, hash) VALUES (?, ?, ?, ?)",
                         (body["seq"], record["body"], record["sig"], teamlog.record_hash(record)))
        with pytest.raises(AssertionError, match=f"{name} holds a forged log record"):
            TeamLogMachine._holds_one_log(machine, False)
    finally:
        vault.db.rollback()
    return name


def _replay(program_name: str, monkeypatch, quiet: bool = False) -> dict:
    seen: dict = {}
    made_from_changes = TeamLogMixin._indexed_team_log_records

    def a_device_makes_records(client, changes):
        state = client.team_state()
        made = made_from_changes(client, changes)
        for _index, record in made:
            seen["made"].setdefault(teamlog.record_hash(record), {
                "account": client._user_id,
                "admin": state is not None and teamlog.is_admin(state, client._user_id),
                "head": state.head_hash if state is not None else None,
                "looks": len(seen["held"]),
            })
        return made

    monkeypatch.setattr(TeamLogMixin, "_indexed_team_log_records", a_device_makes_records)

    class Watched(TeamLogMachine):
        def _forge_history(self, local, user_id, kind):
            records = super()._forge_history(local, user_id, kind)
            if kind == STOLEN:
                assert not seen["forged"], "the program forges with the stolen key twice"
                seen["forged"] = records[len(local):]
                seen["history"] = records
                seen["forger"] = user_id
            return records

        def _holds_one_log(self, settled):
            hashes = {teamlog.record_hash(r) for r in seen["forged"]}
            if hashes and not seen["caught_before"]:
                assert hashes <= self.forged
                _the_server_log_is_refused_with(self, seen["history"])
                seen["caught_before"] = ["the server", _a_device_copy_is_refused_with(self, seen["forged"][0])]
            seen["held"].append({
                name: [h for h in map(teamlog.record_hash, records) if h in hashes]
                for name, records in _copies(self).items()})
            super()._holds_one_log(settled)

        def teardown(self):
            try:
                if seen["forged"]:
                    seen["admin"] = self._admin_user_id()
                    seen["server"] = self._server_log()
                    _the_server_log_is_refused_with(self, seen["history"])
                    seen["caught_after"] = True
            finally:
                super().teardown()

    class Quiet(Watched):
        """The forging step's own check ('the server took ...') set aside.
        Only for a program that forges through operator_loses_the_log's race:
        as a step of its own the rule is the machine's function, and this
        plain method would hide it."""

        def member_forges_a_restore_of_the_lost_log(self, data, kind, path):
            seen["forged_by_the_race"] = True
            try:
                TeamLogMachine.member_forges_a_restore_of_the_lost_log(self, data, kind, path)
            except AssertionError as exc:
                if "the server took" not in str(exc):
                    raise
                seen["took"] = True  # left to the invariants that follow the step

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == program_name)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.clear()
        seen.update(forged=[], made={}, held=[], caught_before=[], caught_after=False, took=False,
                    forged_by_the_race=False)
        property_seeds._run_program(Quiet if quiet else Watched, program)

    once()
    return seen


@pytest.mark.parametrize("program", PROGRAMS)
def test_the_record_is_the_admins_own_once_its_device_signs_it(loopback_server, monkeypatch, program):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen = _replay(program, monkeypatch)
    assert len(seen["forged"]) == 2, "the program no longer forges with the admin's stolen key"
    appointment, demotion = seen["forged"]
    both = teamlog.record_hash(appointment)
    # The record a device made too: the admin's appointment of the forger,
    # made by a device of the admin's account from its own change, on the
    # head the record follows, where that account is the admin.
    body = teamlog.parse_body(appointment["body"])
    assert (body["type"], body["author"], body["data"]) == (
        "member.role", seen["admin"], {"user_id": seen["forger"], "role": "admin"}), body
    assert both in seen["made"], "no device made the record the forger signed with the stolen key"
    made = seen["made"][both]
    assert (made["account"], made["admin"], made["head"]) == (seen["admin"], True, body["prev"]), made
    # Nobody held it before that: the refused upload left it nowhere.
    assert made["looks"] > 0
    for look in seen["held"][:made["looks"]]:
        assert not any(look.values()), look
    # It is in the server's log at the end, where the rules take it from its author.
    hashes = [teamlog.record_hash(r) for r in seen["server"]]
    assert both in hashes
    before = teamlog.replay(seen["server"][:hashes.index(both)])
    assert teamlog.is_admin(before, body["author"]) and teamlog.replay(seen["server"]) is not None
    # The forger's own record (it demotes the admin) no device made and no copy ever held.
    other = teamlog.record_hash(demotion)
    assert teamlog.parse_body(demotion["body"])["author"] == seen["forger"]
    assert other not in seen["made"]
    for look in seen["held"]:
        assert not any(other in held for held in look.values()), look


@pytest.mark.parametrize("program", PROGRAMS)
def test_the_oracle_still_calls_the_forgers_records_forged(loopback_server, monkeypatch, program):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen = _replay(program, monkeypatch)
    # Before a device signed it: the forger's history as the server's log, and
    # its first record on top of a device's copy, each failed its invariant.
    assert seen["caught_before"] and seen["caught_before"][0] == "the server", seen["caught_before"]
    assert seen["caught_before"][1] in ("A", "B", "C"), seen["caught_before"]
    # After: the forger's whole history as the server's log still fails (its
    # second record is the forger's alone).
    assert seen["caught_after"]


def test_a_forgers_history_the_server_took_fails_the_log_invariant(loopback_server, monkeypatch):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen = _replay(PROGRAMS[1], monkeypatch, quiet=True)
    assert seen["forged_by_the_race"] and len(seen["forged"]) == 2
    # (A server that took it fails the_server_log_follows_the_rules inside the replay.)
    assert not seen["took"], "the server took the forger's history and the log's invariant let it pass"
