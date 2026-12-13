"""R13 reseed-authority (triage d13-sae1, "out of scope, for the operator"):
a reseed from a device behind must not undo a removal another device holds.

The admin's device B removed m6 (the server's log held the removal) and m7
(removal landed, its re-key pending). The server lost its database and the
admin's device A, which had not pulled either removal, reseeded it from its
older log. B's 'sezam pull --full-resync' (step 3 of the recovery) was
refused on the device for the pending re-key, before it asked the server
anything: B never put back the records the server had lost. m6 and m7
rejoined as members, A granted m6 a folder from its older log, and m6 read
what C wrote there after B had removed it.

A refused full resync now first puts back the team log records the server
lost (log_put_back.full_resync_refusal), onto a server log that is a prefix
of the device's copy. The removed members' rejoins are then refused and
nothing is sealed for them.

What stays (docs/ZNAME_OBMEDZENIA.md, an operator decision): the window
before B reaches the reseeded server at all, and, once an admin with the
older log changed the team there (the server's log forks from B's), until
B's full resync and the push after it make the removal again with its
re-key (the second test pins that way out).
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import revocation
from sezam.vault.rekey_abandon import abandon_pending_rekey
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401  (fixture)

# R13 random deep run d13-sae1, its minimal program (harness d13-sae1-min).
STEPS = [
    {"rule": "revoke", "args": {"failure": None}, "draws": [["device", "index", 1], ["member", "index", 0]]},
    {"rule": "revoke", "args": {"failure": "before"}, "draws": [["device", "index", 1], ["member", "index", 0]]},
    {"rule": "operator_loses_the_server_and_a_device_reseeds", "args": {}, "draws": [["reseeder", "index", 0]]},
    {"rule": "connect_another_device", "args": {}, "draws": []},
    {"rule": "create_entry", "args": {}, "draws": [["device", "index", 2], ["folder", "index", 0]]},
    {"rule": "push", "args": {"failure": None}, "draws": [["device", "index", 2]]},
    {"rule": "grant", "args": {"access": "write"},
     "draws": [["device", "index", 0], ["member", "index", 0], ["folder", "index", 0]]},
]
PROGRAM = {"name": "d13-sae1-min", "target": "SecondAdminMachine", "file": "test_sync_state_machine.py"}


def _run(steps, check, settle=True):
    """``settle``: False when ``check`` acted outside the machine's model
    (its own asserts judge then); the devices are still locked and removed."""
    seen = {}

    class Run(SecondAdminMachine):
        def teardown(self):
            try:
                check(self)
                seen["done"] = True
            finally:
                if not settle:
                    self._settle = lambda *_a, **_k: None
                    self._check_new_device_matches = self._withhold_archives_from_a_new_device = lambda: None
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, dict(PROGRAM, steps=steps))

    once()
    assert seen.get("done")


def _removed(machine) -> dict[str, str]:
    """The members B's confirmed log removed: user id -> name."""
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in machine.devices["B"].vault.db.fetchall(
        "SELECT body, sig FROM team_log ORDER BY seq")])
    return {u: m.name for u, m in machine.members.items() if u in state.members and not state.members[u].active}


def _live_envelopes_for(machine, user_id: str) -> list[dict]:
    return [o for o in machine.db._storage.get("vault_objects", [])
            if o["object_type"] == "envelope" and o.get("target_user_id") == user_id and not o.get("is_deleted")]


def _server_state(machine):
    return teamlog.replay(machine._server_log())


def test_a_refused_full_resync_puts_back_the_removals_before_members_rejoin(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server

    def check(machine):
        removed = _removed(machine)
        assert sorted(removed.values()) == ["m6", "m7"], "B's log no longer holds both removals (the premise)"
        state = _server_state(machine)
        for user_id, name in removed.items():
            assert not state.members[user_id].active, (
                f"the reseeded server's log names {name} a member although B removed it\n" + machine._trace())
            assert machine._member_status(user_id) != "active", f"{name} rejoined the reseeded server"
            assert not _live_envelopes_for(machine, user_id), f"{name} holds a live envelope"
        # A, which reseeded from its older log, shares the folder with m6:
        # refused, nothing is sealed for it.
        m6 = next(u for u, n in removed.items() if n == "m6")
        folder = machine._folders("A")[0]
        try:
            revocation.grant_member(machine.devices["A"].vault, machine.devices["A"].client, m6, folder,
                                    "write", confirm_fingerprint=lambda _fp: True)
        except (ValueError, RuntimeError):
            pass
        assert not _live_envelopes_for(machine, m6), "A sealed a folder key for the member B removed"
        assert not _server_state(machine).access.get(folder, {}).get(m6)

    _run(STEPS[:3], check)


def test_once_the_server_log_forks_the_full_resync_and_push_make_the_removal_again(loopback_server, monkeypatch):  # noqa: F811
    """B is offline during the recovery (the window: m6 and m7 rejoin, A
    grants m6 write). B's own way out then ends m6's access: its pull meets
    the server that went back; the full resync (after abandon-rekey, which
    the refusal names) follows the server's forked log and queues B's lost
    removals again; the push sends them with the re-key. m6 is revoked, its
    envelope withdrawn, and what is written after it is under a key m6 never
    got. Nothing B sends in between is sealed for m6."""
    SecondAdminMachine.server = loopback_server

    def check(machine):
        removed = _removed(machine)
        m6 = next(u for u, n in removed.items() if n == "m6")
        b = machine.devices["B"]
        folder = next(f for f, users in _server_state(machine).access.items() if users.get(m6) == "write")
        old_key = teamlog.current_key(_server_state(machine), folder)
        assert machine._member_status(m6) == "active" and _live_envelopes_for(machine, m6), "the window's premise"
        before = {o["id"] for o in _live_envelopes_for(machine, m6)}

        assert b.client.pull().get("rollback_warning")  # the server went back; B is told the way out
        blocker = b.client.full_resync_blocker()
        assert blocker and "abandon-rekey" in blocker
        abandon_pending_rekey(b.client)
        b.client.full_resync(confirmed=True)
        assert {o["id"] for o in _live_envelopes_for(machine, m6)} == before, "B sealed for the member it removed"
        revocation.push_with_queued_revocations(b.vault, b.client)

        state = _server_state(machine)
        for user_id, name in removed.items():
            assert not state.members[user_id].active, f"B's removal of {name} did not come back"
            assert machine._member_status(user_id) == "revoked"
            assert not _live_envelopes_for(machine, user_id), f"{name} keeps a live envelope"
        new_key = teamlog.current_key(state, folder)
        assert new_key != old_key, "the folder m6 could read was not re-keyed"
        assert not any(o.get("target_user_id") == m6 and o.get("parent_ref") == new_key
                       for o in machine.db._storage.get("vault_objects", []) if o["object_type"] == "envelope")

        # What A writes there afterwards goes under the new key.
        a = machine.devices["A"]
        if a.client.pull().get("rollback_warning"):
            a.client.full_resync(confirmed=True)
        entry = a.vault.create_entry(folder, "after-the-removal", [{"key": "k", "value": "v"}])
        a.client.push()
        stored = next(o for o in machine.db._storage["vault_objects"] if o["id"] == entry)
        payload = bytes(stored["payload"])
        payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
        assert bytes_to_ulid(parse_envelope(payload).dek_id) == new_key, (
            "written after the removal under a key m6 holds")

    from sezam.vault import log_put_back

    # B is offline during the recovery: its refused full resync reaches no server.
    original = log_put_back.put_back_lost_team_log
    offline = {"B": True}
    monkeypatch.setattr(log_put_back, "put_back_lost_team_log",
                        lambda client: None if offline["B"] else original(client))

    def check_after_the_window(machine):
        offline["B"] = False  # B is back
        try:
            check(machine)
        finally:
            offline["B"] = True

    _run(STEPS, check_after_the_window, settle=False)


def test_back_after_the_recovery_its_refused_cli_full_resync_ends_the_rejoined_members(
        loopback_server, monkeypatch):  # noqa: F811
    """B is offline during the recovery (m6 and m7 rejoin), then follows step
    3: 'sezam pull --full-resync' is refused for the pending re-key, and the
    refusal puts back B's removals first (the server's log is still a prefix
    of B's). The rejoined members are revoked again and hold no envelope."""
    from click.testing import CliRunner

    from sezam import cli
    from sezam.vault import log_put_back

    SecondAdminMachine.server = loopback_server
    original = log_put_back.put_back_lost_team_log
    offline = {"B": True}
    monkeypatch.setattr(log_put_back, "put_back_lost_team_log",
                        lambda client: None if offline["B"] else original(client))

    def check(machine):
        offline["B"] = False
        try:
            removed = _removed(machine)
            assert all(machine._member_status(u) == "active" for u in removed), "the window's premise: they rejoined"
            b = machine.devices["B"]
            with monkeypatch.context() as patch:
                patch.setattr(cli, "_open_vault", lambda: b.vault)
                patch.setattr(cli, "_unlock_vault", lambda vault: None)
                patch.setattr(b.vault, "lock", lambda: None)
                result = CliRunner().invoke(cli.main, ["pull", "--full-resync"], input="y\n")
            assert result.exit_code == 1 and "abandon-rekey" in result.output, result.output
            state = _server_state(machine)
            for user_id, name in removed.items():
                assert not state.members[user_id].active, f"B's refused full resync did not put back {name}'s removal"
                assert machine._member_status(user_id) == "revoked", name
                assert not _live_envelopes_for(machine, user_id), f"{name} holds a live envelope"
        finally:
            offline["B"] = True

    _run(STEPS[:3], check, settle=False)


def test_the_cli_refusal_puts_back_the_log_under_the_sync_lock(loopback_server, monkeypatch):  # noqa: F811
    """INV-6 (R16-M3, R17-L): 'sezam pull --full-resync' calls the put-back
    outside SyncClient.full_resync's hold. Its restore (and the local writes
    after it) must still run under the vault's sync lock, or a push of
    another process (its own put-back, a rotation reading the identity
    continuation, a queued team change) races it (review 1 of the package,
    B1)."""
    from click.testing import CliRunner

    from sezam import cli
    from sezam.vault import log_put_back, oplock
    from sezam.vault.sync_client import SyncClient

    SecondAdminMachine.server = loopback_server
    original = log_put_back.put_back_lost_team_log
    offline = {"B": True}
    monkeypatch.setattr(log_put_back, "put_back_lost_team_log",
                        lambda client: None if offline["B"] else original(client))
    seen = []
    request = SyncClient._request

    def spy(self, method, path, *args, **kwargs):
        if path.startswith("/api/team-log"):
            seen.append((method, path, oplock.holds_sync(self._db.path)))
        return request(self, method, path, *args, **kwargs)

    def check(machine):
        offline["B"] = False
        try:
            b = machine.devices["B"]
            with monkeypatch.context() as patch:
                patch.setattr(SyncClient, "_request", spy)
                patch.setattr(cli, "_open_vault", lambda: b.vault)
                patch.setattr(cli, "_unlock_vault", lambda vault: None)
                patch.setattr(b.vault, "lock", lambda: None)
                result = CliRunner().invoke(cli.main, ["pull", "--full-resync"], input="y\n")
            assert result.exit_code == 1 and "abandon-rekey" in result.output, result.output
            assert not oplock.holds_sync(b.vault.db.path), "the refusal left the sync lock held"
            removed = _removed(machine)
            state = _server_state(machine)
            assert all(not state.members[u].active for u in removed), "the refusal put nothing back (the premise)"
        finally:
            offline["B"] = True

    _run(STEPS[:3], check, settle=False)
    restores = [s for s in seen if s[0] == "POST"]
    assert restores, f"the refusal posted no restore (the premise): {seen}"
    assert all(held for _m, _p, held in seen), f"a team-log request of the refusal without the sync lock: {seen}"
