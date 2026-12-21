"""R13 deep run d15-sa: the re-key the server took while its team log records were lost.

Program (SecondAdminMachine, 11 steps, deep run on 8d7f1a7): A shares team
folder F1 with m7 (write) and m6 (read). B, the admin's second desktop,
removes m7; the server takes the removal and the re-key of F1 (K1 -> K2,
m6's envelope of K1 withdrawn, one of K2 sealed for m6), but the reply is
lost. The server then loses its team log and A puts its own copy back,
which ends before B's member.remove and folder.key. B's batch is later
closed as sent (the server holds K2), so those records never came back:

- the log named K1 current and m7 a writer of F1 while the server's F1
  copies were sealed with K2: every device refused them ('sealed with a key
  the team log does not know') and m6 lost the folder (its K1 envelope was
  withdrawn, its K2 envelope held until the log knows K2);
- A handed the admin role to m6, m6 removed m7 and had to re-key K1, which it
  could not open: every sync of m6 raised CryptoError 'No authorized team
  envelope opens this key' (x1: m6 could not sync for good).

Now the admin's push puts the lost records back (lost_rekey_record) from what
this account made: its own key K2, whose archive opens to exactly the log's
current key of F1, and the removal tag in that archive (m7). The handover
then goes out on a log that knows K2; m6 opens F1 again and re-keys as admin.
"""

from __future__ import annotations

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam import teamlog
from sezam.models import new_ulid
from sezam.vault import pending_states, team_migration
from sezam.vault.reseal_plan import confirmed_team
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401  (fixture)
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)

STEPS = [
    {"rule": "push", "args": {"failure": None}, "draws": [["device", "index", 0]]},
    {"rule": "member_write", "args": {"op": "add folder"}, "draws": [["member", "index", 0]]},
    {"rule": "member_write", "args": {"op": "add folder"}, "draws": [["member", "index", 0]]},
    {"rule": "grant", "args": {"access": "read"},
     "draws": [["device", "index", 0], ["member", "index", 0], ["folder", "index", 0]]},
    {"rule": "revoke", "args": {"failure": "after"}, "draws": [["device", "index", 1], ["member", "index", 1]]},
    {"rule": "operator_loses_the_log", "args": {"path": "restore", "race": "grant self"},
     "draws": [["forger", "index", 0]]},
    {"rule": "ai_on", "args": {}, "draws": [["device", "index", 1]]},
    {"rule": "server_lies_into_full_resync", "args": {"old_wraps": True, "trigger": "gone"},
     "draws": [["device", "index", 0]]},
    {"rule": "server_lies_into_full_resync", "args": {"old_wraps": True, "trigger": "gone"},
     "draws": [["device", "index", 0]]},
    {"rule": "member_write", "args": {"op": "add folder"}, "draws": [["member", "index", 1]]},
    {"rule": "second_admin_revokes", "args": {"failure": "before"},
     "draws": [["admin", "index", 0], ["member", "index", 0]]},
]
PROGRAM = {"name": "d15-sa", "file": "test_sync_state_machine.py", "target": "SecondAdminMachine", "steps": STEPS}


def _run(machine_class, check) -> None:
    seen = {}

    class Run(machine_class):
        def teardown(self):
            try:
                check(self)
                seen["done"] = True
            finally:
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, PROGRAM)

    once()
    assert seen.get("done")


def _records(machine) -> list[dict]:
    return [teamlog.parse_body(r["body"]) for r in machine._server_log()]


def test_the_admin_puts_back_its_re_key_the_lost_log_took_and_every_device_syncs(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server

    def check(machine):
        admin = machine._admin_user_id()
        m6, m7 = sorted(machine.members, key=lambda u: machine.members[u].name)
        records = _records(machine)
        kinds = [(r["type"], r["author"], r["data"].get("user_id")) for r in records]
        handover = kinds.index(("member.role", admin, m6))
        # B's two records, signed again by the admin account before the handover.
        removal = kinds.index(("member.remove", admin, m7))
        assert removal < handover
        rekey = records[removal + 1]
        assert rekey["type"] == "folder.key" and rekey["author"] == admin and rekey["data"]["gen"] == 1
        folder = rekey["data"]["folder"]
        state = teamlog.replay(machine._server_log())
        assert not state.members[m7].active
        # m7 holds nothing current: no live envelope of theirs on any current key.
        current = {teamlog.current_key(state, f) for f in state.folders}
        live = [o for o in machine.db._storage["vault_objects"]
                if o["object_type"] == "envelope" and not o.get("is_deleted") and o.get("target_user_id") == m7]
        assert not [o for o in live if o.get("parent_ref") in current]
        # m6 (admin, read access) opens the folder's current key and syncs.
        machine._member_sync(m6)
        machine.members[m6].vault.dek_mgr.unlock_dek(teamlog.current_key(
            confirmed_team(machine.members[m6].vault.db), folder))

    _run(SecondAdminMachine, check)


def test_only_this_accounts_own_re_key_of_the_current_key_goes_back(loopback_server, monkeypatch):  # noqa: F811
    """What the put-back relies on, checked on A right before its handover."""
    from sezam.vault import lost_rekey_record

    SecondAdminMachine.server = loopback_server
    real = team_migration.hand_over_admin
    checked = {}

    def hand_over_admin(vault, client, user_id, confirm=None):
        if not checked:
            checked.update(_guards(vault, client))
        return real(vault, client, user_id, confirm)

    def _guards(vault, client) -> dict:
        db, me = vault.db, client._user_id
        team = confirmed_team(db)
        successors = lost_rekey_record._own_successors(client, team)
        assert len(successors) == 1, successors
        [new_id] = successors
        [folder] = [f for f in team.folders if "write" in team.access.get(f, {}).values()]
        [m7] = [u for u, level in team.access[folder].items() if level == "write"]
        current = teamlog.current_key(team, folder)
        assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == [
            ["member.remove", {"user_id": m7}],
            ["folder.key", {"folder": folder, "dek_id": new_id, "prev_dek_id": current}],
        ]
        # A folder whose current key the archive does not open: nothing.
        for other in sorted(set(team.folders) - {folder}):
            assert lost_rekey_record._lost_rekey(client, team, other, me, successors) == []
        # The same key, its archive opening to another key than F1's current one.
        assert lost_rekey_record._lost_rekey(client, team, folder, me, {new_id: bytearray(32)}) == []
        # An envelope of the key for the member the re-key removed, or for an
        # account the log gives no access: the key never becomes current.
        for target in (m7, new_ulid()):
            envelope = new_ulid()
            db.execute(
                "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                "VALUES (?, ?, ?, ?, 'read', ?)", (envelope, new_id, target, me, b"x" * 80))
            try:
                assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
            finally:
                db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope,))
        # A re-key that removed nobody (a handover's, untagged archive): nothing,
        # the log does not owe it (the new admin's handover re-key comes again).
        tag = lost_rekey_record.archive_removed
        lost_rekey_record.archive_removed = lambda *_a: None
        try:
            assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
        finally:
            lost_rekey_record.archive_removed = tag
        # A key the server does not hold: nothing (the server's word only stops it).
        request = client._request
        monkeypatch.setattr(client, "_request", lambda method, path, body=None, auth=False: (
            {"objects": []} if path == "/api/objects/held" else request(method, path, body, auth=auth)))
        try:
            assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
        finally:
            monkeypatch.setattr(client, "_request", request)
        # A key this device's own pending batch still sends with its record.
        batch = pending_states.rekey_batch
        pending_states.rekey_batch = lambda _db: {"revoked_user_id": m7, "dek_map": {current: new_id}}
        try:
            assert new_id not in lost_rekey_record._own_successors(client, team)
        finally:
            pending_states.rekey_batch = batch
        return {"folder": folder}

    monkeypatch.setattr(team_migration, "hand_over_admin", hand_over_admin)
    _run(SecondAdminMachine, lambda machine: None)
    assert checked.get("folder")


def test_a_device_of_the_admin_puts_back_the_re_key_and_the_removal_a_lost_log_took(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """The same without the state machine: the laptop removes Carol (the
    folder's re-key); the server loses its log and the phone, whose copy ends
    before the removal, puts its copy back. The phone's next push makes the
    removal and the re-key again from the account's own key and archive."""
    import json

    from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _join, _log_keys, _lose_the_log, _reads
    from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
    from sezam.vault import revocation

    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    for member in (bob_id, carol_id):
        revocation.grant_member(laptop, laptop_client, member, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()  # the phone's copy of the log ends here
    assert revocation.revoke_member(laptop, laptop_client, carol_id) == 1
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]

    _lose_the_log(db)
    phone_client = _client(phone, url)
    phone_client.push()  # puts its shorter copy back
    phone_client.pull()
    assert key not in _log_keys(db)
    phone_client.push()
    assert key in _log_keys(db), "the phone made the lost re-key again"
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(db._storage["team_log"],
                                                                               key=lambda r: r["seq"])])
    assert not state.members[carol_id].active, "and the removal it made"
    assert teamlog.current_key(state, folder) == key
    assert not [o for o in db._storage["vault_objects"] if o["object_type"] == "envelope"
                and not o.get("is_deleted") and o.get("target_user_id") == carol_id and o.get("parent_ref") == key]
    _client(bob, url).pull()
    assert _reads(bob, folder) == ["ops-pw"]
    for client in (_client(laptop, url), _client(phone, url)):
        client.pull()
        client.push()
        assert not (pending_states.rekey_batch(client._db) or None)
        assert client.dirty_object_count() == 0
    assert [json.loads(r["body"])["type"] for r in db._storage["team_log"]].count("member.remove") == 1
    for vault in (laptop, phone, bob, carol):
        vault.lock()
