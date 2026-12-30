"""R13 deep run d15-sa: the re-key the server took while its team log records were lost.

Program (SecondAdminMachine, from a deep run on 8d7f1a7): A shares team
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

Review 1 B1: A revoked m6 after the loss (steps 1-7, then a revoke). B's lost
batch had sealed K2 to m6 while m6 was in; put back after m6's removal, K2
became F1's current key, A's own re-key K1 -> K3 was dropped as moved, and
the removed m6 held F1's current key for good. A folder the log (with the
queued changes) leaves waiting for anyone but the members the lost re-key
removed now gets only the proven member.remove back.
"""

from __future__ import annotations

import json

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
    {"rule": "pull", "args": {"failure": None}, "draws": [["device", "index", 0]]},
    {"rule": "member_write", "args": {"op": "add folder"}, "draws": [["member", "index", 1]]},
    {"rule": "second_admin_revokes", "args": {"failure": "before"},
     "draws": [["admin", "index", 0], ["member", "index", 0]]},
]
PROGRAM = {"name": "d15-sa", "file": "test_sync_state_machine.py", "target": "SecondAdminMachine", "steps": STEPS}
# Review 1 B1: steps 1-7, then A revokes m6 (read access to F1) with no failure.
REVOKE_AFTER_THE_LOSS = {
    "name": "d15-sa-r1", "file": "test_sync_state_machine.py", "target": "SecondAdminMachine",
    "steps": STEPS[:7] + [
        {"rule": "revoke", "args": {"failure": None}, "draws": [["device", "index", 0], ["member", "index", 0]]},
    ],
}


def _run(machine_class, check, program=PROGRAM) -> None:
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
        property_seeds._run_program(Run, program)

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


def test_the_key_that_re_key_replaced_is_sealed_to_nobody_again(loopback_server):  # noqa: F811
    """After A's download, before its next push: the log lets m6 and m7 read F1
    under K1 again and their envelopes of K1 are withdrawn. A holds the re-key
    and will put it back, so it makes no new envelope of K1 for them."""
    SecondAdminMachine.server = loopback_server
    pull = next(i for i, step in enumerate(STEPS) if step["rule"] == "pull")

    def check(machine):
        admin = machine._admin_user_id()
        db = machine.devices["A"].vault.db
        state = teamlog.replay(machine._server_log())
        readers = {(teamlog.current_key(state, folder), user) for folder in state.folders
                   for user, _pk, _level in teamlog.key_recipients(state, folder) if user != admin}
        replaced = {key for key, _user in readers}
        assert len(readers) == 2 and len(replaced) == 1, readers
        assert db.fetchone("SELECT 1 FROM deks WHERE id = ?", (*replaced,))
        assert not [row["user_id"] for row in db.fetchall(
            "SELECT user_id FROM access_envelopes WHERE dek_id = ? AND user_id != ?", (*replaced, admin))]

    _run(SecondAdminMachine, check, {**PROGRAM, "name": "d15-sa-pulled", "steps": STEPS[:pull + 1]})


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
        # An envelope of the key for the member the re-key removed (readmitted,
        # not left removed): nothing. For an account the log gives no access:
        # the key never becomes current; the proven removal goes back alone.
        for target, expected in ((m7, []), (new_ulid(), [["member.remove", {"user_id": m7}]])):
            envelope = new_ulid()
            db.execute(
                "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
                "VALUES (?, ?, ?, ?, 'read', ?)", (envelope, new_id, target, me, b"x" * 80))
            try:
                assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == expected
            finally:
                db.execute("DELETE FROM access_envelopes WHERE id = ?", (envelope,))
        # Review 1 B1: the folder waits for a re-key for a member the lost
        # re-key did not remove (removed since; the lost batch may have sealed
        # the new key to them, an envelope this vault no longer holds): the
        # key never becomes current; the proven removal goes back alone.
        waiting = teamlog.TeamState.from_core(json.loads(json.dumps(team.to_core())))  # a copy (deepcopy is self)
        waiting.stale[folder] = set(waiting.stale.get(folder, ())) | {new_ulid()}
        assert lost_rekey_record._lost_rekey(client, waiting, folder, me, successors) == [
            ["member.remove", {"user_id": m7}]]
        # A re-key that removed nobody (a handover's, untagged archive): nothing,
        # the log does not owe it (the new admin's handover re-key comes again).
        tag = lost_rekey_record.archive_removed
        lost_rekey_record.archive_removed = lambda *_a: None
        try:
            assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
        finally:
            lost_rekey_record.archive_removed = tag
        # A tag that names this account itself is no removal of anyone (an
        # admin never removes itself; the core would refuse the whole put-back).
        lost_rekey_record.archive_removed = lambda a, n, raw, u: u == me or tag(a, n, raw, u)
        try:
            assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == [
                ["member.remove", {"user_id": m7}],
                ["folder.key", {"folder": folder, "dek_id": new_id, "prev_dek_id": current}],
            ]
        finally:
            lost_rekey_record.archive_removed = tag
        # Review 3 B1: the tag counts only for the member this account's own
        # signed record of the re-key names. A record naming nobody (a
        # handover's names a former admin) or naming this account itself
        # (with a tag for it too): nothing.
        recorded = lost_rekey_record._own_rekey_removal
        assert recorded(client, new_id) == m7
        lost_rekey_record.archive_removed = lambda a, n, raw, u: u == me or tag(a, n, raw, u)
        try:
            for name in (None, me):
                lost_rekey_record._own_rekey_removal = lambda *_a, name=name: name
                assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == [], name
        finally:
            lost_rekey_record.archive_removed = tag
            lost_rekey_record._own_rekey_removal = recorded
        # Two own keys that both replaced the current key: which one was the
        # lost re-key is unknown, nothing is logged (the first one here opens
        # nothing, as an arbitrary pick would show).
        assert lost_rekey_record._lost_rekey(
            client, team, folder, me, {"0" * 26: bytearray(successors[new_id]), new_id: successors[new_id]}) == []
        # A key the server does not hold, holds only as a tombstone, or an
        # object of that id that is not a key: nothing (the server's word only
        # stops it; a tombstoned key logged current loses what is sealed below).
        request = client._request
        for held in ([], [{"id": new_id, "object_type": "dek", "is_deleted": True}],
                     [{"id": new_id, "object_type": "node"}]):
            monkeypatch.setattr(client, "_request", lambda method, path, body=None, auth=False, held=held: (
                {"objects": held} if path == "/api/objects/held" else request(method, path, body, auth=auth)))
            try:
                assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == [], held
            finally:
                monkeypatch.setattr(client, "_request", request)
        # What the push queues, with this device's queue as it is (captured,
        # not sent): the log as the queue leaves it decides.
        [m6] = [u for u, level in team.access[folder].items() if level == "read"]
        queued = []
        client.queue_team_changes = queued.append
        try:
            for pending, expected in (
                # Review 1 B1: m6's removal waits in the queue and B's lost
                # batch sealed the new key to m6: the key never becomes
                # current; only the proven removal of m7 goes back (the
                # revocation re-key from the current key covers both).
                ([["member.remove", {"user_id": m6}]], [[["member.remove", {"user_id": m7}]]]),
                # m7's removal already queued: removed once, the re-key goes back.
                ([["member.remove", {"user_id": m7}]],
                 [[["folder.key", {"folder": folder, "dek_id": new_id, "prev_dek_id": current}]]]),
                # A folder.key of F1 queued: the lost re-key never goes over it.
                ([["folder.key", {"folder": folder, "dek_id": new_ulid(), "prev_dek_id": current}]], []),
            ):
                client.pending_team_changes = lambda pending=pending: pending
                queued.clear()
                lost_rekey_record.put_back_lost_own_rekeys(client)
                assert queued == expected, pending
            # Not on a log this device does not trust (its queue is refused).
            client.pending_team_changes = lambda: []
            client.team_log_trusted = lambda *_a: False
            queued.clear()
            assert lost_rekey_record.put_back_lost_own_rekeys(client) == 0 and queued == []
        finally:
            for name in ("queue_team_changes", "pending_team_changes", "team_log_trusted"):
                client.__dict__.pop(name, None)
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


def test_a_revoke_after_the_loss_keeps_the_lost_key_from_becoming_current(loopback_server):  # noqa: F811
    """Review 1 B1: A revokes m6 after the loss. The lost key K2 (sealed to
    m6 by B's lost batch) never becomes F1's current key; m7's removal goes
    back and A's revocation re-key covers both: neither holds F1's key."""
    SecondAdminMachine.server = loopback_server

    def check(machine):
        admin = machine._admin_user_id()
        records = _records(machine)
        kinds = [(r["type"], r["data"].get("user_id")) for r in records]
        removed = {user_id for kind, user_id in kinds if kind == "member.remove"}
        assert removed == set(machine.members), kinds  # m6 (A's revoke) and m7 (put back)
        first_removal = min(i for i, (kind, _) in enumerate(kinds) if kind == "member.remove")
        last_removal = max(i for i, (kind, _) in enumerate(kinds) if kind == "member.remove")
        before = teamlog.replay(machine._server_log()[:first_removal])
        state = teamlog.replay(machine._server_log())
        shared = [f for f in before.folders if removed & set(before.access.get(f, {}))]
        assert shared
        for folder in shared:
            # The folder's current key was made after both removals, by the admin.
            [last] = [r for r in records if r["type"] == "folder.key" and r["data"]["folder"] == folder][-1:]
            assert records.index(last) > last_removal and last["author"] == admin
            assert not state.stale.get(folder)
        current = {teamlog.current_key(state, f) for f in state.folders}
        live = [o for o in machine.db._storage["vault_objects"]
                if o["object_type"] == "envelope" and not o.get("is_deleted")
                and o.get("target_user_id") in machine.members and o.get("parent_ref") in current]
        assert not live, live

    _run(SecondAdminMachine, check, REVOKE_AFTER_THE_LOSS)


def test_a_device_of_the_admin_puts_back_the_re_key_and_the_removal_a_lost_log_took(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """The same without the state machine: the laptop removes Carol (the
    folder's re-key); the server loses its log and the phone, whose copy ends
    before the removal, puts its copy back. The phone's next push makes the
    removal and the re-key again from the account's own key and archive."""

    from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _log_keys, _lose_the_log, _reads
    from tests.restored_team import _join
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


def _a_forged_removal_tag(server, tmp_path, monkeypatch, opens=False):  # noqa: F811
    """Review 2 B1 (attack). The laptop removes Carol and re-keys the folder
    (K1 -> K2); Bob (read access) holds K2 through his envelope. Bob signs a
    dek_archive under K2 whose id is Dave's removal tag (keyed by K2, which
    Bob holds), with a garbage payload; a lying server stores it after losing
    its log. The phone puts its shorter copy of the log back and pulls Bob's
    archive; its next push runs the put-back.

    ``opens``: Bob's archive wraps K1 under K2 (Bob opens K1 from the real
    archive), and the server serves it instead of the real one."""
    import base64

    from sezam.crypto.aead import decrypt_dek_wrap, encrypt_dek_wrap
    from sezam.models import ulid_to_bytes

    from sezam.vault import revocation
    from sezam.vault.dek import removal_archive_id
    from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _lose_the_log
    from tests.restored_team import _join
    from tests.test_rollback_commit_token_sm7 import _folder, _two_devices

    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    dave_id, dave = _join(url, laptop_client, tmp_path, monkeypatch, "dave")
    for member in (bob_id, carol_id):
        revocation.grant_member(laptop, laptop_client, member, folder, confirm_fingerprint=lambda _fp: True)
    other = laptop.create_node("G", None)
    laptop_client.push()
    revocation.grant_member(laptop, laptop_client, dave_id, other, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()  # the phone's copy of the log ends here
    assert revocation.revoke_member(laptop, laptop_client, carol_id) == 1
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    bob_client = _client(bob, url)
    bob_client.pull()
    k2 = bob.dek_mgr.unlock_dek(key)  # Bob holds the new key through his envelope
    forged_id = removal_archive_id(key, bytes(k2), dave_id)
    [real] = [o for o in db._storage["vault_objects"]
              if o["object_type"] == "dek_archive" and o.get("parent_ref") == key]
    payload = b"x" * 72
    if opens:
        k1 = decrypt_dek_wrap(envelope_blob=bytes(real["payload"]), wrapping_key=bytes(k2),
                              dek_archive_id=ulid_to_bytes(real["id"]), version=1)
        payload = encrypt_dek_wrap(dek_to_wrap=bytes(k1), wrapping_key=bytes(k2), wrapping_key_id=ulid_to_bytes(key),
                                   dek_archive_id=ulid_to_bytes(forged_id))
    forged = bob_client._make_sync_object(
        id=forged_id, object_type="dek_archive", payload=payload, parent_ref=key, version=1)

    _lose_the_log(db)
    # The lying server stores Bob's signed archive, as it would an admin's.
    row = dict(real)
    row.update(
        id=forged_id, payload=base64.b64decode(forged["payload"]), payload_hash=forged["payload_hash"],
        client_signature=bytes.fromhex(forged["signature"]), signature_user_id=bob_id, owner_id=bob_id,
        commit_seq=max(o.get("commit_seq") or 0 for o in db._storage["vault_objects"]) + 1,
    )
    db._storage["vault_objects"].append(row)
    if opens:
        db._storage["vault_objects"].remove(real)
    phone_client = _client(phone, url)
    phone_client.push()  # puts its shorter copy back
    phone_client.pull()
    assert ({forged_id} if opens else {real["id"], forged_id}) == {
        r["id"] for r in phone.db.fetchall("SELECT id FROM dek_archive WHERE replaced_by = ?", (key,))}
    return {
        "db": db, "folder": folder, "key": key, "phone": phone, "phone_client": phone_client,
        "bob": bob, "bob_client": bob_client, "carol_id": carol_id, "dave_id": dave_id,
        "forged_id": forged_id, "real_id": real["id"], "vaults": (laptop, phone, bob, carol, dave),
    }


def test_a_member_holding_the_new_key_cannot_make_the_admin_remove_anyone(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """The phone's put-back removes Carol (its own tag) and nobody else: Dave
    stays active, and K2 becomes the folder's current key."""
    from tests.test_r13_rotation_meets_a_key_the_log_lost import _log_keys, _reads

    case = _a_forged_removal_tag(server, tmp_path, monkeypatch)
    db, folder, key = case["db"], case["folder"], case["key"]
    case["phone_client"].push()
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(db._storage["team_log"],
                                                                               key=lambda r: r["seq"])])
    assert state.members[case["dave_id"]].active, "Bob's forged tag removed Dave"
    assert not state.members[case["carol_id"]].active, "the admin's own removal goes back"
    assert teamlog.current_key(state, folder) == key and key in _log_keys(db)
    removals = [json.loads(r["body"])["data"]["user_id"] for r in db._storage["team_log"]
                if json.loads(r["body"])["type"] == "member.remove"]
    assert removals == [case["carol_id"]]
    case["bob_client"].pull()
    assert _reads(case["bob"], folder) == ["ops-pw"]
    for vault in case["vaults"]:
        vault.lock()


def test_a_removal_tag_counts_only_for_the_member_this_accounts_own_record_names(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """The phone holds both archives of K2: the real one (Carol's tag) and
    Bob's (Dave's tag, garbage payload). Whoever signed an archive here, its
    tag only links K2 to a member: the admin's own signed record of the re-key
    names Carol, so only Carol's removal and K2 go back."""
    from sezam.vault import lost_rekey_record

    case = _a_forged_removal_tag(server, tmp_path, monkeypatch)
    phone, client, folder, key = case["phone"], case["phone_client"], case["folder"], case["key"]
    assert lost_rekey_record._own_rekey_removal(client, key) == case["carol_id"]
    team = confirmed_team(phone.db)
    successors = lost_rekey_record._own_successors(client, team)
    expected = [
        ["member.remove", {"user_id": case["carol_id"]}],
        ["folder.key", {"folder": folder, "dek_id": key, "prev_dek_id": teamlog.current_key(team, folder)}],
    ]
    try:
        assert lost_rekey_record._lost_rekey(client, team, folder, client._user_id, successors) == expected
    finally:
        for raw in successors.values():
            raw[:] = bytes(len(raw))
    for vault in case["vaults"]:
        vault.lock()


def test_a_forged_archive_that_opens_removes_nobody(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """Bob's archive wraps K1 under K2 as the real one does (Bob opens K1 from
    the real archive), and the lying server serves it in the real one's place:
    it is the only archive of K2 the phone holds and it opens to the log's
    current key. Its tag names Dave and the admin's own record of the re-key
    names Carol, so it proves nothing this account did: nobody is removed and
    the lost re-key does not go back on Bob's word."""
    case = _a_forged_removal_tag(server, tmp_path, monkeypatch, opens=True)
    db = case["db"]
    case["phone_client"].push()
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(db._storage["team_log"],
                                                                               key=lambda r: r["seq"])])
    assert state.members[case["dave_id"]].active, "Bob's forged tag removed Dave"
    assert not [r for r in db._storage["team_log"] if json.loads(r["body"])["type"] == "member.remove"]
    assert teamlog.current_key(state, case["folder"]) != case["key"]
    for vault in case["vaults"]:
        vault.lock()


def test_a_reseed_and_a_new_admin_device_never_remove_the_member_a_forged_tag_names(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """Review 3 B1 (attack). Bob's archive opens (K1 under K2, Dave's tag) and
    the lying server serves it in the real one's place: the phone records it
    as Bob's and puts nothing back. The server then loses its database and
    the admin reseeds from the phone (the way out the rollback error names):
    the reseed re-sends Bob's archive under the admin's own signature. A new
    admin device (the tablet) pulls only that copy, so nothing there says
    Bob made it. The tag counts only for the member the admin's own signed
    record of the re-key names (Carol), which Bob cannot make: Dave stays
    active. The laptop, which made the re-key, follows the documented way out
    (a full resync) and its push puts Carol's removal and the re-key back."""
    from sezam import cli
    from sezam.vault.reseed import reseed_server
    from tests.restored_team import _wipe
    from tests.test_integration_client_server import PASSWORD, _vault

    case = _a_forged_removal_tag(server, tmp_path, monkeypatch, opens=True)
    url, db = server
    phone, folder, key = case["phone"], case["folder"], case["key"]
    admin_id = phone.db.get_meta("user_id")

    def log():
        return teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in sorted(db._storage["team_log"],
                                                                                  key=lambda r: r["seq"])])

    case["phone_client"].push()
    assert log().members[case["dave_id"]].active and log().members[case["carol_id"]].active
    _wipe(db)
    reseed_server(phone, url, PASSWORD)
    [archive] = [o for o in db._storage["vault_objects"]
                 if o["object_type"] == "dek_archive" and o.get("parent_ref") == key]
    assert archive["id"] == case["forged_id"] and archive["signature_user_id"] == admin_id, "re-signed by the reseed"

    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    tablet_client = _client(tablet, url)
    tablet_client.pull()
    tablet_client.push()
    state = log()
    assert state.members[case["dave_id"]].active, "Bob's forged tag removed Dave"
    assert not [r for r in db._storage["team_log"] if json.loads(r["body"])["type"] == "member.remove"]

    laptop = case["vaults"][0]
    laptop_client = _client(laptop, url)
    laptop_client.full_resync(confirmed=True)
    laptop_client.push()
    for client in (tablet_client, _client(phone, url), laptop_client):
        client.pull()
        client.push()
    state = log()
    assert state.members[case["dave_id"]].active, "Bob's forged tag removed Dave"
    assert not state.members[case["carol_id"]].active, "the admin's own removal goes back"
    assert teamlog.current_key(state, folder) == key and not state.stale.get(folder)
    removals = [json.loads(r["body"])["data"]["user_id"] for r in db._storage["team_log"]
                if json.loads(r["body"])["type"] == "member.remove"]
    assert removals == [case["carol_id"]]
    for vault in (*case["vaults"], tablet):
        vault.lock()


def test_the_removal_counts_only_from_the_first_own_signed_record_after_the_key_was_made(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """Review 3 B1: which record is the re-key's. Bob's tag for Dave sits in an
    archive the phone holds (as after a reseed, signed by the admin). The
    admin's own records naming Dave that are not this re-key's never count:
    one made before the key (an earlier removal of Dave, readmitted since),
    one made after the re-key's own record, one past the window, and a row
    naming Dave whose signature does not verify. Nor does Bob's own signed
    'rekey' record naming Dave."""
    from types import SimpleNamespace

    from ulid import ULID

    from sezam.vault import audit as audit_module, lost_rekey_record
    from sezam.vault.audit import AuditLog

    case = _a_forged_removal_tag(server, tmp_path, monkeypatch)
    phone, client, folder, key = case["phone"], case["phone_client"], case["folder"], case["key"]
    me, dave_id, carol_id = client._user_id, case["dave_id"], case["carol_id"]
    made = ULID.from_str(key).milliseconds
    [own] = phone.db.fetchall("SELECT id, timestamp FROM audit_log WHERE action = 'rekey'")
    assert own["timestamp"] >= made

    def record(at_ms: int, user_id: str, vault=phone) -> str:
        monkeypatch.setattr(audit_module, "time", SimpleNamespace(time=lambda: at_ms / 1000))
        # Bob seals his record's detail with K2, which the phone opens too.
        audit_dek_id, audit_dek = phone.dek_mgr.get_audit_dek() if vault is phone else (key, vault.dek_mgr.unlock_dek(key))
        try:
            record_id = AuditLog(vault.db).append(
                actor_id=vault.db.get_meta("user_id"), action="rekey", signing_key=vault._keypair.to_nacl_signing_key(),
                detail_plaintext=json.dumps({"revoked_user": user_id, "folders_rekeyed": 1}).encode(),
                audit_dek=audit_dek, audit_dek_id=audit_dek_id,
            )
        finally:
            monkeypatch.undo()
        if vault is not phone:
            row = vault.db.fetchone("SELECT * FROM audit_log WHERE id = ?", (record_id,))
            phone.db.execute(
                "INSERT INTO audit_log (id, parent_ids, actor_id, action, encrypted_details, timestamp, signature) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", tuple(row[c] for c in (
                    "id", "parent_ids", "actor_id", "action", "encrypted_details", "timestamp", "signature")))
        return record_id

    team = confirmed_team(phone.db)
    successors = lost_rekey_record._own_successors(client, team)
    expected = [
        ["member.remove", {"user_id": carol_id}],
        ["folder.key", {"folder": folder, "dek_id": key, "prev_dek_id": teamlog.current_key(team, folder)}],
    ]
    try:
        record(made - 1, dave_id)  # before the key: an earlier removal of Dave
        record(own["timestamp"] + 60_000, dave_id)  # after the re-key's own record
        forged = record(made, dave_id)  # first in time, but its signature is not the admin's
        phone.db.execute("UPDATE audit_log SET signature = ? WHERE id = ?", (bytes(64), forged))
        record(made, dave_id, case["bob"])  # Bob's own signed 'rekey' record: not this account's
        assert lost_rekey_record._own_rekey_removal(client, key) == carol_id
        assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == expected
        # Review 4: an own record that names nobody removed (a handover's,
        # {"former_admin": ...}) and comes first decides: nobody.
        monkeypatch.setattr(audit_module, "time", SimpleNamespace(time=lambda: made / 1000))
        audit_dek_id, audit_dek = phone.dek_mgr.get_audit_dek()
        handover = AuditLog(phone.db).append(
            actor_id=me, action="rekey", signing_key=phone._keypair.to_nacl_signing_key(),
            detail_plaintext=json.dumps({"former_admin": dave_id, "folders_rekeyed": 1}).encode(),
            audit_dek=audit_dek, audit_dek_id=audit_dek_id,
        )
        monkeypatch.undo()
        assert lost_rekey_record._own_rekey_removal(client, key) is None
        assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
        phone.db.execute("DELETE FROM audit_dag_edges WHERE child_id = ? OR parent_id = ?", (handover, handover))
        phone.db.execute("DELETE FROM audit_log WHERE id = ?", (handover,))
        # Without the re-key's own record (and the later one: neither
        # verifies any more), a record past the window is no record of it:
        # nothing goes back.
        phone.db.execute("UPDATE audit_log SET signature = ? WHERE action = 'rekey' AND timestamp >= ?",
                         (bytes(64), made))
        record(made + lost_rekey_record.REKEY_RECORD_WINDOW_MS + 1, dave_id)
        assert lost_rekey_record._own_rekey_removal(client, key) is None
        assert lost_rekey_record._lost_rekey(client, team, folder, me, successors) == []
    finally:
        for raw in successors.values():
            raw[:] = bytes(len(raw))
    for vault in case["vaults"]:
        vault.lock()
