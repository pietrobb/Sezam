"""One member whose public key takes no folder key stops nobody else.

SPEC G5: he is left out and named, everybody else is served, and the admin's
sync, removals and own new keys end well. No client of ours makes such a key;
the server takes none any more (registration, member.add, member.keys). A log
that holds one from before is replayed as it is: refused, it would shut out
the whole team.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

import tests.test_integration_client_server as integration
from sezam import cli, teamlog
from sezam.crypto.aead import BlobKind
from sezam.crypto.keys import generate_keypair
from sezam.models import new_ulid
from sezam.vault import key_change, outbox, team_migration
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault.revocation import grant_member, push_report, push_with_queued_revocations, revoke_member
from sezam.vault.sealed import open_sealed
from sezam.vault.sync_client import SyncClient, pull_warnings
from sezam.vault.team_migration import hand_over_admin
from server.app import team_log
from server.app.errors import ApiError
from server.app.models import schemas
from tests import web_tab
from tests.test_integration_client_server import PASSWORD, _client, _logged_member, _vault, server  # noqa: F401
from tests.test_key_change_cut_everywhere import _change
from tests.test_key_change_keeps_the_last_copy import _in_step, _new_device_reads, _reads
from tests.test_r13_i22_envelope_of_a_replaced_key import lost, rule  # noqa: F401
from tests.test_r13_r2_launder import _forge_folder, _signed_by_a_new_device
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _folder_shared_with_member, _server_object

TAKES_NOTHING, NOR_THIS = bytes(32), b"\1" + bytes(31)


def _of_an_older_server():
    """What a server from before the check took."""
    mp = pytest.MonkeyPatch()
    mp.setattr(teamlog, "takes_a_key", lambda _pk: True, raising=False)
    return mp


def _joins(url, tmp_path, admin, name, encryption_pk=TAKES_NOTHING, logged=True):
    """A member who registered with a key that takes nothing, approved and
    (``logged``) in the log like any other."""
    mp = _of_an_older_server()
    if not logged:
        mp.setattr(team_migration, "add_member", lambda *a, **k: None)

    def vault(path, username):
        made = _vault(path, username)
        made.keypair.encryption_pk = encryption_pk
        return made
    mp.setattr(integration, "_vault", vault)
    try:
        return _logged_member(url, tmp_path, admin, name, keep=True)
    finally:
        mp.undo()


class _Team:
    def __init__(self, server, tmp_path):  # noqa: F811
        self.url, self.db = server
        self.path = tmp_path
        self.alice = _vault(tmp_path / "alice", "admin")
        self.ops = self.alice.create_node("Ops")
        self.alice.create_entry(self.ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
        cli._server_connect_flow(self.url, self.alice, PASSWORD)
        self.bad_id, self.bad = _joins(self.url, tmp_path, self.alice, "bad")
        self.bob_id, self.bob = _logged_member(self.url, tmp_path, self.alice, "bob", keep=True)
        self.carol_id, self.carol = _logged_member(self.url, tmp_path, self.alice, "carol", keep=True)
        grant_member(self.alice, self.client(), self.bob_id, self.ops, "write", confirm_fingerprint=lambda _fp: True)

    def client(self, vault=None) -> SyncClient:
        return _client(vault or self.alice, self.url)

    def access(self, *ids) -> None:
        """Rights in the log without an envelope: what each new admin sync seals."""
        self.client().append_team_log(
            [("access.set", {"user_id": uid, "folder": self.ops, "level": "read"}) for uid in ids])

    def served(self) -> set[str]:
        key = self.alice.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (self.ops,))["dek_id"]
        return {o["target_user_id"] for o in self.db._storage["vault_objects"]
                if o["object_type"] == "envelope" and o["parent_ref"] == key and not o["is_deleted"]}

    def names_him(self, lines) -> bool:
        return any(self.bad_id in line and "cannot be used" in line for line in lines)


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    team = _Team(server, tmp_path)
    yield team
    for vault in (team.alice, team.bad, team.bob, team.carol):
        vault.lock()


def test_he_is_left_out_and_named_and_the_others_are_served(team):
    team.access(team.bad_id, team.carol_id)
    for _ in range(2):  # and every sync after it
        assert team.names_him(pull_warnings(team.client().pull()))
        said = push_with_queued_revocations(team.alice, team.client())
        assert not said["conflicts"]
        # Once, though the pull that ends the push says it too.
        assert [team.names_him([line]) for _warning, line in push_report(team.alice, said)].count(True) == 1
    assert team.served() == {team.bob_id, team.carol_id}
    _in_step(team.carol, team.url)
    assert _reads(team.carol, "vpn") == "ops-pw"
    assert not pull_warnings(team.client(team.carol).pull())  # she can do nothing about it


def test_a_removal_beside_him_gives_everybody_else_the_next_key(team):
    team.access(team.bad_id, team.carol_id)
    team.client().pull()
    push_with_queued_revocations(team.alice, team.client())
    assert revoke_member(team.alice, team.client(), team.bob_id) == 1
    team.alice.create_entry(team.ops, "after", [{"key": "password", "value": "Bob is gone", "sensitive": True}])
    _in_step(team.alice, team.url)
    assert team.served() == {team.carol_id}
    _in_step(team.carol, team.url)
    assert _reads(team.carol, "after") == "Bob is gone"


@pytest.mark.parametrize("bad", [True, False])
def test_he_still_counts_as_a_reader(server, tmp_path, monkeypatch, bad):  # noqa: F811
    """What is sealed for his folder is sealed for him: he holds the folder's key
    from before. So a folder of Fin's that a move with the server's help put
    below his is not sealed with it, on a pull or when an item in it is changed."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    t = {"laptop": laptop, "ops": laptop.create_node("Ops"), "fin": laptop.create_node("Fin")}
    cli._server_connect_flow(url, laptop, PASSWORD)
    t["admin_id"] = laptop.db.get_meta("user_id")
    for name, folder in (("alice", t["fin"]), ("carol", t["ops"])):
        t[f"{name}_id"], t[name] = _logged_member(url, tmp_path, laptop, name, keep=True)
        grant_member(laptop, _client(laptop, url), t[f"{name}_id"], folder, "write",
                     confirm_fingerprint=lambda _fp: True)
    t["sub"] = laptop.create_node("Sub", parent_id=t["fin"])
    t["x"] = laptop.create_entry(t["sub"], "x", [{"key": "password", "value": "v1", "sensitive": True}])
    for vault in (laptop, t["alice"], t["carol"]):
        _in_step(vault, url)
    ops_key = bytes(t["carol"].dek_mgr.unlock_dek(_key_of(t["carol"], t["ops"])))

    def she_reads_it() -> bool:
        row = _server_object(db, t["x"])
        blob = bytes(row["payload"])
        try:
            open_sealed(blob[4 + int.from_bytes(blob[:4], "big"):], ops_key, t["x"], row["version"],
                        BlobKind.ENTRY_DATA, deleted=False)
        except Exception:  # noqa: BLE001 - whatever the reason, she does not
            return False
        return True

    if bad:
        with monkeypatch.context() as older:
            older.setattr(teamlog, "takes_a_key", lambda _pk: True, raising=False)
            older.setattr(key_change, "_envelopes", lambda *_a, **_k: ([], []))
            made = generate_keypair()
            made.encryption_pk = TAKES_NOTHING
            older.setattr(key_change, "generate_keypair", lambda: made)
            _change(t["carol"], url, "own keys")
        _in_step(laptop, url)
        assert teamlog.without_a_usable_key(_client(laptop, url).team_state()) == [t["carol_id"]]
    _forge_folder(db, t, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    for _ in range(2):
        _in_step(laptop, url)
    assert not she_reads_it()
    laptop.update_entry(t["x"], fields=[{"key": "password", "value": "v2", "sensitive": True}])
    _in_step(laptop, url)
    assert not she_reads_it() and laptop.get_field_value(t["x"], "password") == "v2"
    for name in ("laptop", "alice", "carol"):
        t[name].lock()


def test_the_admins_new_own_keys_beside_him(team):
    team.access(team.bad_id, team.carol_id)
    _change(team.alice, team.url, "own keys")
    _in_step(team.alice, team.url)
    assert team.served() == {team.bob_id, team.carol_id}
    for vault in (team.bob, team.carol):
        _in_step(vault, team.url)
        assert _reads(vault, "vpn") == "ops-pw"


def test_nothing_is_shared_with_him_or_handed_over_to_him(team):
    """Both are for one person: refused as a whole, in words that name the way out."""
    records = team.client().team_state().head_seq
    with pytest.raises(ValueError, match="make new keys .'sezam rotate-identity'"):
        grant_member(team.alice, team.client(), team.bad_id, team.ops, "read", confirm_fingerprint=lambda _fp: True)
    with pytest.raises(ValueError, match="nothing was handed over: .*rotate-identity"):
        hand_over_admin(team.alice, team.client(), team.bad_id, lambda _fp: True)
    _in_step(team.alice, team.url)
    assert team.client().team_state().head_seq == records and team.served() == {team.bob_id}


def test_with_new_keys_of_his_he_gets_his_folder(team):
    team.access(team.bad_id)
    _in_step(team.alice, team.url)
    _change(team.bad, team.url, "own keys")
    _in_step(team.alice, team.url)
    _in_step(team.bad, team.url)
    assert _reads(team.bad, "vpn") == "ops-pw"
    assert not team.names_him(pull_warnings(team.client().pull()))


def test_a_log_that_holds_such_a_key_still_opens_for_the_team(team):
    team.access(team.bad_id)
    assert _new_device_reads(team.url, team.path / "new", "admin", PASSWORD, "vpn") == "ops-pw"
    assert _new_device_reads(team.url, team.path / "new-bob", "bob", PASSWORD, "vpn") == "ops-pw"
    dave_id, dave = _logged_member(team.url, team.path, team.alice, "dave", keep=True)
    grant_member(team.alice, team.client(), dave_id, team.ops, "read", confirm_fingerprint=lambda _fp: True)
    _in_step(dave, team.url)
    assert _reads(dave, "vpn") == "ops-pw"
    dave.lock()


# ── The server takes none ──


def test_the_server_refuses_it_at_registration(team, monkeypatch):
    users = len(team.db._storage["users"])
    invitation = team.client().create_invitation()
    eve = _vault(team.path / "eve", "eve")
    eve.keypair.encryption_pk = TAKES_NOTHING
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    register = lambda: cli._server_register_and_upload(  # noqa: E731
        team.url, eve, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
        genesis_hash=invitation.get("genesis_hash"))
    with pytest.raises(Exception, match="cannot be used"):
        register()
    assert len(team.db._storage["users"]) == users
    # The invitation is not used up by it.
    eve.keypair.encryption_pk = bytes(eve.keypair.to_nacl_private_key().public_key)
    register()
    assert len(team.db._storage["users"]) == users + 1
    eve.lock()


def test_the_server_takes_no_record_that_brings_one(team, monkeypatch):
    """An account an older server registered comes into no log; nor does a member change to such a key."""
    pending_id, pending = _joins(team.url, team.path, team.alice, "pending", NOR_THIS, logged=False)
    pending.lock()
    records = team.client().team_state().head_seq
    with pytest.raises(RuntimeError, match="cannot be used"):
        team_migration.add_member(team.alice, team.client(), pending_id, lambda _fp: True)
    _in_step(team.alice, team.url)
    assert team.client().team_state().head_seq == records

    made = generate_keypair()
    made.encryption_pk = NOR_THIS
    monkeypatch.setattr(key_change, "generate_keypair", lambda: made)
    with pytest.raises(key_change.NotChanged, match="HTTP 422.*Nothing was changed"):
        _change(team.bob, team.url, "own keys")
    _in_step(team.bob, team.url)
    assert team.client().team_state().head_seq == records and _reads(team.bob, "vpn") == "ops-pw"


@pytest.mark.parametrize("request_of", [
    schemas.BootstrapRequest, schemas.RegisterRequest, schemas.RejoinRequest, schemas.IdentityRotation])
def test_no_request_brings_one(request_of):
    """Everywhere an account gives the server its public keys."""
    field = "new_encryption_pk" if request_of is schemas.IdentityRotation else "encryption_pk"
    ask = lambda key: [e["msg"] for e in _errors(request_of, {field: key.hex()}) if e["loc"] == (field,)]  # noqa: E731
    assert "cannot be used" in ask(TAKES_NOTHING)[0] and "cannot be used" in ask(NOR_THIS)[0]
    assert ask(generate_keypair().encryption_pk) == []


def _errors(model, fields: dict) -> list[dict]:
    with pytest.raises(ValidationError) as caught:
        model(**fields)
    return caught.value.errors()


@pytest.mark.parametrize("kind", ["member.add", "member.keys"])
def test_the_log_of_the_server_asks_it_of_each_new_record(monkeypatch, kind):
    """The replay of records it took before does not (a restore, a new device)."""
    async def row(_cur, _user_id, **_lock):
        return "active", 0, b"\7" * 32, NOR_THIS
    monkeypatch.setattr(team_log, "_user_row", row)
    body = {"type": kind, "seq": 7, "data": {
        "user_id": new_ulid(), "signing_pk": "07" * 32, "encryption_pk": NOR_THIS.hex()}}
    asyncio.run(team_log._check_against_users(None, body, None, {}, history=True))
    with pytest.raises(ApiError) as refused:
        asyncio.run(team_log._check_against_users(None, body, None, {}))
    assert "cannot be used" in refused.value.detail["message"] and refused.value.detail["seq"] == 7


# ── The page ──


def test_the_admins_page_opens_beside_him(team):
    team.access(team.bad_id, team.carol_id)
    tab = web_tab.WebTab(team.url, team.path / "tab.log")
    try:
        said = tab.do("login", username="admin", password=PASSWORD)
        assert said["error"] is None and [e["name"] for e in said["view"]["entries"]] == ["vpn"]
        assert any("team.unusable_key" in line for line in said["view"]["noTeamLog"])
        assert team.served() == {team.bob_id, team.carol_id}
        assert tab.do("revoke", user_id=team.bob_id)["error"] is None
        assert tab.do("save_object", mode="entry", name="after", parent=team.ops,
                      fields=[{"key": "password", "value": "Bob is gone", "sensitive": True}])["error"] is None
    finally:
        tab.close()
    _in_step(team.alice, team.url)
    assert team.served() == {team.carol_id}
    _in_step(team.carol, team.url)
    assert _reads(team.carol, "after") == "Bob is gone"


# ── The lists taken from this device's own rows (no log, or a grant that waits) ──


def _pinned(vault, user_id: str, encryption_pk: bytes) -> None:
    keys, now = generate_keypair(), int(time.time() * 1000)
    vault.db.execute(
        "INSERT OR REPLACE INTO known_keys (user_id, signing_pk, encryption_pk, fingerprint, first_seen, last_verified) "
        "VALUES (?, ?, ?, ?, ?, ?)", (user_id, keys.signing_pk, encryption_pk, keys.fingerprint, now, now))


def _holders(vault, folder: str) -> set[str]:
    return {row["user_id"] for row in vault.db.fetchall(
        "SELECT e.user_id FROM access_envelopes e JOIN nodes n ON n.dek_id = e.dek_id WHERE n.id = ?", (folder,))}


def test_a_new_folder_key_without_a_team_log_leaves_him_out(tmp_path):
    vault = _vault(tmp_path / "v", "admin")
    vault.db.set_meta("user_id", new_ulid())
    vault._user_id = vault.db.get_meta("user_id")
    folder = vault.create_node("Ops")
    ids = {name: new_ulid() for name in ("bad", "bob", "carol")}
    for uid in ids.values():
        keys = generate_keypair()
        _pinned(vault, uid, keys.encryption_pk)
        vault.grant_folder_access(folder, uid, keys.encryption_pk, "read")
    _pinned(vault, ids["bad"], TAKES_NOTHING)
    for row in vault.db.fetchall("SELECT id FROM access_envelopes"):
        outbox.sent(vault.db, outbox.ENVELOPE, row["id"])
    # The account's own new keys: his old envelope goes, a new one is made for the others.
    client = SimpleNamespace(_user_id=vault._user_id, team_state=lambda: None, _make_sync_object=lambda **obj: obj)
    made, _unopened = key_change._envelopes(client, vault, generate_keypair(), set())
    assert {o["target_user_id"] for o in made if not o.get("is_deleted")} == {ids["bob"], ids["carol"]}
    assert vault.rekey_after_revocation(ids["bob"]) == 1
    assert _holders(vault, folder) == {ids["carol"]}
    vault.lock()


def test_a_re_key_given_up_leaves_him_out(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone, folder, _entry, _old, bob = _folder_shared_with_member(url, tmp_path, db)
    others = [_logged_member(url, tmp_path, laptop, name) for name in ("dora", "emil")]
    for uid in others:
        _client(laptop, url).verified_encryption_pk(uid)
    assert laptop.rekey_after_revocation(bob) == 1
    for uid in others:
        row = laptop.db.fetchone("SELECT encryption_pk FROM known_keys WHERE user_id = ?", (uid,))
        laptop.grant_folder_access(folder, uid, bytes(row["encryption_pk"]), "read")
    laptop.db.execute("UPDATE known_keys SET encryption_pk = ? WHERE user_id = ?", (TAKES_NOTHING, others[0]))
    abandon_pending_rekey(_client(laptop, url))
    assert _holders(laptop, folder) - {bob} == {others[1]}
    laptop.lock()
    phone.lock()


def test_a_waiting_grant_of_his_does_not_go_onto_the_next_key(rule):  # noqa: F811
    team, second = rule.team, rule.team.second
    old, dave = rule.keys[3], team.ids["dave"]
    second.db.execute("DELETE FROM access_envelopes WHERE user_id = ? AND dek_id IN (?, ?)", (dave, old, rule.keys[4]))
    env = new_ulid()
    second.db.execute(
        "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
        "VALUES (?, ?, ?, ?, 'write', ?)", (env, old, dave, second.db.get_meta("user_id"), b"x"))
    outbox.put(second.db, outbox.TEAM_GRANT,
               [["access.set", {"folder": team.folder, "user_id": dave, "level": "write"}]], env)
    client = _client(second, team.url)
    client.pin_envelope_holder_keys()
    second.db.execute("UPDATE known_keys SET encryption_pk = ? WHERE user_id = ?", (TAKES_NOTHING, dave))
    client._grant_again_on_successors()
    assert not second.db.fetchall("SELECT id FROM access_envelopes WHERE user_id = ? AND dek_id IN (?, ?)",
                                  (dave, old, rule.keys[4]))


def test_what_waits_is_sealed_with_new_keys_for_everybody_else(team):
    """An envelope that never went out is sealed again when the account's new keys are taken over."""
    rows = {}
    key = team.alice.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team.ops,))["dek_id"]
    for uid in (team.bad_id, team.carol_id):
        rows[uid] = new_ulid()
        team.alice.db.execute(
            "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
            "VALUES (?, ?, ?, ?, 'read', ?)", (rows[uid], key, uid, team.alice.db.get_meta("user_id"), b"x"))
    sealed = key_change.waiting_sealed_again(team.client(), team.alice, generate_keypair())
    assert [env for _payload, env in sealed] == [rows[team.carol_id]]
