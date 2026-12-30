"""A change of the password, the KDF or the own keys: on the server or nowhere.

docs/ROOT_CAUSE_PLAN.md step 3.1, SPEC sections 2 and 3. The user's greatest
fear is a vault he cannot open any more because an operation went wrong. So
the change is cut here at every single step, and afterwards the vault opens
with exactly the password it should: on this device, on a second one and on a
new one, with everything readable:
- before sending, or refused: the old password, everywhere;
- taken, but this device does not know it (the answer lost, the program
  killed at any moment before or inside the local transaction): the old one
  opens this device, the next sync asks for the new one and takes it over;
- done: the new one.
"""

from __future__ import annotations

import hashlib
import shutil
from urllib.error import URLError

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.crypto.kdf import Argon2Params
from sezam.vault import oplock
from sezam.vault.crud import Vault
from sezam.vault.revocation import grant_member, push_with_queued_revocations, revoke_member
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.key_changes import server_has_the_keys_of
from tests.node_support import node_cmd
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)

NEW = "integration-new-pw!"
STRONGER = Argon2Params(time_cost=3, memory_cost=65_536, parallelism=1)


class Wire:
    """The network between a device and the server."""

    def __init__(self, monkeypatch):
        self.change_seen = 0  # requests with a key change the server got
        self.offline = self.lose_request = self.lose_reply = self.dead_after = False
        self.lose_salt = 0  # so many questions after the salt get no answer, once the change was sent
        self.refuse = None
        self.just_before = None  # called once, before the change goes out
        real = SyncClient._request

        def request(client, method, path, body=None, *args, **kw):
            is_change = path == "/api/sync" and method == "POST" and bool(
                (body or {}).get("key_rotation") or (body or {}).get("org_recovery"))
            if is_change and self.just_before is not None:
                first, self.just_before = self.just_before, None
                first()
            if path.startswith("/api/meta") and self.change_seen and self.lose_salt:
                self.lose_salt -= 1
                raise URLError("unreachable")
            if self.offline or (is_change and self.lose_request):
                raise URLError("unreachable")
            if is_change and self.refuse is not None:
                raise self.refuse
            answer = real(client, method, path, body, *args, **kw)
            if is_change:
                self.change_seen += 1
                self.offline = self.offline or self.dead_after
                if self.lose_reply or self.dead_after:
                    raise URLError("connection reset")
            return answer

        monkeypatch.setattr(SyncClient, "_request", request)

    def heal(self):
        self.offline = self.lose_request = self.lose_reply = self.dead_after = False
        self.lose_salt, self.refuse = 0, None


@pytest.fixture
def wire(monkeypatch):
    return Wire(monkeypatch)


@pytest.fixture
def pair(server, tmp_path):  # noqa: F811
    """One account on two devices: laptop (changes) and desktop."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    mine = laptop.create_personal_folder("Mine")
    laptop.create_entry(mine, "bank", [{"key": "password", "value": "pin", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    desktop = _vault(tmp_path / "desktop", "admin")
    cli._server_connect_flow(url, desktop, PASSWORD)
    yield url, db, laptop, desktop
    for vault in (laptop, desktop):
        if vault.is_unlocked:
            vault.lock()


KINDS = {
    "password": (NEW, {}),
    "kdf": (PASSWORD, {"new_params": STRONGER}),
    "own keys": (PASSWORD, {"rotate_identity": True}),
    "password and own keys": (NEW, {"rotate_identity": True}),
}


def _change(vault: Vault, url: str, kind: str):
    new, options = KINDS[kind]
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    return client.change_password(vault, PASSWORD, new, **options)


def _reads_everything(vault: Vault) -> None:
    assert _entry_value(vault, "Servers", "db01", "password") == "s3cret"
    assert _entry_value(vault, "Mine", "bank", "password") == "pin"


def _opens_with(path, password: str, other: str | None = None) -> Vault:
    """``password`` opens the vault at ``path`` and reads it all; ``other`` does not."""
    vault = Vault(path)
    if other is not None and other != password:
        with pytest.raises(ValueError):
            vault.unlock(other)
    vault.unlock(password)
    _reads_everything(vault)
    return vault


def _server_opens_with(url, password: str) -> bool:
    """What any new device, page or phone asks with this password."""
    from sezam.vault.crud import recover_with_password, server_account_kdf

    meta = cli._server_request(url, "GET", "/api/meta?username=admin")
    try:
        kek, _answer = recover_with_password(
            lambda body: cli._server_request(url, "POST", "/api/auth/recover", body), "admin", password,
            bytes.fromhex(meta["argon2_salt"]), server_account_kdf(meta))
    except RuntimeError:
        return False
    kek[:] = bytes(len(kek))
    return True


def _new_device(url, tmp_path, password: str, other: str) -> None:
    """``password`` opens the account and reads it all on a device that never
    saw it; ``other`` does not."""
    if other != password:
        assert not _server_opens_with(url, other)
    fresh = _vault(tmp_path / "new", "admin")
    try:
        cli._server_connect_flow(url, fresh, password)
        _reads_everything(fresh)
    finally:
        fresh.lock()


def _syncs(vault: Vault, url: str) -> None:
    client = _client(vault, url)
    client.pull()
    assert client.push()["conflicts"] == []


def _learns(vault: Vault, url: str, password: str) -> None:
    """The next sync says the account changed; the password there takes it over."""
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    with pytest.raises(KeyEpochStale):
        client.pull()
    client.adopt_rotated_key_material(vault, password)
    _syncs(vault, url)
    _reads_everything(vault)


# ── The network, at every place it can fail ──


@pytest.mark.parametrize("kind", KINDS)
def test_the_change_is_done_everywhere(pair, tmp_path, kind):
    url, _db, laptop, desktop = pair
    new = KINDS[kind][0]
    before = laptop.keypair.fingerprint
    done = _change(laptop, url, kind)
    assert done.unopened == []
    assert (laptop.keypair.fingerprint != before) == ("own keys" in kind)
    _reads_everything(laptop)
    _syncs(laptop, url)
    laptop.lock()
    _opens_with(tmp_path / "laptop", new, PASSWORD).lock()
    _learns(desktop, url, new)
    desktop.lock()
    _opens_with(tmp_path / "desktop", new, PASSWORD).lock()
    _new_device(url, tmp_path, new, PASSWORD)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("cut", ["offline", "refused", "never arrived"])
def test_not_taken_by_the_server_nothing_changed(pair, tmp_path, wire, kind, cut):
    from sezam.vault.key_change import NotChanged, NotConfirmed, Offline
    from sezam.vault.sync_common import ServerError

    url, _db, laptop, desktop = pair
    before = laptop.keypair.fingerprint
    if cut == "offline":
        wire.offline = True
        expected, words = Offline, "You are offline. Nothing was changed"
    elif cut == "refused":
        wire.refuse = ServerError(403, '{"detail": "the server says no"}')
        expected, words = NotChanged, "Not done: the server says no. Nothing was changed."
    else:
        wire.lose_request = True
        expected, words = NotConfirmed, "Not confirmed, checking"
    with pytest.raises(expected) as refused:
        _change(laptop, url, kind)
    assert words in str(refused.value)
    assert wire.change_seen == 0
    wire.heal()

    assert laptop.keypair.fingerprint == before
    _reads_everything(laptop)
    _syncs(laptop, url)  # and nothing of the change goes out later
    laptop.lock()
    new = KINDS[kind][0]
    _opens_with(tmp_path / "laptop", PASSWORD, new).lock()
    _syncs(desktop, url)
    desktop.lock()
    _opens_with(tmp_path / "desktop", PASSWORD, new).lock()
    _new_device(url, tmp_path, PASSWORD, NEW)
    # The same change works once the server answers.
    again = _opens_with(tmp_path / "laptop", PASSWORD)
    _change(again, url, kind)
    again.lock()
    _opens_with(tmp_path / "laptop", new, PASSWORD).lock()


@pytest.mark.parametrize("kind", KINDS)
def test_only_the_reply_was_lost_the_change_is_finished_here(pair, tmp_path, wire, kind):
    url, _db, laptop, desktop = pair
    wire.lose_reply = True
    _change(laptop, url, kind)
    assert wire.change_seen == 1
    wire.heal()
    _syncs(laptop, url)
    laptop.lock()
    new = KINDS[kind][0]
    _opens_with(tmp_path / "laptop", new, PASSWORD).lock()
    _learns(desktop, url, new)
    _new_device(url, tmp_path, new, PASSWORD)


@pytest.mark.parametrize("kind", KINDS)
def test_nor_does_the_server_say_which_salt_it_has(pair, tmp_path, wire, kind):
    """The answer lost, and the one to the question after it: the same change
    goes out again, and what the server says to that one is no refusal of the
    first. Asked again it says that it has the change."""
    url, _db, laptop, desktop = pair
    wire.lose_reply, wire.lose_salt = True, 1
    _change(laptop, url, kind)
    wire.heal()
    laptop.lock()
    new = KINDS[kind][0]
    _opens_with(tmp_path / "laptop", new, PASSWORD).lock()
    _learns(desktop, url, new)
    _new_device(url, tmp_path, new, PASSWORD)


@pytest.mark.parametrize("lost", ["refused", "lost too", "lost, then refused"])
def test_another_devices_change_that_came_first_is_not_taken_for_this_one(pair, tmp_path, wire, lost):
    """Both change the password at once: the server takes one, and the device
    whose change was refused goes on opening with the password before it."""
    from sezam.vault.key_change import NotConfirmed

    url, _db, laptop, desktop = pair
    theirs = "integration-their-pw!"

    def first() -> None:
        client = SyncClient(desktop.db, url, desktop.keypair, desktop.db.get_meta("user_id"))
        client.set_dek_manager(desktop.dek_mgr)
        client.change_password(desktop, PASSWORD, theirs)
        wire.lose_request = lost != "refused"
        wire.just_before = wire.heal if lost == "lost, then refused" else None

    wire.just_before = first
    with pytest.raises(NotConfirmed if lost == "lost too" else KeyEpochStale):
        _change(laptop, url, "password")
    wire.heal()
    laptop.lock()
    laptop = _opens_with(tmp_path / "laptop", PASSWORD, NEW)
    _learns(laptop, url, theirs)
    laptop.lock()
    _opens_with(tmp_path / "laptop", theirs, NEW).lock()
    _new_device(url, tmp_path, theirs, NEW)


@pytest.mark.parametrize("kind", KINDS)
def test_taken_and_the_network_gone_the_next_sync_shows_it(pair, tmp_path, wire, kind):
    from sezam.vault.key_change import NotConfirmed

    url, _db, laptop, desktop = pair
    wire.dead_after = True
    with pytest.raises(NotConfirmed):
        _change(laptop, url, kind)
    assert wire.change_seen == 1
    laptop.lock()
    new = KINDS[kind][0]
    # Still offline: the old password opens this device, with everything in it.
    offline = _opens_with(tmp_path / "laptop", PASSWORD, new)
    # What is written meanwhile is not lost.
    folder = next(n["id"] for n in offline.list_nodes() if n["name"] == "Servers")
    offline.create_entry(folder, "meanwhile", [{"key": "password", "value": "kept", "sensitive": True}])
    offline.lock()
    wire.heal()
    _new_device(url, tmp_path, new, PASSWORD)
    laptop = _opens_with(tmp_path / "laptop", PASSWORD, new)
    _learns(laptop, url, new)
    laptop.lock()
    laptop = _opens_with(tmp_path / "laptop", new, PASSWORD)
    _learns(desktop, url, new)
    assert _entry_value(desktop, "Servers", "meanwhile", "password") == "kept"
    laptop.lock()


# ── The program killed, at every statement ──


class KilledCopies:
    """What a program killed at any moment leaves on the disk: the vault as it
    is before every statement, kept once per different content."""

    def __init__(self, vault: Vault, path, into, note=lambda: None):
        self.states: list[tuple] = []  # (copy, note)
        self._vault, self._path, self._into, self._note = vault, path, into, note
        self._last, self.statements = None, 0

    def _look(self, _statement: str) -> None:
        self.statements += 1
        files = sorted(p for p in self._path.iterdir() if p.is_file() and not p.name.endswith("-shm"))
        now = (self._note(), [(p.name, hashlib.sha256(p.read_bytes()).digest()) for p in files])
        if now != self._last:
            self._last = now
            copy = self._into / f"{len(self.states):03}"
            copy.mkdir(parents=True)
            for file in files:
                shutil.copy2(file, copy / file.name)
            self.states.append((copy, now[0]))

    def __enter__(self):
        self._vault.db.conn.set_trace_callback(self._look)
        return self

    def __exit__(self, *_exc):
        self._vault.db.conn.set_trace_callback(None)
        self._look("")


def _salt(path) -> str:
    vault = Vault(path)
    vault.db.open()
    try:
        return vault.db.get_meta("argon2_salt")
    finally:
        vault.db.close()


@pytest.mark.parametrize("kind", KINDS)
def test_killed_at_any_statement_one_password_opens_it(pair, tmp_path, wire, kind):
    url, _db, laptop, desktop = pair
    new = KINDS[kind][0]
    before, keys = laptop.db.get_meta("argon2_salt"), laptop.keypair.signing_pk
    with KilledCopies(laptop, tmp_path / "laptop", tmp_path / "killed", lambda: wire.change_seen) as killed:
        _change(laptop, url, kind)
    new_keys = laptop.keypair.signing_pk
    laptop.lock()
    assert _salt(tmp_path / "laptop") != before
    assert killed.statements > 100

    seen = set()
    for copy, taken in killed.states:
        changed = _salt(copy) != before
        assert taken or not changed  # never here first
        seen.add((taken, changed))
        vault = _opens_with(copy, new if changed else PASSWORD, PASSWORD if changed else new)
        assert vault.keypair.signing_pk == (new_keys if changed else keys)  # both, or neither
        if taken and not changed:
            _learns(vault, url, new)
        elif taken:
            _syncs(vault, url)
        vault.lock()
        _opens_with(copy, new if taken else PASSWORD).lock()
    # Before it was sent; after the server took it, before and after the one
    # local transaction. Nothing in between.
    assert seen == {(0, False), (1, False), (1, True)}


# ── The command line: what the person is told ──


def _cli(monkeypatch, path, *args, lines: list[str]):
    monkeypatch.setenv("SEZAM_VAULT", str(path))
    monkeypatch.setattr(cli, "_load_session", lambda: None)
    monkeypatch.setattr(cli, "_clear_session", lambda: None)
    return CliRunner().invoke(cli.main, list(args), input="".join(f"{line}\n" for line in lines))


def test_cli_says_nothing_was_changed_and_the_old_password_stays(pair, tmp_path, wire, monkeypatch):
    """Red before: the new password was kept on this device alone and the old
    one, which every other device and the server had, no longer opened it."""
    url, _db, laptop, _desktop = pair
    laptop.lock()
    wire.lose_request = True
    result = _cli(monkeypatch, tmp_path / "laptop", "change-password", lines=[PASSWORD, NEW, NEW])
    wire.heal()
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    assert result.exit_code != 0 and "Not confirmed" in result.output, result.output
    assert "Master password changed" not in result.output
    _new_device(url, tmp_path, PASSWORD, NEW)


def test_cli_reply_lost_then_the_pull_asks_for_the_new_password(pair, tmp_path, wire, monkeypatch):
    """Red before: this device had stored the change before the server had it."""
    url, _db, laptop, _desktop = pair
    laptop.lock()
    wire.dead_after = True
    result = _cli(monkeypatch, tmp_path / "laptop", "change-password", lines=[PASSWORD, NEW, NEW])
    assert wire.change_seen == 1
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    assert "Not confirmed" in result.output, result.output
    wire.heal()
    pulled = _cli(monkeypatch, tmp_path / "laptop", "pull", lines=[PASSWORD, NEW])
    assert pulled.exit_code == 0 and "Adopted the new account password" in pulled.output, pulled.output
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()
    _new_device(url, tmp_path, NEW, PASSWORD)


def test_cli_taken_by_the_server_and_not_by_this_device_is_no_nothing_changed(pair, tmp_path, monkeypatch):
    """Who is told that nothing was changed throws the new password away, and
    it is the one the server and every new device ask for."""
    url, _db, laptop, _desktop = pair
    laptop.lock()

    def full(*_args, **_kwargs):
        raise RuntimeError("no space left")

    with monkeypatch.context() as disk:
        disk.setattr(Vault, "adopt_account_kek", full)
        result = _cli(monkeypatch, tmp_path / "laptop", "change-password", lines=[PASSWORD, NEW, NEW])
    assert result.exit_code == 1 and "Nothing was changed" not in result.output, result.output
    assert "The server has the change" in result.output and "no space left" in result.output, result.output
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    _new_device(url, tmp_path, NEW, PASSWORD)
    pulled = _cli(monkeypatch, tmp_path / "laptop", "pull", lines=[PASSWORD, NEW])
    assert pulled.exit_code == 0 and "Adopted the new account password" in pulled.output, pulled.output
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()


# ── A vault without a server changes by itself ──


def test_without_a_server_the_change_is_local(tmp_path):
    vault = _vault(tmp_path / "alone", "alone")
    folder = vault.create_node("Servers")
    vault.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    mine = vault.create_personal_folder("Mine")
    vault.create_entry(mine, "bank", [{"key": "password", "value": "pin", "sensitive": True}])
    before = vault.db.get_meta("argon2_salt")
    with KilledCopies(vault, tmp_path / "alone", tmp_path / "killed") as killed:
        vault.change_password(PASSWORD, NEW)
    vault.lock()
    _opens_with(tmp_path / "alone", NEW, PASSWORD).lock()
    outcomes = set()
    for copy, _ in killed.states:
        changed = _salt(copy) != before
        outcomes.add(changed)
        _opens_with(copy, NEW if changed else PASSWORD, PASSWORD if changed else NEW).lock()
    assert outcomes == {True, False}


# ── A member: his own device seals the shared folders to his new keys ──


def test_a_members_new_keys_wait_for_no_admin(server, tmp_path):  # noqa: F811
    """SPEC Q8. Red before: a member who changed his keys lost every shared
    folder until the admin's next visit."""
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id, member = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, member_id, ops, "write")
    client = _client(member, url)
    client.pull()
    assert member.get_field_value(vpn, "password") == "ops-pw"

    done = client.change_password(member, PASSWORD, NEW, rotate_identity=True)
    assert done.unopened == []
    member.lock()
    # No admin did anything; this device and a new one read and write the folder.
    member = Vault(tmp_path / "member")
    member.unlock(NEW)
    assert member.get_field_value(vpn, "password") == "ops-pw"
    note = member.create_entry(ops, "note", [{"key": "password", "value": "mine", "sensitive": True}])
    pushed = _client(member, url).push()
    assert pushed["accepted"] and not pushed["conflicts"]
    fresh = _vault(tmp_path / "fresh", "member")
    cli._server_connect_flow(url, fresh, NEW)
    assert fresh.get_field_value(vpn, "password") == "ops-pw"
    assert fresh.get_field_value(note, "password") == "mine"
    admin_client = _client(admin, url)
    (change,) = admin_client.pull()["key_changes"]
    admin_client.confirm_tofu_key_change(change, member.keypair.fingerprint)
    admin_client.pull()
    assert admin.get_field_value(note, "password") == "mine"
    for vault in (admin, member, fresh):
        vault.lock()


def test_the_admin_goes_on_after_a_members_new_keys(server, tmp_path):  # noqa: F811
    """What the member sealed to himself is the admin's to change like any
    grant: another level, then out of the team with nothing live left."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id, member = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, member_id, ops, "write")
    client = _client(member, url)
    client.pull()
    client.change_password(member, PASSWORD, NEW, rotate_identity=True)

    def live() -> set[tuple[str, str]]:
        return {(o["parent_ref"], o["access_level"]) for o in db._storage["vault_objects"]
                if o["object_type"] == "envelope" and o["target_user_id"] == member_id and not o["is_deleted"]}

    key = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (ops,))["dek_id"]
    assert live() == {(key, "write")}
    admin_client = _client(admin, url)
    (change,) = admin_client.pull()["key_changes"]
    admin_client.confirm_tofu_key_change(change, member.keypair.fingerprint)
    grant_member(admin, admin_client, member_id, ops, "read", confirm_fingerprint=lambda _fp: True)
    # Lowered, the folder waits for its next key, which the next sync makes.
    push_with_queued_revocations(admin, admin_client)
    assert push_with_queued_revocations(admin, admin_client)["conflicts"] == []
    lowered = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (ops,))["dek_id"]
    assert lowered != key and live() == {(lowered, "read")}
    client = _client(member, url)
    client.pull()
    assert member.get_field_value(vpn, "password") == "ops-pw"
    with pytest.raises(Exception):
        member.create_entry(ops, "no", [{"key": "password", "value": "x", "sensitive": True}])

    revoke_member(admin, admin_client, member_id)
    assert not live()
    assert admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (ops,))["dek_id"] != lowered
    assert admin.get_field_value(vpn, "password") == "ops-pw"
    admin.lock()
    member.lock()


def test_a_member_who_changed_his_keys_with_an_older_version_gets_the_folder(server, tmp_path, monkeypatch):  # noqa: F811
    """An older program seals nothing to its own new keys. The next sync of the
    admin's device does it, as before this change."""
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id, member = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, member_id, ops, "write")
    client = _client(member, url)
    client.pull()
    with monkeypatch.context() as m:
        m.setattr("sezam.vault.key_change._envelopes", lambda *_args: ([], []))
        client.change_password(member, PASSWORD, PASSWORD, rotate_identity=True)
    fingerprint = member.keypair.fingerprint
    member.lock()
    admin_client = _client(admin, url)
    (change,) = admin_client.pull()["key_changes"]
    admin_client.confirm_tofu_key_change(change, fingerprint)
    admin_client.pull()
    assert admin_client.push()["conflicts"] == []
    fresh = _vault(tmp_path / "fresh", "member")
    cli._server_connect_flow(url, fresh, PASSWORD)
    assert fresh.get_field_value(vpn, "password") == "ops-pw"
    for vault in (admin, fresh):
        vault.lock()


# ── What cannot be sealed again (SPEC G4) ──


def _wrap_instead(db, vault: Vault, url: str, key: str, wrap: bytes) -> None:
    """``wrap`` as the only copy of the own key ``key``, here and on the server."""
    with oplock.exclusive(vault.db.path):
        vault.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (wrap, key))
    row = next(o for o in db._storage["vault_objects"] if o["id"] == key)
    sent = _client(vault, url)._make_sync_object(
        id=key, object_type="dek", payload=wrap, parent_ref=row["parent_ref"], version=row["version"])
    row.update(payload=wrap, payload_hash=sent["payload_hash"], client_signature=bytes.fromhex(sent["signature"]))


def _never_kept(vault, *keys: str) -> None:
    """As a device that never opened ``keys``: no copy of them in key_store."""
    kept = vault.db.fetchone("SELECT sql FROM sqlite_master WHERE name = 'key_store_no_delete'")["sql"]
    vault.db.execute("DROP TRIGGER key_store_no_delete")
    for key in keys:
        vault.db.execute("DELETE FROM key_store WHERE id = ?", (key,))
    vault.db.execute(kept)


def test_an_own_key_that_does_not_open_is_named_and_stops_nothing(pair, tmp_path):
    """It stays sealed as it was; everything else moves to the new password.
    One the server's copy still opens is taken along: test_key_change_keeps_the_last_copy.py."""
    url, db, laptop, desktop = pair
    lost = laptop.create_node("Old lab")
    laptop.create_entry(lost, "gone", [{"key": "password", "value": "?", "sensitive": True}])
    _syncs(laptop, url)
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (lost,))["dek_id"]
    _wrap_instead(db, laptop, url, key, b"\1" * 72)
    with oplock.exclusive(laptop.db.path):
        laptop.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (b"\1" * 72, key))
        _never_kept(laptop, key)
    laptop.lock()
    laptop.unlock(PASSWORD)

    def served() -> bytes:
        return bytes(next(o for o in db._storage["vault_objects"] if o["id"] == key)["payload"])

    before = served()
    done = _change(laptop, url, "password")
    assert len(done.unopened) == 1 and served() == before
    laptop.lock()
    laptop = _opens_with(tmp_path / "laptop", NEW, PASSWORD)
    _syncs(laptop, url)
    laptop.lock()
    _learns(desktop, url, NEW)
    assert _server_opens_with(url, NEW) and not _server_opens_with(url, PASSWORD)


@pytest.mark.parametrize("gone", ["removed", "unknown"])
def test_an_account_the_server_lets_hold_nothing_stops_no_change(server, tmp_path, gone):  # noqa: F811
    """The admin's new keys, with a member the server has as removed or, from a
    backup, does not know: his envelope is left out, everybody else's goes."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, bob_id, ops, "write")
    row = next(u for u in db._storage["users"] if u["id"] == bob_id)
    if gone == "removed":
        row["status"] = "revoked"
    else:
        db._storage["users"].remove(row)
    _client(admin, url).change_password(admin, PASSWORD, NEW, rotate_identity=True)
    assert server_has_the_keys_of(db, admin)
    assert admin.get_field_value(vpn, "password") == "ops-pw"
    for vault in (admin, bob):
        vault.lock()


@pytest.mark.parametrize("program", ["desktop", "page"])
def test_who_gave_the_admin_role_away_changes_his_password(server, tmp_path, program):  # noqa: F811
    """The key he made for a team folder is still his own object. The server
    took it from an admin only, so he could never change his password again."""
    from sezam.vault.team_migration import hand_over_admin
    from tests.web_tab import WebTab

    new = "Given-Away-2026!"
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, admin, keep=True)
    client = _client(admin, url)
    hand_over_admin(admin, client, bob_id, lambda _fp: True)
    admin_id = admin.db.get_meta("user_id")
    assert next(u for u in db._storage["users"] if u["id"] == admin_id)["is_admin"] == 0
    if program == "desktop":
        assert client.change_password(admin, PASSWORD, new).unopened == []
    else:
        node_cmd()
        tab = WebTab(url, tmp_path / "tab.log")
        try:
            assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
            result = tab.do("change_password", password=PASSWORD, new_password=new)
            assert result["error"] is None, result
        finally:
            tab.kill()
    assert _server_opens_with(url, new) and not _server_opens_with(url, PASSWORD)
    if program == "desktop":
        assert admin.get_field_value(vpn, "password") == "ops-pw"
    for vault in (admin, bob):
        vault.lock()


def test_an_admin_who_cannot_open_a_team_folder_keeps_his_keys(server, tmp_path):  # noqa: F811
    """With new keys of his nobody could seal the folder's key to anybody again."""
    from sezam.vault.key_change import NotChanged

    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    cli._server_connect_flow(url, admin, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, bob_id, ops, "write")
    bob.lock()
    key = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (ops,))["dek_id"]
    client, before = _client(admin, url), admin.keypair.signing_pk
    real = admin.dek_mgr.unlock_dek

    def closed(dek_id):
        if dek_id == key:
            raise ValueError("does not open")
        return real(dek_id)

    admin.dek_mgr.unlock_dek = closed
    with pytest.raises(NotChanged, match="cannot open the team folder"):
        client.change_password(admin, PASSWORD, PASSWORD, rotate_identity=True)
    assert admin.keypair.signing_pk == before and server_has_the_keys_of(db, admin)
    admin.dek_mgr.unlock_dek = real
    admin.lock()
