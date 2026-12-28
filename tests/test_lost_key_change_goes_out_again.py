"""A server restored to before a change of the own keys, while another device
of the account wrote there since (docs/ROOT_CAUSE_PLAN.md step 3.1).

The device that made the change holds the team log that names its keys, so it
cannot take the server's back: it takes the server's state (the full resync
the user agreed to) and sends its keys again. Here the network is cut before
or after every single request of that, and the program is started anew. The
vault then opens with the password it had or with the server's, never with
none, and the next full resync finishes it with everything readable.
"""

from __future__ import annotations

import contextlib
import copy
import sqlite3
from urllib.error import URLError

import pytest

from sezam import cli, teamlog
from sezam.vault.crud import Vault
from sezam.vault.key_change import ServerWentBack
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault.revocation import push_with_queued_revocations
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.key_changes import change_keys, print_shares, server_has_the_keys_of
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_key_change_cut_everywhere import NEW, PASSWORD, _cli, _reads_everything, pair  # noqa: F401
from tests.test_review9_team_log_restore import _pull_confirming
from tests.test_team_log_desktop import _forget_server_cache


class Cut:
    """The network goes away at request ``at``: before it arrives or after."""

    def __init__(self, monkeypatch):
        self.at, self.after, self.seen, self.gone = None, False, 0, False
        real = SyncClient._request

        def request(client, method, path, body=None, *args, **kw):
            if self.at is None:
                return real(client, method, path, body, *args, **kw)
            if self.gone:
                raise URLError("unreachable")
            self.seen += 1
            self.gone = self.seen == self.at
            if self.gone and not self.after:
                raise URLError("unreachable")
            answer = real(client, method, path, body, *args, **kw)
            if self.gone:
                raise URLError("connection reset")
            return answer

        monkeypatch.setattr(SyncClient, "_request", request)

    def start(self, at: int, after: bool) -> None:
        self.at, self.after, self.seen, self.gone = at, after, 0, False

    def heal(self) -> None:
        self.at = None


@pytest.fixture
def lost(pair, tmp_path, request):  # noqa: F811
    """The laptop changed the password and the own keys; the server is back at
    the state before, where the desktop made a folder since (``param``: and
    changed the team log, so the laptop's forks from it)."""
    url, db, laptop, desktop = pair
    _client(laptop, url).create_invitation()  # founds the team log
    _client(laptop, url).push()
    _pull_confirming(_client(desktop, url))
    backup = copy.deepcopy(db._storage)
    change_keys(laptop, PASSWORD, NEW, rotate_identity=True)
    changed = laptop.keypair.signing_pk
    db._storage.clear()
    db._storage.update(backup)
    _forget_server_cache()
    folder = desktop.create_node("Since the backup")
    desktop.create_entry(folder, "since", [{"key": "password", "value": "later", "sensitive": True}])
    if getattr(request, "param", False):
        print_shares(desktop, PASSWORD)
    assert _client(desktop, url).push()["conflicts"] == []
    laptop.lock()
    return url, db, tmp_path / "laptop", changed


def _open(path) -> tuple[Vault, str]:
    """The program started anew: one of the two passwords opens the vault."""
    vault = Vault(path)
    for password in (NEW, PASSWORD):
        try:
            vault.unlock(password)
        except ValueError:
            continue
        _reads_everything(vault)
        return vault, password
    raise AssertionError("no password opens this vault")


def _full_resync(vault: Vault, url: str, confirmed: bool = True) -> None:
    """'sezam pull --full-resync': it asks for the account's password when the
    server has another one."""
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    for _ in range(4):
        try:
            client.full_resync(confirmed=confirmed)
            return
        except KeyEpochStale:
            for password in (PASSWORD, NEW):
                try:
                    client.adopt_rotated_key_material(vault, password, resync={"confirmed": confirmed})
                    break
                except RuntimeError as exc:
                    if "Wrong current account password" not in str(exc):
                        raise
    raise AssertionError("the full resync went on asking for the password")


def _finished(vault: Vault, url: str, db, changed: bytes) -> None:
    _full_resync(vault, url)
    client = _client(vault, url)
    assert client.push()["conflicts"] == []
    client.pull()
    assert vault.keypair.signing_pk == changed and server_has_the_keys_of(db, vault)
    _reads_everything(vault)
    assert _entry_value(vault, "Since the backup", "since", "password") == "later"
    vault.lock()


def _login_record(db) -> list:
    return [(u["argon2_salt"], u["encrypted_keypair"], u["signing_pk"]) for u in db._storage["users"]]


def test_without_consent_nothing_is_taken_and_nothing_sent(lost):
    url, db, path, changed = lost
    on_server = _login_record(db)
    vault, password = _open(path)
    assert password == NEW
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    with pytest.raises(KeyEpochStale):
        client.pull()
    with pytest.raises(ServerWentBack, match="full-resync"):
        client.adopt_rotated_key_material(vault, PASSWORD)
    assert _login_record(db) == on_server
    vault.lock()
    vault, password = _open(path)
    assert password == NEW and vault.keypair.signing_pk == changed
    _finished(vault, url, db, changed)


def test_the_copy_the_command_names_holds_what_was_never_sent(lost, monkeypatch, tmp_path):
    """The full resync that asks for the password is done while it is taken
    over; a second one after it saved, over the first copy, one of a vault
    where the unsent changes were gone already."""
    url, db, path, changed = lost
    vault, _password = _open(path)
    folder = vault.create_node("Never sent")
    vault.lock()
    copy_to = tmp_path / "unsent.db"
    result = _cli(monkeypatch, path, "pull", "--full-resync", "--yes", "--export-dirty", str(copy_to),
                  lines=[NEW, NEW, PASSWORD])
    assert result.exit_code == 0 and f"saved to {copy_to}" in result.output, result.output
    with contextlib.closing(sqlite3.connect(f"file:{copy_to}?mode=ro", uri=True)) as conn:
        assert conn.execute("SELECT 1 FROM nodes WHERE id = ?", (folder,)).fetchone()
    vault, _password = _open(path)
    assert vault.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (folder,)) is None
    _finished(vault, url, db, changed)
    vault.lock()


def test_a_full_resync_asked_for_later_is_one_of_its_own(lost):
    """Only the one that asked for the password is done with it."""
    url, _db, path, _changed = lost
    vault, _password = _open(path)
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    with pytest.raises(KeyEpochStale):
        client.full_resync(confirmed=True)
    client.adopt_rotated_key_material(vault, PASSWORD, resync={"confirmed": True})
    [first] = path.glob("*-unsent-before-full-resync.db")
    client.pull()
    assert client.full_resync(confirmed=True)["saved_to"] != str(first)
    vault.lock()


@pytest.mark.parametrize("lost", [False, True], indirect=True, ids=["the same log", "another log"])
@pytest.mark.parametrize("after", [False, True], ids=["request lost", "reply lost"])
def test_cut_at_every_request_one_password_opens_it(lost, monkeypatch, tmp_path, after):
    import shutil

    url, db, path, changed = lost
    vault, _password = _open(path)
    vault.lock()
    start, on_server = tmp_path / "start", copy.deepcopy(db._storage)
    shutil.copytree(path, start)
    cut = Cut(monkeypatch)
    opened, at = set(), 0
    while True:
        at += 1
        shutil.rmtree(path)
        shutil.copytree(start, path)
        db._storage.clear()
        db._storage.update(copy.deepcopy(on_server))
        _forget_server_cache()
        vault, _password = _open(path)
        cut.start(at, after)
        try:
            _full_resync(vault, url)
            reached = cut.gone
        except (RuntimeError, OSError):
            reached = True
        cut.heal()
        vault.lock()
        vault, password = _open(path)
        opened.add(password)
        _finished(vault, url, db, changed)
        if not reached:
            break
    assert at > 20 and opened == {PASSWORD, NEW}, (at, opened)


# ── What the server of the backup cannot take, or nobody seals just now ──


@pytest.fixture
def with_member(server, tmp_path):  # noqa: F811
    """An admin and a member of his organisation; the backup is from here."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id = _logged_member(url, tmp_path, admin)
    _client(admin, url).pull()
    yield url, db, admin, member_id, copy.deepcopy(db._storage)
    if admin.is_unlocked:
        admin.lock()


def _restored(db, backup) -> None:
    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))
    _forget_server_cache()


def _asks_for_the_password(vault: Vault, url: str) -> SyncClient:
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    with pytest.raises(KeyEpochStale):
        client.pull()
    client.adopt_rotated_key_material(vault, PASSWORD)
    return client


def test_a_folder_key_the_backup_does_not_have_stops_nothing(with_member):
    """The folder is newer than the backup: the server knows no key of it, so
    it takes no envelope on it; the keys of the account go all the same."""
    url, db, admin, member_id, backup = with_member
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    _share_with_logged_member(url, admin, member_id, ops)
    change_keys(admin, PASSWORD, NEW, rotate_identity=True)
    changed = admin.keypair.signing_pk
    _restored(db, backup)
    _asks_for_the_password(admin, url)
    assert admin.keypair.signing_pk == changed and server_has_the_keys_of(db, admin)
    assert admin.get_field_value(vpn, "password") == "ops-pw"
    admin.lock()
    admin.unlock(PASSWORD)  # the one the server had, typed for it


def test_nor_does_the_folder_key_of_somebody_else(with_member, tmp_path):
    """The same for the member: he seals the folder to himself (SPEC Q8). The
    admin's device put the team log back and was cut there: the server names
    the folder and knows no key of it."""
    url, db, admin, member_id, backup = with_member
    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    _share_with_logged_member(url, admin, member_id, ops)
    _client(member, url).pull()
    change_keys(member, PASSWORD, NEW, rotate_identity=True)
    changed = member.keypair.signing_pk
    _client(admin, url).pull()
    _restored(db, backup)
    _client(admin, url)._refresh_team_log()
    _asks_for_the_password(member, url)
    assert member.keypair.signing_pk == changed and server_has_the_keys_of(db, member)
    assert member.get_field_value(vpn, "password") == "ops-pw"
    member.lock()
    member.unlock(PASSWORD)
    member.lock()


def test_a_folder_that_waits_for_its_next_key_stops_nothing(with_member):
    """A member is out by the log and his folder has no next key yet. Without
    the keys of the account the server takes nothing from here, the next key
    included: they go first, and the folder's next key after them."""
    url, db, admin, member_id, _early = with_member
    ops = admin.create_node("Ops")
    vpn = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    _share_with_logged_member(url, admin, member_id, ops)
    backup = copy.deepcopy(db._storage)
    change_keys(admin, PASSWORD, NEW, rotate_identity=True)
    changed = admin.keypair.signing_pk
    client = _client(admin, url)
    client.append_team_log([("member.remove", {"user_id": member_id})])
    key = teamlog.current_key(client.team_state(), ops)
    assert not teamlog.may_seal(client.team_state(), ops)
    _restored(db, backup)
    client = _asks_for_the_password(admin, url)
    assert admin.keypair.signing_pk == changed and server_has_the_keys_of(db, admin)
    # The rest of the way after a restored server, as each message names it.
    with pytest.raises(RuntimeError, match="full-resync"):
        push_with_queued_revocations(admin, client)
    if "abandon-rekey" in (client.full_resync_blocker() or ""):
        abandon_pending_rekey(client)
    client.full_resync(confirmed=True)
    for _ in range(2):
        push_with_queued_revocations(admin, client)
        client.pull()
    assert teamlog.may_seal(client.team_state(), ops) and teamlog.current_key(client.team_state(), ops) != key
    assert admin.get_field_value(vpn, "password") == "ops-pw"
