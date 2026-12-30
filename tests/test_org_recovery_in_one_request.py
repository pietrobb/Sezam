"""Printed recovery shares: set up and used on the server, or nothing changed.

docs/ROOT_CAUSE_PLAN.md step 3.1, SPEC sections 2 and 3. The shares are what a
person has left when he forgot the password, so at every moment one set of
them works: the ones he holds, until the server has the new ones; and a reset
that did not reach the server leaves the old password and the same shares.
"""

from __future__ import annotations

import copy
import sys
from urllib.error import URLError

import pytest
from click.testing import CliRunner

from sezam import cli, teamlog
from sezam.vault import org_recovery_server
from sezam.vault.crud import Vault
from sezam.vault.key_change import NotChanged, NotConfirmed, Offline, ServerWentBack
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import ServerError
from tests.key_changes import change_keys
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_key_change_cut_everywhere import (  # noqa: F401  (fixtures)
    NEW,
    KilledCopies,
    Wire,
    _learns,
    _new_device,
    _opens_with,
    _reads_everything,
    _salt,
    _server_opens_with,
    _syncs,
    pair,
    wire,
)
from tests.test_rollback_commit_token_sm7 import _restore

CUTS = {
    "offline": (Offline, "You are offline"),
    "refused": (NotChanged, "the server says no"),
    "never arrived": (NotConfirmed, "Not confirmed"),
}


def _cut(wire: Wire, cut: str) -> None:  # noqa: F811
    if cut == "offline":
        wire.offline = True
    elif cut == "refused":
        wire.refuse = ServerError(403, '{"detail": "the server says no"}')
    else:
        wire.lose_request = True


def _setup(vault: Vault, **kw) -> list:
    return org_recovery_server.setup_and_register(vault, PASSWORD, 2, 3, **kw).shares


def _reset(path, shares, password: str) -> None:
    vault = Vault(path)
    vault.org_recovery(shares, password)
    _reads_everything(vault)
    vault.lock()


@pytest.fixture(params=["alone", "team log"])
def founded(request, pair):  # noqa: F811
    """An admin before and after his first invitation founded the team log."""
    url, _db, laptop, desktop = pair
    client = _client(laptop, url)
    if request.param == "team log":
        client.create_invitation()
        _client(desktop, url).pull()
    assert (client.team_state() is not None) == (request.param == "team log")
    return pair


# ── The setup ──


def test_the_setup_is_one_request_with_its_log_records(founded, wire):  # noqa: F811
    url, _db, laptop, _desktop = founded
    _setup(laptop)
    assert wire.change_seen == 1
    state, me = _client(laptop, url).team_state(), laptop.db.get_meta("user_id")
    if state is not None:
        assert teamlog.recovery_key(state, me) == laptop.db.get_meta("org_recovery_signing_pk")
        assert teamlog.recovery_wrap(state, me)["key_epoch"] == 0
    assert org_recovery_server.registration_issue(laptop) is None


@pytest.mark.parametrize("cut", CUTS)
def test_a_setup_the_server_did_not_take_keeps_the_shares_printed_before(founded, tmp_path, wire, cut):  # noqa: F811
    url, _db, laptop, _desktop = founded
    first = _setup(laptop)
    before = dict(laptop.db.fetchall("SELECT key, value FROM vault_meta WHERE key LIKE 'org_recovery%'"))
    _cut(wire, cut)
    expected, words = CUTS[cut]
    with pytest.raises(expected, match=words):
        _setup(laptop, replace=True)
    wire.heal()
    assert dict(laptop.db.fetchall(
        "SELECT key, value FROM vault_meta WHERE key LIKE 'org_recovery%'")) == before
    laptop.lock()
    _reset(tmp_path / "laptop", first, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)


def test_a_setup_whose_reply_was_lost_is_finished(founded, tmp_path, wire):  # noqa: F811
    url, _db, laptop, _desktop = founded
    first = _setup(laptop)
    wire.lose_reply = True
    second = _setup(laptop, replace=True)
    wire.heal()
    laptop.lock()
    with pytest.raises(ValueError, match="incorrect"):
        Vault(tmp_path / "laptop").org_recovery(first, NEW)
    _reset(tmp_path / "laptop", second, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)


def test_a_setup_taken_and_the_network_gone_says_do_not_rely_on_the_old_ones(founded, tmp_path, wire):  # noqa: F811
    """The one case with no answer at all. The password still works, the old
    shares still open this device, and the text says to set them up again."""
    url, _db, laptop, _desktop = founded
    first = _setup(laptop)
    wire.dead_after = True
    with pytest.raises(NotConfirmed, match="do not rely on the ones printed before"):
        _setup(laptop, replace=True)
    wire.heal()
    laptop.lock()
    vault = _opens_with(tmp_path / "laptop", PASSWORD)
    again = _setup(vault, replace=True)
    vault.lock()
    with pytest.raises(ValueError, match="incorrect"):
        Vault(tmp_path / "laptop").org_recovery(first, NEW)
    _reset(tmp_path / "laptop", again, NEW)


@pytest.mark.parametrize(("lost", "works"), [({1, 2, 4}, "new"), ({1, 2, 4, 5, 6}, "not said")])
def test_a_setup_taken_is_never_said_to_have_changed_nothing(founded, tmp_path, monkeypatch, lost, works):  # noqa: F811
    """The answer lost, and the one to the question whether the server has these
    shares. It refuses the second try, because its log has their record already,
    and the pull is lost too (``lost`` counts from the first try). Who hears that
    nothing was changed keeps the old shares, and they open nothing any more."""
    url, _db, laptop, _desktop = founded
    first = _setup(laptop)
    real, asked = SyncClient._request, []

    def bad_line(client, method, path, body=None, *args, **kw):
        if asked or (body or {}).get("org_recovery"):
            asked.append(path)
        if len(asked) == 1 or len(asked) not in lost:
            answer = real(client, method, path, body, *args, **kw)
        if len(asked) in lost:
            raise URLError("connection reset")
        return answer

    with monkeypatch.context() as network:
        network.setattr(SyncClient, "_request", bad_line)
        try:
            shares = _setup(laptop, replace=True)
        except NotConfirmed:  # "do not rely on the ones printed before"
            shares = None
    _syncs(laptop, url)
    if works == "new" or shares:
        laptop.lock()
        with pytest.raises(ValueError, match="incorrect"):
            Vault(tmp_path / "laptop").org_recovery(first, NEW)
        _reset(tmp_path / "laptop", shares, NEW)
        _new_device(url, tmp_path, NEW, PASSWORD)


# ── The reset with the shares ──


def test_a_reset_reaches_every_device_and_the_shares_go_on_working(founded, tmp_path):
    url, _db, laptop, desktop = founded
    shares = _setup(laptop)
    laptop.lock()
    _reset(tmp_path / "laptop", shares[1:], NEW)
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()
    _learns(desktop, url, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)
    # The same printed shares, once more: their wrap went with the change.
    _reset(tmp_path / "laptop", shares[:2], "a-third-password-1!")
    _opens_with(tmp_path / "laptop", "a-third-password-1!", NEW).lock()
    assert _server_opens_with(url, "a-third-password-1!") and not _server_opens_with(url, NEW)


@pytest.mark.parametrize("cut", CUTS)
def test_a_reset_the_server_did_not_take_changes_nothing(founded, tmp_path, wire, cut):  # noqa: F811
    url, _db, laptop, desktop = founded
    shares = _setup(laptop)
    wire.change_seen = 0
    laptop.lock()
    _cut(wire, cut)
    expected, words = CUTS[cut]
    vault = Vault(tmp_path / "laptop")
    with pytest.raises(expected, match=words):
        vault.org_recovery(shares, NEW)
    assert not vault.is_unlocked and wire.change_seen == 0
    wire.heal()
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    _syncs(desktop, url)
    assert _server_opens_with(url, PASSWORD)
    _reset(tmp_path / "laptop", shares, NEW)
    _learns(desktop, url, NEW)


def test_a_reset_sent_again_after_a_lost_answer_is_not_said_to_be_refused(founded, tmp_path, wire):  # noqa: F811
    """The answer lost, and the one to the question which salt the server has.
    It refuses the same reset the second time (its shares' wrap is proved by a
    new password only once), but it has the new password already."""
    url, _db, laptop, desktop = founded
    shares = _setup(laptop)
    wire.change_seen = 0
    laptop.lock()
    wire.lose_reply, wire.lose_salt = True, 1
    _reset(tmp_path / "laptop", shares, NEW)
    assert wire.change_seen == 1
    wire.heal()
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()
    _learns(desktop, url, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)
    _reset(tmp_path / "laptop", shares, "a-third-password-1!")


@pytest.mark.parametrize("after", ["the network gone", "only refusals"])
def test_a_reset_taken_and_the_network_gone(founded, tmp_path, wire, after):  # noqa: F811
    """This device cannot know yet. The shares open it again, and the server
    already has the new password: any device takes it over with that one."""
    url, _db, laptop, desktop = founded
    shares = _setup(laptop)
    wire.change_seen = 0
    laptop.lock()
    if after == "the network gone":
        wire.dead_after = True
    else:
        wire.lose_reply, wire.lose_salt = True, 99
    with pytest.raises(NotConfirmed):
        Vault(tmp_path / "laptop").org_recovery(shares, NEW)
    assert wire.change_seen == 1
    wire.heal()
    _learns(desktop, url, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)
    # A second try with another password says what happened, and changes nothing.
    with pytest.raises(NotChanged, match="Use the password that was set there"):
        Vault(tmp_path / "laptop").org_recovery(shares, "a-third-password-1!")
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    # With the one the server took, it is finished: the forgotten one is not needed.
    _reset(tmp_path / "laptop", shares, NEW)
    vault = _opens_with(tmp_path / "laptop", NEW, PASSWORD)
    _syncs(vault, url)
    vault.lock()


def test_a_reset_killed_at_any_statement(founded, tmp_path, wire):  # noqa: F811
    url, _db, laptop, _desktop = founded
    shares = _setup(laptop)
    wire.change_seen = 0
    laptop.lock()
    before = _salt(tmp_path / "laptop")
    vault = Vault(tmp_path / "laptop")
    opened = {}
    real = vault.open_with_shares

    def watched(given):
        secret = real(given)
        opened["killed"] = KilledCopies(
            vault, tmp_path / "laptop", tmp_path / "killed", lambda: wire.change_seen).__enter__()
        return secret

    vault.open_with_shares = watched
    vault.org_recovery(shares, NEW)
    killed = opened["killed"]
    killed.__exit__()
    vault.lock()
    seen = set()
    for copy, taken in killed.states:
        changed = _salt(copy) != before
        assert taken or not changed
        seen.add((taken, changed))
        held = _opens_with(copy, NEW if changed else PASSWORD, PASSWORD if changed else NEW)
        if taken and not changed:
            _learns(held, url, NEW)
        held.lock()
        _opens_with(copy, NEW if taken else PASSWORD).lock()
    assert seen == {(0, False), (1, False), (1, True)}


# ── A server restored from a backup, and no server at all ──


@pytest.mark.parametrize("backup", ["before the setup", "after the setup"])
def test_a_reset_after_the_server_went_back(founded, tmp_path, backup):
    """Without the password nobody could run the full resync such a server
    needs, so the reset does it, once the user agreed to it."""
    url, db, laptop, _desktop = founded
    kept = copy.deepcopy(db._storage)
    shares = _setup(laptop)
    if backup == "after the setup":
        kept = copy.deepcopy(db._storage)
    folder = next(n["id"] for n in laptop.list_nodes() if n["name"] == "Servers")
    laptop.create_entry(folder, "later", [{"key": "password", "value": "x", "sensitive": True}])
    _syncs(laptop, url)
    laptop.lock()
    _restore(db, kept)
    vault = Vault(tmp_path / "laptop")
    with pytest.raises(ServerWentBack, match="went back to an older state"):
        vault.org_recovery(shares, NEW)
    assert not vault.is_unlocked
    # Before the setup, and alone without a team log: nothing there knows these
    # shares, so he starts the log as before a first invitation, and it names them.
    org_recovery_server.reset_with_shares(vault, shares, NEW, take_server_state=True)
    _reads_everything(vault)
    assert org_recovery_server.registration_issue(vault) is None
    vault.lock()
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()
    _new_device(url, tmp_path, NEW, PASSWORD)


def test_a_reset_on_a_server_from_before_the_last_password(founded, tmp_path):
    """Its keys are under the older password. The shares set a new one on the
    page (the server's own wrap is of that time); here they open the device."""
    url, db, laptop, _desktop = founded
    shares = _setup(laptop)
    kept = copy.deepcopy(db._storage)
    change_keys(laptop, PASSWORD, NEW)
    laptop.lock()
    _restore(db, kept)
    vault = Vault(tmp_path / "laptop")
    with pytest.raises(ServerWentBack):
        vault.org_recovery(shares, "a-third-password-1!")
    with pytest.raises(NotChanged, match="restored from before the last password change"):
        org_recovery_server.reset_with_shares(vault, shares, "a-third-password-1!", take_server_state=True)
    _opens_with(tmp_path / "laptop", NEW, "a-third-password-1!").lock()
    # Who knows the password the server has now sets it here with the shares.
    org_recovery_server.reset_with_shares(vault, shares, PASSWORD, take_server_state=True)
    vault.lock()
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()


def test_cli_offline_the_shares_open_this_device(founded, tmp_path, monkeypatch, wire):  # noqa: F811
    """Nobody is kept out of what he has here because no server answers."""
    _url, _db, laptop, _desktop = founded
    shares = _setup(laptop)
    laptop.lock()
    _cli_env(tmp_path / "laptop", monkeypatch)
    ring = {}
    monkeypatch.setattr(sys.modules["keyring"], "set_password", lambda _s, _n, value: ring.update(v=value))
    monkeypatch.setattr(sys.modules["keyring"], "get_password", lambda *_a: ring.get("v"))
    typed = "".join(f"{index}:{bytes(share).hex()}\n" for index, share in shares[:2]) + f"\n{NEW}\n{NEW}\n"
    wire.offline = True
    result = CliRunner().invoke(cli.main, ["org-recovery"], input=typed)
    assert result.exit_code == 1 and "You are offline. Nothing was changed" in result.output, result.output
    read = CliRunner().invoke(cli.main, ["get", "Servers/db01"])
    assert read.exit_code == 0 and "db01" in read.output, read.output
    wire.heal()
    result = CliRunner().invoke(cli.main, ["org-recovery"], input=typed)
    assert result.exit_code == 0 and "Recovery successful" in result.output, result.output
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()


def test_cli_asks_before_it_takes_a_server_that_went_back(founded, tmp_path, monkeypatch):
    url, db, laptop, _desktop = founded
    shares = _setup(laptop)
    kept = copy.deepcopy(db._storage)
    folder = next(n["id"] for n in laptop.list_nodes() if n["name"] == "Servers")
    laptop.create_entry(folder, "later", [{"key": "password", "value": "x", "sensitive": True}])
    _syncs(laptop, url)
    laptop.lock()
    _restore(db, kept)
    _cli_env(tmp_path / "laptop", monkeypatch)
    typed = "".join(f"{index}:{bytes(share).hex()}\n" for index, share in shares[:2]) + f"\n{NEW}\n{NEW}\n"
    result = CliRunner().invoke(cli.main, ["org-recovery"], input=typed + "n\n")
    assert result.exit_code == 1 and "WARNING: Full resync" in result.output, result.output
    _opens_with(tmp_path / "laptop", PASSWORD, NEW).lock()
    result = CliRunner().invoke(cli.main, ["org-recovery"], input=typed + "y\n")
    assert result.exit_code == 0, result.output
    _opens_with(tmp_path / "laptop", NEW, PASSWORD).lock()


# ── A new password without the shares ──


def test_after_a_new_password_the_shares_open_this_device_and_the_server_says_so(founded, tmp_path):
    """Their wrap on the server is of the old key and only the shares could
    make a new one, so the person is told to print them again."""
    url, _db, laptop, _desktop = founded
    shares = _setup(laptop)
    change_keys(laptop, PASSWORD, NEW)
    assert _client(laptop, url).server_org_recovery_stale()
    assert org_recovery_server.registration_issue(laptop) == "stale"
    laptop.lock()
    # On this device they still set a new password; the recovery key proves it.
    _reset(tmp_path / "laptop", shares, "a-third-password-1!")
    assert _server_opens_with(url, "a-third-password-1!") and not _server_opens_with(url, NEW)


# ── A vault without a server ──


def test_without_a_server_the_shares_are_local(tmp_path):
    vault = _vault(tmp_path / "alone", "alone")
    folder = vault.create_node("Servers")
    vault.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    mine = vault.create_personal_folder("Mine")
    vault.create_entry(mine, "bank", [{"key": "password", "value": "pin", "sensitive": True}])
    shares = _setup(vault)
    vault.lock()
    with pytest.raises(ValueError):
        Vault(tmp_path / "alone").org_recovery(shares[:1], NEW)
    _opens_with(tmp_path / "alone", PASSWORD).lock()
    _reset(tmp_path / "alone", shares, NEW)
    _opens_with(tmp_path / "alone", NEW, PASSWORD).lock()
    _reset(tmp_path / "alone", shares, PASSWORD)
    _opens_with(tmp_path / "alone", PASSWORD, NEW).lock()


def test_shares_set_up_before_the_server_are_registered_when_it_comes(server, tmp_path):  # noqa: F811
    url, _db = server
    vault = _vault(tmp_path / "laptop", "admin")
    folder = vault.create_node("Servers")
    vault.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    mine = vault.create_personal_folder("Mine")
    vault.create_entry(mine, "bank", [{"key": "password", "value": "pin", "sensitive": True}])
    shares = _setup(vault)
    cli._server_connect_flow(url, vault, PASSWORD)
    assert org_recovery_server.registration_issue(vault) is None
    vault.lock()
    _reset(tmp_path / "laptop", shares, NEW)
    _new_device(url, tmp_path, NEW, PASSWORD)
