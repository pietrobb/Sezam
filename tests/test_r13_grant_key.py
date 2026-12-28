"""R13 lost grant D: a grant made again after the server lost it brings its key.

The server is restored whole from a copy from before a grant. The device that
made it (desktop, page or phone) makes the lost access.set again, or puts the
log back, but the envelope that went with it was gone with the database, and
nothing sent another: the log says Dave reads the folder, and no key of it
ever reaches him ("No authorized team envelope opens this key" on every new
device of his, a write of his refused or hidden). On ce3b0de the command the
full resync prints, 'sezam grant-access ... --write', failed too where another
device had re-keyed the folder meanwhile: "already has read access".

An admin device, or the page, that holds the key seals it to the member the
log names now (sync_own_keys._seal_again_what_the_log_keys_do_not_open,
webGrantsWithoutKey). Never to one a removal was ever made for: there the
admin runs that command.
"""

from __future__ import annotations

import copy
import shlex
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from nacl.public import PrivateKey

from sezam import cli, teamlog
from sezam.crypto.envelope_crypto import create_envelope
from sezam.vault import revocation, team_migration
from sezam.vault.reseed import rejoin_server
from sezam.vault.sync_own_keys import OWN_ENVELOPES_CHECKED_META
from tests import lost_grant as lg
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_removal_unnamed import (  # noqa: F401
    NODE, PHONE, Desktop, REMOVERS, Page, Phone, _dave_in_log, _nothing_waits, _reads, _removed_and_let_in_again, _secret, _set_up,
    _the_log_does_not_take_it, holder,
)
from tests.test_r13_rotation_meets_a_key_the_log_lost import _forget_server_cache, _join, _lose_the_log, _rotate
from tests.web_tab import WebTab
from tests.test_rollback_commit_token_sm7 import _folder, _restore, _two_devices

GRANTS = pytest.mark.parametrize("had, level", [(None, "read"), (None, "write"), ("read", "write")],
                                 ids=["new reader", "new writer", "raised"])


def _team(server, tmp_path, monkeypatch, had=None):  # noqa: F811
    """The admin's laptop and second desktop; Carol writes F, Bob reads it,
    Dave has ``had`` on it. Every device is synced."""
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    ops = laptop.create_node("Ops")
    run = SimpleNamespace(url=url, db=db, laptop=laptop, short=short, folder=folder, ops=ops, tmp_path=tmp_path,
                          tabs=[], ids={}, vaults={}, items={}, folders={folder: "F", ops: "Ops"})
    for name, level in (("dave", had), ("carol", "write"), ("bob", "read")):
        run.ids[name], run.vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
        if level:  # none: an account the log does not name yet
            lg._give(run, name, folder, level)
    run.items["x"] = laptop.create_entry(folder, "x", lg.pw("v1"))
    client.push()
    lg.row(run, "x")["write_policy"] = "shared"
    _all_sync(run)
    return run


def _all_sync(run) -> None:
    for vault in (run.laptop, *run.vaults.values(), run.short):
        _sync(vault, run.url)


def _whole_restore(run, backup) -> None:
    _restore(run.db, backup)
    _forget_server_cache()


def _resync(run, vault) -> dict:
    return _client(vault, run.url).full_resync(confirmed=True)


def _take_the_restored_server(device) -> None:
    if type(device) is Desktop:
        _resync(device.run, device.vault)
        return
    got = device.tab.do("refresh", confirm=True) if type(device) is Page else device.phone.do("full_resync")
    assert got["error"] is None, got


def _envelopes(run, name="dave") -> list[str]:
    """The levels of the live envelopes on the folder's current key the server holds for a member."""
    key = teamlog.current_key(_state(run.db), run.folder)
    return sorted(o["access_level"] for o in run.db._storage["vault_objects"]
                  if o["object_type"] == "envelope" and o["target_user_id"] == run.ids[name]
                  and o["parent_ref"] == key and not o["is_deleted"])


def _envelope_ids(run) -> set[str]:
    return {o["id"] for o in run.db._storage["vault_objects"] if o["object_type"] == "envelope"
            and o["target_user_id"] == run.ids["dave"] and not o["is_deleted"]}


def _the_whole_story(run, level) -> None:
    """Every device of both accounts, and a new one of each, to the end."""
    assert lg.settle(run) == []
    assert _state(run.db).access[run.folder][run.ids["dave"]] == level
    assert level in _envelopes(run)
    new = lg.fresh_device(run, "dave-new", "dave")
    assert lg.reads(new, run) == {"x": "v1"} == lg.reads(run.vaults["dave"], run)
    if level == "write":
        run.items["late"] = new.create_entry(run.folder, "late", lg.pw("late"))
        _sync(new, run.url)
        assert lg.settle(run) == []
        for vault in (run.laptop, run.short, run.vaults["bob"], lg.fresh_device(run, "admin-new", "admin")):
            assert lg.reads(vault, run) == {"x": "v1", "late": "late"}
    _nothing_waits(run, run.laptop, run.short)


def _another_device_was_first(run) -> None:
    """The second desktop takes the restored server and shares Ops there: the laptop's log forks."""
    _resync(run, run.short)
    revocation.grant_member(run.short, _client(run.short, run.url), run.ids["bob"], run.ops, "read",
                            confirm_fingerprint=lambda _fp: True)


@GRANTS
@pytest.mark.parametrize("fork", [False, True], ids=["log put back", "made again"])
def test_a_grant_the_server_lost_whole_brings_its_key(server, tmp_path, monkeypatch, had, level, fork):  # noqa: F811
    run = _team(server, tmp_path, monkeypatch, had)
    backup = copy.deepcopy(run.db._storage)
    lg._give(run, "dave", run.folder, level)
    _sync(run.vaults["dave"], run.url)
    _whole_restore(run, backup)
    if fork:
        _another_device_was_first(run)
    _resync(run, run.laptop)
    _sync(run.laptop, run.url)
    for vault in (run.short, *run.vaults.values()):
        _resync(run, vault)
    _the_whole_story(run, level)


@pytest.mark.parametrize("fork", [False, True], ids=["log put back", "made again"])
def test_a_folder_shared_first_after_the_backup(server, tmp_path, monkeypatch, fork):  # noqa: F811
    """The log names G again. Where the laptop put it back, its rows come back
    too. Where another device was first, G is gone with the database, though the
    laptop's key store still opens its key: the laptop sealed it to Dave with no
    row to put the envelope on (IntegrityError), and no pull of it ended any more."""
    run = _team(server, tmp_path, monkeypatch, "read")
    backup = copy.deepcopy(run.db._storage)
    lost = run.laptop.create_node("G")
    _sync(run.laptop, run.url)
    lg._give(run, "dave", lost, "read")  # the second desktop has not seen it
    for vault in run.vaults.values():
        _sync(vault, run.url)
    _whole_restore(run, backup)
    if fork:
        _another_device_was_first(run)
    _resync(run, run.laptop)
    for _ in range(2):  # the second one knows what the first made again
        _sync(run.laptop, run.url)
    assert run.ids["dave"] in _state(run.db).access[lost]
    run.laptop.dek_mgr.unlock_dek(teamlog.current_key(_state(run.db), lost))
    assert bool(run.laptop.db.fetchall(
        "SELECT 1 FROM deks WHERE id = ?", (teamlog.current_key(_state(run.db), lost),))) is (not fork)
    run.laptop.lock()
    run.laptop.unlock(PASSWORD)
    for vault in (run.laptop, run.short, *run.vaults.values()):
        _resync(run, vault)
    run.items["after"] = run.laptop.create_entry(run.folder, "after", lg.pw("after"))
    assert lg.settle(run) == []
    _all_sync(run)  # Carol too
    for vault in (run.laptop, run.short, *run.vaults.values(), lg.fresh_device(run, "dave-new", "dave"),
                  lg.fresh_device(run, "admin-new", "admin")):
        assert lg.reads(vault, run) == {"x": "v1", "after": "after"}
    if not fork:  # and Dave has its key
        item = run.laptop.create_entry(lost, "g", lg.pw("g1"))
        assert lg.settle(run) == []
        for vault in (run.vaults["dave"], lg.fresh_device(run, "dave-g", "dave")):
            assert _reads(vault, item) == "g1"
    # And the admin can still take Dave out.
    revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"])
    dave = run.vaults.pop("dave")
    later = _secret(run, run.laptop, "later")
    assert lg.settle(run) == []
    assert _reads(run.vaults["bob"], later) == "later"
    with pytest.raises(Exception, match="."):
        dave.dek_mgr.unlock_dek(lg.sealed_with(lg.row(run, later)))
    _nothing_waits(run, run.laptop, run.short)


@pytest.mark.parametrize("who, fork", [
    pytest.param(Page, True, id="page", marks=NODE), pytest.param(Page, False, id="page puts back", marks=NODE),
    pytest.param(Phone, True, id="phone", marks=PHONE)])
def test_whichever_device_makes_the_grant_again(server, tmp_path, monkeypatch, who, fork):  # noqa: F811
    run = _team(server, tmp_path, monkeypatch, "read")
    backup = copy.deepcopy(run.db._storage)
    lg._give(run, "dave", run.folder, "write")
    device = who(run)
    device.open()
    _whole_restore(run, backup)
    if fork:
        _another_device_was_first(run)
    try:  # the user takes the restored server's state
        _take_the_restored_server(device)
        device.pull()
        assert _state(run.db).access[run.folder][run.ids["dave"]] == "write"
        # The page holds the folder's key and seals it; the phone seals none.
        assert ("write" in _envelopes(run)) is (who is Page)
        sealed = len(_envelopes(run))
        device.pull()
        assert len(_envelopes(run)) == sealed
    finally:
        device.close()
    for vault in (run.laptop, *run.vaults.values()):
        _resync(run, vault)
    _the_whole_story(run, "write")


class _Hides(list):
    """The server's objects: it takes Dave's envelopes and never shows one."""

    def __init__(self, objects, user_id):
        self.user_id, self.taken = user_id, 0
        super().__init__(o for o in objects if o["target_user_id"] != user_id)

    def append(self, obj):
        if obj["target_user_id"] == self.user_id:
            self.taken += 1
        else:
            super().append(obj)


@NODE
def test_the_page_seals_each_key_once(server, tmp_path, monkeypatch):  # noqa: F811
    """A server that hides the envelope gets no new one on every pull."""
    run = _team(server, tmp_path, monkeypatch, "read")
    hides = run.db._storage["vault_objects"] = _Hides(run.db._storage["vault_objects"], run.ids["dave"])
    page = Page(run)
    page.open()  # signs in: the first pull
    try:
        for _ in range(3):
            page.pull()
        assert hides.taken == 1
        assert page.tab.do("login", username="admin", password=PASSWORD)["error"] is None  # another session
        assert hides.taken == 2
    finally:
        page.close()


def _erik_joins(run, tmp_path, monkeypatch) -> None:
    run.ids["erik"], run.vaults["erik"] = _join(run.url, _client(run.laptop, run.url), tmp_path, monkeypatch, "erik")
    lg._give(run, "erik", run.folder, "write")


@pytest.mark.parametrize("who", [Desktop, pytest.param(Page, marks=NODE)], ids=["laptop", "page"])
def test_an_account_the_restored_server_lacks_holds_nobodys_key_back(server, tmp_path, monkeypatch, who):  # noqa: F811
    """The backup is older than Erik's joining: the server refuses his
    envelope ('unknown target user') until he rejoins, and takes the others'."""
    run = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(run.db._storage)
    _erik_joins(run, tmp_path, monkeypatch)
    erik = run.vaults.pop("erik")
    _sync(erik, run.url)
    lg._give(run, "bob", run.folder, "write")
    lg._give(run, "dave", run.folder, "read")
    device = who(run)
    device.open()
    try:
        _whole_restore(run, backup)
        _take_the_restored_server(device)
        for _ in range(2):
            device.pull()
        assert (_envelopes(run, "bob"), _envelopes(run), _envelopes(run, "erik")) == (["read", "write"], ["read"], [])
        for name in ("bob", "dave"):
            assert lg.reads(lg.fresh_device(run, f"{name}-meanwhile", name), run) == {"x": "v1"}
        rejoin_server(erik, run.url, PASSWORD)
        device.pull()
        assert _envelopes(run, "erik") == ["write"]
    finally:
        device.close()
    for vault in (run.laptop, *run.vaults.values()):
        _resync(run, vault)
    assert lg.reads(lg.fresh_device(run, "erik-new", "erik"), run) == {"x": "v1"}
    _the_whole_story(run, "read")


@NODE
def test_nor_does_it_a_rotated_members(server, tmp_path, monkeypatch):  # noqa: F811
    """Bob rotated his identity; the page seals the key to him and to Erik, whose account is gone."""
    run = _team(server, tmp_path, monkeypatch)
    _erik_joins(run, tmp_path, monkeypatch)
    bob, erik = run.vaults["bob"], run.ids["erik"]
    _sync(bob, run.url)
    storage = run.db._storage
    storage["users"][:] = [u for u in storage["users"] if u["id"] != erik]
    storage["vault_objects"][:] = [o for o in storage["vault_objects"] if o["target_user_id"] != erik]
    _forget_server_cache()
    _rotate(bob, _client(bob, run.url), run.url).push()
    _sync(bob, run.url)
    page = Page(run)
    page.open()
    try:
        sealed = _envelopes(run, "bob")
        for _ in range(2):  # the refused one is tried again, his is not
            page.pull()
        # The admin's from before, his own device's for his new keys, the page's.
        assert _envelopes(run, "bob") == sealed == ["read", "read", "read"]
    finally:
        page.close()
    assert lg.reads(lg.fresh_device(run, "bob-new", "bob"), run) == {"x": "v1"}


@NODE
def test_the_page_seals_a_raise_made_again_in_the_same_session(server, tmp_path, monkeypatch):  # noqa: F811
    """It sent Dave the key at 'read'; then his raise comes back too, without its envelope."""
    run = _team(server, tmp_path, monkeypatch, "read")
    objects = run.db._storage["vault_objects"]
    objects[:] = [o for o in objects if o["id"] not in _envelope_ids(run)]
    page = Page(run)
    page.open()
    try:
        assert _envelopes(run) == ["read"]
        lg._give(run, "dave", run.folder, "write")
        objects[:] = [o for o in objects if o["id"] not in _envelope_ids(run) or o["access_level"] != "write"]
        page.pull()
        assert "write" in _envelopes(run)
    finally:
        page.close()


def _run_the_printed_command(run, vault, monkeypatch, line: str):
    """'sezam ...' as the resync printed it, in a terminal of that device."""
    with monkeypatch.context() as patched:
        patched.setattr(cli, "_open_vault", lambda: vault)
        patched.setattr(cli, "_unlock_vault_fresh", lambda *_a, **_k: PASSWORD)
        patched.setattr(vault, "lock", lambda: None)
        return CliRunner().invoke(cli.main, shlex.split(line.split("(")[0])[1:])


@pytest.mark.parametrize("before", ["never removed", "removed once"])
@pytest.mark.parametrize("first", ["laptop", "short"])
def test_the_command_the_resync_prints_succeeds(server, tmp_path, monkeypatch, before, first):  # noqa: F811
    """The second desktop, whose restored log says Dave reads the folder,
    removes Carol there: its re-key gives Dave the new key at 'read'. The
    laptop's log, made again, says 'write'. A member who was removed once gets
    no envelope but by this command."""
    run = _team(server, tmp_path, monkeypatch, "read")
    if before == "removed once":
        _removed_and_let_in_again(run)
        lg._give(run, "dave", run.folder, "read")
        _all_sync(run)
        _all_sync(run)
    backup = copy.deepcopy(run.db._storage)
    lg._give(run, "dave", run.folder, "write")
    _sync(run.vaults["dave"], run.url)
    _whole_restore(run, backup)
    _resync(run, run.short)
    lg.remove(run, "short desktop", "carol")
    lines = cli._lost_grant_lines(run.laptop, _resync(run, run.laptop)["lost_grants"])
    line = f"  sezam grant-access {run.ids['dave']} {run.folder} --write"
    print(lines)
    _sync(run.laptop, run.url)
    assert _state(run.db).access[run.folder][run.ids["dave"]] == "write"
    vault = getattr(run, first)
    _sync(vault, run.url)
    assert ("write" in _envelopes(run)) is (before == "never removed")
    for again in (False, True):
        had = _envelope_ids(run)
        result = _run_the_printed_command(run, vault, monkeypatch, line)
        # Once more, or where the sync brought the key already: nothing new.
        assert (_envelope_ids(run) == had) is (again or before == "never removed")
        assert result.exit_code == 0, result.output
        assert "now has write access" in result.output
        assert _envelopes(run).count("write") == 1
    for vault in run.vaults.values():
        _resync(run, vault)
    _the_whole_story(run, "write")
    # Removed in the end, he keeps no live envelope: the one at the old level goes too.
    revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"])
    run.vaults.pop("dave")
    assert lg.settle(run) == []
    assert not [o for o in run.db._storage["vault_objects"] if o["object_type"] == "envelope"
                and o["target_user_id"] == run.ids["dave"] and not o["is_deleted"]]


@pytest.mark.parametrize("grant", ["raised", "joined"])
@pytest.mark.parametrize("client", [pytest.param("old tab", marks=NODE), *REMOVERS])
def test_the_key_a_removal_made_meanwhile_reaches_him(server, tmp_path, monkeypatch, client, grant):  # noqa: F811
    """Only the log was lost. A device that knows the shorter one removed
    Carol: her re-key left Dave the new key at 'read' or not at all. The
    laptop makes his grant again, and what he wrote reaches the others."""
    run = lg.set_up(server, tmp_path, monkeypatch, grant=grant, page=None if client == "short desktop" else client)
    dave = run.vaults["dave"]
    lg.remove(run, client, "carol")
    carols = run.members["carol"]
    assert lg.settle(run) == []
    assert "write" in _envelopes(run)
    for vault in (run.laptop, run.short, dave, run.vaults["bob"], lg.fresh_device(run, "bob-new", "bob"),
                  lg.fresh_device(run, "dave-new", "dave")):
        assert lg.reads(vault, run)["made"] == "dave-made"
    later = _secret(run, dave, "later")
    assert lg.settle(run) == []
    for vault in (run.laptop, run.short, run.vaults["bob"]):
        assert _reads(vault, later) == "later"
    with pytest.raises(Exception, match="."):
        carols.dek_mgr.unlock_dek(lg.sealed_with(lg.row(run, later)))
    _nothing_waits(run, run.laptop, run.short)


def test_the_others_get_the_new_key_of_a_folder_the_log_lost_with_the_removed(server, tmp_path, monkeypatch):  # noqa: F811
    """The folder, shared with Dave and Bob in the lost part, comes back with
    the key of Dave's removal; the re-key found Bob in no log."""
    lost = {}

    def before(run):
        lost["folder"] = run.laptop.create_node("New")
        lost["item"] = run.laptop.create_entry(lost["folder"], "n", lg.pw("n1"))
        for name in ("dave", "bob"):
            lg._give(run, name, lost["folder"], "read")
        _sync(run.vaults["bob"], run.url)

    run = lg.set_up(server, tmp_path, monkeypatch, grant="joined", before_loss=before)
    lg.remove(run, "short desktop", "dave")
    assert lg.settle(run) == []
    assert list(_state(run.db).access[lost["folder"]]) == [run.ids["bob"]]
    for vault in (run.vaults["bob"], lg.fresh_device(run, "bob-new", "bob")):
        assert _reads(vault, lost["item"]) == "n1"


@pytest.mark.parametrize("whose", ["his", "everyone's"])
def test_a_key_another_admin_gave_him_comes_back_too(server, tmp_path, monkeypatch, whose):  # noqa: F811
    """The envelope that is gone was no envelope of this account's: neither
    the log nor what the laptop issued changed since it looked last."""
    run = _team(server, tmp_path, monkeypatch, "read")
    objects = run.db._storage["vault_objects"]
    run.laptop.db.execute("UPDATE access_envelopes SET created_by = ? WHERE user_id = ? OR ?",
                          (run.ids["carol"], run.ids["dave"], whose != "his"))
    _sync(run.laptop, run.url)
    objects[:] = [o for o in objects if o["id"] not in _envelope_ids(run)]
    run.laptop.db.execute("DELETE FROM access_envelopes WHERE user_id = ?", (run.ids["dave"],))
    _sync(run.laptop, run.url)
    assert _envelopes(run) == ["read"]


def test_the_admin_seals_none_to_itself(server, tmp_path, monkeypatch):  # noqa: F811
    """A member with access who took the role over: the log lists him among the folder's readers."""
    run = _team(server, tmp_path, monkeypatch, "write")
    team_migration.hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)
    _all_sync(run)
    dave = run.vaults["dave"]
    assert run.ids["dave"] in _state(run.db).access[run.folder]
    objects = run.db._storage["vault_objects"]
    objects[:] = [o for o in objects if o["id"] not in _envelope_ids(run)]
    dave.db.execute("DELETE FROM access_envelopes WHERE user_id = ?", (run.ids["dave"],))
    _sync(dave, run.url)
    assert _envelopes(run) == []


# ── to whom nothing goes ────────────────────────────────────────────────


def _gets_nothing(run, caplog) -> None:
    """Dave is in the log, reads the folder by it and has no envelope of its key: the admin is told how to give it."""
    assert _dave_in_log(run) is True and run.ids["dave"] in _state(run.db).access[run.folder]
    assert _envelopes(run) == []
    assert f"sezam grant-access {run.ids['dave']} {run.folder} --write" in caplog.text


def test_a_readmission_made_again_past_a_removal_brings_no_key(server, tmp_path, monkeypatch, holder, caplog):  # noqa: F811
    """The accepted limit of removal-unnamed (a readmission in two appends, a
    member the log named): the device lets Dave in again though the second
    desktop removed him meanwhile. He gets no key by that."""
    def before(run):
        _removed_and_let_in_again(run)
        holder(run)

    run = lg.set_up(server, tmp_path, monkeypatch, grant="raised", before_loss=before)
    dave = run.vaults["dave"]
    lg.remove(run, "short desktop", "dave")
    for _ in range(2):  # the second one knows what the first made again
        run.holder.pull()
    for vault in (run.laptop, run.short, run.laptop):
        _sync(vault, run.url)
    _gets_nothing(run, caplog)
    with pytest.raises(Exception, match="."):
        dave.dek_mgr.unlock_dek(teamlog.current_key(_state(run.db), run.folder))


def test_nor_does_one_whose_removal_re_keyed_nothing(server, tmp_path, monkeypatch, holder, caplog):  # noqa: F811
    """Dave held no folder when he was removed, both times: no re-key carries his tag."""
    run = _team(server, tmp_path, monkeypatch)
    team_migration.add_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)
    _sync(run.short, run.url)
    backup = copy.deepcopy(run.db._storage)
    _removed_and_let_in_again(run)
    holder(run)
    _whole_restore(run, backup)
    _resync(run, run.short)
    lg.remove(run, "short desktop", "dave")
    _take_the_restored_server(run.holder)
    for _ in range(2):  # the second one knows what the first made again
        run.holder.pull()
    for vault in (run.laptop, run.short):
        _resync(run, vault)
        _sync(vault, run.url)
    _gets_nothing(run, caplog)


@pytest.mark.parametrize("archive", ["served", "hidden"])
def test_a_removal_the_log_does_not_name_brings_no_key(server, tmp_path, monkeypatch, holder, caplog, archive):  # noqa: F811
    """An older server (or one that says so) took the re-key of Dave's removal
    and not the record; the re-key's archive carries his tag. The device
    makes his lost member.add and grant again. A server that hides the
    archive gains nothing: the re-key may be his."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=holder)
    run.vaults.pop("dave")
    with monkeypatch.context() as patched:
        _the_log_does_not_take_it(run, patched, "an older server")
        with pytest.raises(revocation.RekeyPending, match="may let them in again"):
            revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
        _sync(run.short, run.url)
    next(u for u in run.db._storage["users"] if u["id"] == run.ids["dave"])["status"] = "active"
    if archive == "hidden":
        key = teamlog.current_key(_state(run.db), run.folder)
        objects = run.db._storage["vault_objects"]
        gone = [o for o in objects if o["object_type"] == "dek_archive" and o["parent_ref"] == key]
        assert gone
        objects[:] = [o for o in objects if o not in gone]
    for _ in range(2):  # the second one knows what the first made again
        run.holder.pull()
    for _ in range(2):
        _sync(run.laptop, run.url)
    _gets_nothing(run, caplog)


@pytest.mark.parametrize("by", ["desktop", pytest.param("page", marks=NODE)])
def test_a_removal_behind_lost_lowerings_brings_no_key_either(server, tmp_path, monkeypatch, by):  # noqa: F811
    """The server lost its log. Two re-keys lowered Dave and Bob (K1 -> K2 -> K3),
    a third removed Carol (K3 -> K4); the admin's second device puts its copy
    back, which knows none. Only K4's archive carries her tag. Sealed K1 here,
    she counted as let in again by this admin (rule P,
    refuse_if_removed_is_back), and the next re-key gave her its key."""
    run = _team(server, tmp_path, monkeypatch, "write")
    lg._give(run, "bob", run.folder, "write")
    _all_sync(run)
    first = teamlog.current_key(_state(run.db), run.folder)
    page = Page(run)
    if by == "page":
        page.open()  # its log ends here

    def pull():
        for _ in range(2):
            page.pull() if by == "page" else _sync(run.short, run.url)

    def remove(name) -> str:
        if by == "page":
            got = page.tab.do("revoke", user_id=run.ids[name])
            said = str(got["error"] or "")  # the notice: removed, and older keys the log does not know stay
            return "" if said.startswith("admin.rekey_legacy_kept") else said
        try:
            revocation.revoke_member(run.short, _client(run.short, run.url), run.ids[name])
        except revocation.RekeyPending as exc:
            return str(exc)
        return ""

    try:
        for name in ("dave", "bob"):
            lg._give(run, name, run.folder, "read")
            _sync(run.laptop, run.url)
        revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["carol"])
        _lose_the_log(run.db)
        pull()
        assert teamlog.current_key(_state(run.db), run.folder) == first
        assert _envelopes(run) == _envelopes(run, "bob") == ["write"] and _envelopes(run, "carol") == []
        said = remove("bob")
        assert run.ids["carol"] in said and ("again first" in said or "rekey_removed_is_back" in said), said
        assert teamlog.current_key(_state(run.db), run.folder) == first
        assert remove("carol") == ""
        if by == "page":  # it refused before it sent anything: the admin repeats it
            assert remove("bob") == ""
        pull()
    finally:
        if by == "page":
            page.close()
    assert teamlog.current_key(_state(run.db), run.folder) != first
    assert _envelopes(run, "carol") == _envelopes(run, "bob") == [] and _envelopes(run) == ["write"]


def test_one_removed_before_whose_key_is_gone_or_does_not_open(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    """Let in again and given the folder to read. A key this device gave him
    since, sealed under an identity it rotated away, is sealed again as
    anybody's; one that is gone takes the command, which gives him no more
    than the log does."""
    run = _team(server, tmp_path, monkeypatch, "read")
    _removed_and_let_in_again(run)
    lg._give(run, "dave", run.folder, "read")
    _all_sync(run)
    _all_sync(run)
    dave, objects = run.ids["dave"], run.db._storage["vault_objects"]
    sealed, key = len(_envelopes(run)), teamlog.current_key(_state(run.db), run.folder)
    pk = bytes.fromhex(_state(run.db).members[dave].encryption_pk)
    old = create_envelope(run.laptop.dek_mgr.unlock_dek(key), bytes(PrivateKey.generate()), pk)
    run.laptop.db.execute("UPDATE access_envelopes SET encrypted_dek = ? WHERE user_id = ? AND dek_id = ?", (old, dave, key))
    run.laptop.db.set_meta(OWN_ENVELOPES_CHECKED_META, "")  # what it looked at last is not this
    _sync(run.laptop, run.url)
    assert _envelopes(run) == ["read"] * (sealed + 1)
    objects[:] = [o for o in objects if o["id"] not in _envelope_ids(run)]
    run.laptop.db.execute("DELETE FROM access_envelopes WHERE user_id = ?", (dave,))
    _sync(run.laptop, run.url)
    assert _envelopes(run) == []
    assert f"'sezam grant-access {dave} {run.folder}'" in caplog.text


@NODE
def test_the_page_seals_nothing_while_a_removal_of_its_own_waits(server, tmp_path, monkeypatch):  # noqa: F811
    """The removal's re-key did not go out: the page has yet to say in the log that Dave is out."""
    run = _team(server, tmp_path, monkeypatch, "read")
    hides = run.db._storage["vault_objects"] = _Hides(run.db._storage["vault_objects"], run.ids["dave"])
    page = Page(run)
    page.open()
    try:
        assert hides.taken == 1
        said = page.tab.do("revoke", user_id=run.ids["dave"], fail={
            "method": "POST", "path": "/api/sync", "mode": "before", "always": True})["error"]
        assert "network down" in said
        assert _dave_in_log(run) is True
        page.tab = WebTab(run.url, tmp_path / "again.log", idb=page.tab.close())
        assert page.tab.do("login", username="admin", password=PASSWORD)["error"] is None
        page.pull()
        assert _dave_in_log(run) is True and hides.taken == 1
    finally:
        page.close()


def test_a_lowered_member_gets_the_new_key_at_the_lower_level(server, tmp_path, monkeypatch):  # noqa: F811
    """The lowering and its re-key were lost whole, and the log put back."""
    run = _team(server, tmp_path, monkeypatch, "write")
    backup = copy.deepcopy(run.db._storage)
    lg._give(run, "dave", run.folder, "read")
    _all_sync(run)
    assert _envelopes(run) == ["read"]
    _whole_restore(run, backup)
    _resync(run, run.laptop)
    _sync(run.laptop, run.url)
    for vault in (run.short, *run.vaults.values()):
        _resync(run, vault)
    _the_whole_story(run, "read")
    assert _envelopes(run) == ["read"]
