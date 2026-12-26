"""R13 restore-fix, H1 (D4 (1); found on a real MariaDB by the log-mark review).

The laptop removes Carol, which re-keys folder F from K1 to K2. The whole
database is then restored from before that, the admin's second desktop does
the documented full resync and changes the team, and the laptop does its full
resync. The laptop follows the server's log and queues its lost records again:
member.remove, and folder.key naming K2 - which the same resync prunes, since
the server does not hold it. On 298a1b4 the record went out: F's key by the log
was one no device but the laptop had. x was readable on the laptop alone, no
write into F was taken from anybody, for good. When the second desktop had
re-keyed F itself, the log refused folder.key, and Carol's removal was set
aside with it: she stayed a member with the current key.

A re-key the server lost is not queued again. The removal is, it leaves F
waiting for a re-key, and the next push makes one from K1. The page and the
phone, which make this account's lost records again on their own, ask the
server which of the new keys it holds.

Revision 1 (review 1). B1: a member who had synced two lost re-keys of F
waited for the second for good, as nobody makes it again; a lost record the
server's side settled is no longer waited for (team_log_fork._settled_there,
page webSettledThere, phone _settledThere), a lost removal still is. B2: the
record stayed when the lost key was still in use for a kept item, and the log
named a key the server never got; only F's own row, kept on it, keeps it now.

Each story runs to the end on every device, a new one included.
"""

from __future__ import annotations

import copy
import shutil
from types import SimpleNamespace

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, revocation, team_log_fork
from sezam.vault.sync_client import SyncClient
from sezam.vault.team_log_state import _set_queued_changes, queued_changes
from tests.team_log_vectors import F1, F2, A, B, C, K, Log
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join
from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401  (node 24)
from tests.test_rollback_commit_token_sm7 import _folder, _restore, _two_devices
from tests.test_team_log_desktop import _forget_server_cache


def _yes(_fingerprint) -> bool:
    return True


def _pw(value: str) -> list[dict]:
    return [{"key": "password", "value": value, "sensitive": True}]


def _team(server, tmp_path, monkeypatch) -> SimpleNamespace:  # noqa: F811
    """The admin's two desktops; Carol and Dave write F, Eve has nothing."""
    url, db = server
    laptop, second = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    team = SimpleNamespace(url=url, db=db, laptop=laptop, second=second, folder=folder, ids={}, vaults={},
                           tmp_path=tmp_path)
    for name in ("carol", "dave", "eve"):
        team.ids[name], team.vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
        if name != "eve":
            _grant(team, laptop, name, folder)
    team.x = laptop.create_entry(folder, "x", _pw("v1"))
    client.push()
    for vault in (second, *team.vaults.values()):
        _sync(vault, url)
    return team


def _grant(team, vault, name, folder, level="write") -> None:
    revocation.grant_member(vault, _client(vault, team.url), team.ids[name], folder, level, confirm_fingerprint=_yes)


def _revoke(team, vault, name) -> None:
    revocation.revoke_member(vault, _client(vault, team.url), team.ids[name])


def _key(team, folder=None) -> str:
    return teamlog.current_key(_state(team.db), folder or team.folder)


def _resync(team, vault) -> None:
    _client(vault, team.url).full_resync(confirmed=True)


def _restored(team, backup) -> None:
    _restore(team.db, backup)
    _forget_server_cache()


def _second_changes_the_team(team) -> None:
    """The second desktop's full resync, then another folder shared with Dave."""
    _resync(team, team.second)
    other = team.second.create_node("G2")
    _client(team.second, team.url).push()
    _grant(team, team.second, "dave", other)


def _reads(vault, entry_id) -> str:
    return vault.get_field_value(entry_id, "password")


def _on_server(team, object_id) -> bool:
    return any(o["id"] == object_id and not o["is_deleted"] for o in team.db._storage["vault_objects"])


def _everybody_ends_synced(team, *, members=("dave",), removed=("carol",)) -> None:
    """x and a new item in F are read by everybody who should, a new device
    of the admin included; a removed member has no envelope of F's key."""
    for _ in range(2):
        for vault in (team.laptop, team.second, *(team.vaults[name] for name in members)):
            _sync(vault, team.url)
    state = _state(team.db)
    assert teamlog.may_seal(state, team.folder)
    key = teamlog.current_key(state, team.folder)
    assert _on_server(team, key), "the log names a key the server does not hold"
    later = team.second.create_entry(team.folder, "later", _pw("later"))
    _sync(team.second, team.url)
    assert _on_server(team, later)
    new = _vault(team.tmp_path / f"new{len(list(team.tmp_path.glob('new*')))}", "admin")
    cli._server_connect_flow(team.url, new, PASSWORD)
    for vault in (team.laptop, team.second, new, *(team.vaults[name] for name in members)):
        _sync(vault, team.url)
        assert (_reads(vault, team.x), _reads(vault, later)) == ("v1", "later")
    for name in removed:
        assert not state.members[team.ids[name]].active
        assert not [o for o in team.db._storage["vault_objects"] if o["object_type"] == "envelope"
                    and o["target_user_id"] == team.ids[name] and o["parent_ref"] == key and not o["is_deleted"]]
    for vault in (team.laptop, team.second):
        assert not pending_states.rekey_batch(vault.db)
        assert not _client(vault, team.url).pending_team_changes()


@pytest.mark.parametrize("change", ["shares another folder", "grants F to Eve", "removes Dave"])
def test_a_removal_the_restore_lost_is_made_again_with_a_new_key(server, tmp_path, monkeypatch, change):  # noqa: F811
    team = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(team.db._storage)
    _revoke(team, team.laptop, "carol")
    lost_key = _key(team)
    _restored(team, backup)

    if change == "shares another folder":
        _second_changes_the_team(team)
    elif change == "grants F to Eve":
        _resync(team, team.second)
        _grant(team, team.second, "eve", team.folder)
    else:
        _resync(team, team.second)
        _revoke(team, team.second, "dave")
    _resync(team, team.laptop)

    queued = _client(team.laptop, team.url).pending_team_changes()
    assert [kind for kind, _ in queued] == ["member.remove"]
    assert not _client(team.laptop, team.url).set_aside_team_changes()
    if change == "grants F to Eve":
        members, removed = ("dave", "eve"), ("carol",)
    elif change == "removes Dave":
        members, removed = (), ("carol", "dave")
    else:
        members, removed = ("dave",), ("carol",)
    _everybody_ends_synced(team, members=members, removed=removed)
    assert _key(team) != lost_key


def test_a_second_full_resync_before_the_push_changes_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    team = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(team.db._storage)
    _revoke(team, team.laptop, "carol")
    _restored(team, backup)
    _second_changes_the_team(team)

    _resync(team, team.laptop)
    _resync(team, team.laptop)
    _everybody_ends_synced(team)


def test_the_resync_stopped_after_the_log_was_followed_is_repeated(server, tmp_path, monkeypatch):  # noqa: F811
    """The log is followed (and its lost records queued) before the resync's
    own transaction: a device closed in between holds the queued re-key."""
    team = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(team.db._storage)
    _revoke(team, team.laptop, "carol")
    _restored(team, backup)
    _second_changes_the_team(team)

    def closed(*_args):
        raise OSError("closed")
    with monkeypatch.context() as patch:
        patch.setattr(SyncClient, "_drop_rekeys_the_server_lost", closed, raising=False)
        with pytest.raises(OSError, match="closed"):
            _resync(team, team.laptop)
    assert "folder.key" in [kind for kind, _ in _client(team.laptop, team.url).pending_team_changes()]

    _resync(team, team.laptop)
    _everybody_ends_synced(team)


def test_a_lowered_members_re_key_is_made_again(server, tmp_path, monkeypatch):  # noqa: F811
    """The same for the re-key a lowered level asks for (R16)."""
    team = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(team.db._storage)
    first_key = _key(team)
    _grant(team, team.laptop, "dave", team.folder, "read")
    _sync(team.laptop, team.url)
    lost_key = _key(team)
    assert lost_key != first_key
    _restored(team, backup)
    _second_changes_the_team(team)

    _resync(team, team.laptop)
    _everybody_ends_synced(team, members=("dave", "carol"), removed=())
    assert _key(team) not in (first_key, lost_key)
    assert not teamlog.may_write(_state(team.db), team.folder, team.ids["dave"])


def test_a_folder_shared_first_after_the_backup_does_not_hold_back_the_removal(server, tmp_path,  # noqa: F811
                                                                               monkeypatch):
    """G, made and shared after the backup, is gone with it: its first
    folder.key replaces no key and stays queued. Without it the log refused the
    grant of G queued beside it, and Carol's removal, one batch with both, was
    set aside: she kept F."""
    team = _team(server, tmp_path, monkeypatch)
    backup = copy.deepcopy(team.db._storage)
    new_folder = team.laptop.create_node("G")
    _client(team.laptop, team.url).push()
    _grant(team, team.laptop, "dave", new_folder)
    _revoke(team, team.laptop, "carol")
    _restored(team, backup)
    _second_changes_the_team(team)

    _resync(team, team.laptop)
    assert not _client(team.laptop, team.url).set_aside_team_changes()
    _everybody_ends_synced(team)
    assert not _client(team.laptop, team.url).set_aside_team_changes()


def _only_the_log_goes_back(team, then, lowered=("dave",)) -> str:
    """The level of each of ``lowered`` goes down, which re-keys F; ``then``
    runs, the server loses the end of its log alone, and a new desktop changes
    the team on it. Returns F's key, which the server still serves."""
    log_before = copy.deepcopy(team.db._storage["team_log"])
    for name in lowered:
        _grant(team, team.laptop, name, team.folder, "read")
        _sync(team.laptop, team.url)
    then()
    kept_key = _key(team)
    team.db._storage["team_log"] = log_before
    _forget_server_cache()
    short = _vault(team.tmp_path / "short", "admin")
    cli._server_connect_flow(team.url, short, PASSWORD)
    other = short.create_node("G2")
    _client(short, team.url).push()
    _grant(team, short, "eve", other)
    assert _key(team) != kept_key
    return kept_key


def test_a_re_key_the_server_still_holds_is_named_again(server, tmp_path, monkeypatch):  # noqa: F811
    """Only the log went back: the server's items are sealed with K2 and it
    serves K2, so the record that names it goes out as it was."""
    team = _team(server, tmp_path, monkeypatch)
    kept_key = _only_the_log_goes_back(team, lambda: None)

    _resync(team, team.laptop)
    queued = _client(team.laptop, team.url).pending_team_changes()
    assert [data["dek_id"] for kind, data in queued if kind == "folder.key"] == [kept_key]
    _client(team.laptop, team.url).push()
    assert _key(team) == kept_key


def test_two_re_keys_of_a_folder_the_server_still_holds_are_named_again(server, tmp_path, monkeypatch):  # noqa: F811
    team = _team(server, tmp_path, monkeypatch)
    first_key = _key(team)
    kept_key = _only_the_log_goes_back(team, lambda: None, lowered=("dave", "carol"))

    _resync(team, team.laptop)
    queued = [data for kind, data in _client(team.laptop, team.url).pending_team_changes() if kind == "folder.key"]
    assert [queued[0]["prev_dek_id"], queued[1]["dek_id"]] == [first_key, kept_key]
    _client(team.laptop, team.url).push()
    assert _key(team) == kept_key


@pytest.mark.parametrize("names", [("carol",), ("carol", "eve")], ids=["one removal", "two removals"])
def test_an_item_kept_under_the_lost_key_names_it_no_more(server, tmp_path, monkeypatch, names):  # noqa: F811
    """Review 1 B2: x is Dave's; the second desktop's removal of Dave landed
    after the restore, its re-key did not. The laptop refuses the served x and
    keeps its own, sealed with the lost key, and with it that key. One lost
    removal: the log named the key, which never reached the server. Two: only
    the last was named, the log refused it, and both removals were set aside."""
    team = _team(server, tmp_path, monkeypatch)
    _grant(team, team.laptop, "eve", team.folder)
    team.x = team.vaults["dave"].create_entry(team.folder, "x of Dave", _pw("v1"))
    _sync(team.vaults["dave"], team.url)
    for vault in (team.laptop, team.second):
        _sync(vault, team.url)
    backup = copy.deepcopy(team.db._storage)
    for name in names:
        _revoke(team, team.laptop, name)
        _sync(team.laptop, team.url)
    lost_key = _key(team)
    _restored(team, backup)
    _resync(team, team.second)
    send = SyncClient._request

    def lost(self, method, path, *args, **kwargs):
        if method == "POST" and path.startswith("/api/sync"):
            raise OSError("lost")
        return send(self, method, path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(SyncClient, "_request", lost)
        with pytest.raises(revocation.RekeyPending):
            _revoke(team, team.second, "dave")
    assert teamlog.is_stale(_state(team.db), team.folder)

    _resync(team, team.laptop)
    assert team.laptop.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (lost_key,))
    assert [kind for kind, _ in _client(team.laptop, team.url).pending_team_changes()] == ["member.remove"] * len(names)
    _everybody_ends_synced(team, members=() if len(names) == 2 else ("eve",), removed=(*names, "dave"))
    assert not _client(team.laptop, team.url).set_aside_team_changes()


@pytest.mark.parametrize("served, row, stays", [
    (["K1"], "K1", []),
    (["K1", "K2"], "K1", ["K2"]),
    (["K1"], "K2", ["K2"]),
    (["K1"], "K3", ["K2", "K3"]),
], ids=["whole restore", "the server holds the first", "the folder is kept on the first", "the folder is kept on the last"])
def test_a_lost_re_key_stays_with_those_before_it(tmp_path, served, row, stays):
    """Each folder.key names the key it replaces: one named without the one
    before it is refused, and the removals beside it are set aside (B2)."""
    vault = _vault(tmp_path / "v", "admin")
    folder = vault.create_node("F")
    first = vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    for key in ("K2", "K3"):
        vault.db.execute("INSERT INTO deks SELECT ?, " + ", ".join(
            r["name"] for r in vault.db.fetchall("SELECT name FROM pragma_table_info('deks') WHERE name != 'id'"))
            + " FROM deks WHERE id = ?", (key, first))
    vault.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (first if row == "K1" else row, folder))
    queue = [["member.remove", {"user_id": "carol"}],
             ["folder.key", {"folder": folder, "dek_id": "K2", "prev_dek_id": "K1", "gen": 1}],
             ["member.remove", {"user_id": "eve"}],
             ["folder.key", {"folder": folder, "dek_id": "K3", "prev_dek_id": "K2", "gen": 2}]]
    _set_queued_changes(vault.db, queue)
    SyncClient._drop_rekeys_the_server_lost(SimpleNamespace(_db=vault.db), served)
    assert queued_changes(vault.db) == [c for c in queue if c[0] == "member.remove" or c[1]["dek_id"] in stays]


def _page_or_phone(device, team, username="admin"):
    """(refresh, open the folder's items, close) of the user's page or phone."""
    if device == "page":
        from tests.web_tab import WebTab

        tab = WebTab(team.url, team.tmp_path / "tab.log")
        assert tab.do("login", username=username, password=PASSWORD)["error"] is None

        def refresh(resync):
            reply = tab.do("refresh", confirm=resync)
            if reply["error"] or reply["view"].get("teamLogRefused"):
                raise RuntimeError(f"{reply['error']} {reply['alerts']}")
            return [entry["password"] for entry in reply["view"]["entries"]]
        return refresh, tab.close
    from tests.phone_device import PhoneDevice

    (team.tmp_path / "ph").mkdir()
    phone = PhoneDevice(team.url, team.tmp_path / "ph")
    assert phone.do("connect", username=username, password=PASSWORD)["error"] is None

    def refresh(resync):
        reply = phone.do("full_resync", password=PASSWORD) if resync else phone.do("sync")
        if reply["error"]:
            raise RuntimeError(reply["error"])
        return [entry["value"] for entry in reply["view"]["entries"]]
    return refresh, phone.close


DEVICES = pytest.mark.parametrize("device", [
    "page",
    pytest.param("phone", marks=pytest.mark.skipif(shutil.which("flutter") is None, reason="needs flutter")),
])
DEVICES_OF_DAVE = pytest.mark.parametrize("device", ["desktop", *DEVICES.args[1]])
LOWERED_ON_THE_PHONE = pytest.param("lowered", "read", "phone", marks=DEVICES.args[1][1].marks)


def _dave_on(device, team):
    """(refresh, close) of Dave's desktop, page or phone (_page_or_phone)."""
    if device != "desktop":
        return _page_or_phone(device, team, "dave")
    dave = team.vaults["dave"]

    def refresh(resync):
        _resync(team, dave) if resync else _sync(dave, team.url)
        return sorted(_reads(dave, row["id"]) for row in dave.db.fetchall(
            "SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0", (team.folder,)))
    return refresh, lambda: None


@DEVICES
def test_the_page_and_the_phone_name_no_key_the_server_lost(server, tmp_path, monkeypatch, device):  # noqa: F811
    """The page (or phone) alone makes the lost records again, those of G
    (shared first after the backup) included; the laptop stays closed. The
    page makes the re-key too (R13 restore-2: an admin may have nothing but the
    page); after the phone the second desktop's push does."""
    team = _team(server, tmp_path, monkeypatch)
    refresh, close = _page_or_phone(device, team)
    try:
        backup = copy.deepcopy(team.db._storage)
        new_folder = team.laptop.create_node("G")
        _client(team.laptop, team.url).push()
        _grant(team, team.laptop, "dave", new_folder)
        _revoke(team, team.laptop, "carol")
        lost_key = _key(team)
        assert refresh(False) == ["v1"]
        _restored(team, backup)
        _second_changes_the_team(team)

        assert refresh(True) == ["v1"]
        state = _state(team.db)
        assert not state.members[team.ids["carol"]].active
        assert teamlog.is_stale(state, team.folder) == (device == "phone")
        assert teamlog.current_key(state, team.folder) != lost_key
        _sync(team.second, team.url)
        assert refresh(False) == ["v1"]
        _resync(team, team.laptop)
        _everybody_ends_synced(team)
        assert sorted(refresh(False)) == ["later", "v1"]
    finally:
        close()


@DEVICES
def test_the_page_and_the_phone_name_a_key_the_server_holds(server, tmp_path, monkeypatch, device):  # noqa: F811
    team = _team(server, tmp_path, monkeypatch)
    refresh, close = _page_or_phone(device, team)
    try:
        kept_key = _only_the_log_goes_back(team, lambda: refresh(False))
        refresh(False)
        assert _key(team) == kept_key
    finally:
        close()


@DEVICES_OF_DAVE
def test_a_member_who_synced_two_lost_re_keys_follows(server, tmp_path, monkeypatch, device):  # noqa: F811
    """Review 1 B1. Both removals re-keyed F and Dave synced both. The second
    desktop removes Carol again, with a key of its own; Dave still waits for
    Eve's removal, and once the laptop made it again he follows."""
    team = _team(server, tmp_path, monkeypatch)
    _grant(team, team.laptop, "eve", team.folder)
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        _sync(vault, team.url)
    refresh, close = _dave_on(device, team)
    try:
        backup = copy.deepcopy(team.db._storage)
        for name in ("carol", "eve"):
            _revoke(team, team.laptop, name)
            _sync(team.laptop, team.url)
        assert refresh(False) == ["v1"]
        _restored(team, backup)
        _resync(team, team.second)
        _revoke(team, team.second, "carol")
        _sync(team.second, team.url)
        assert not teamlog.is_stale(_state(team.db), team.folder)
        # The page waits too (tests/test_r16_fork_following.py), but a browser
        # that takes the restored server while it waits keeps its lost copy of
        # x: older than this fix, docs/ZNAME_OBMEDZENIA.md.
        if device != "page":
            with pytest.raises(RuntimeError, match="this device saw is not on the server"):
                refresh(True)

        _resync(team, team.laptop)
        _sync(team.laptop, team.url)
        assert refresh(True) == ["v1"]
        _everybody_ends_synced(team, removed=("carol", "eve"))
        assert sorted(refresh(False)) == ["later", "v1"]
    finally:
        close()


@pytest.mark.parametrize("lost, then, device", [
    ("lowered", "read", "desktop"), ("lowered", "read", "page"), LOWERED_ON_THE_PHONE,
    ("lowered", "removed", "desktop"), ("removed", "removed", "desktop"),
])
def test_a_member_follows_when_the_lost_re_keys_reason_is_gone(server, tmp_path, monkeypatch,  # noqa: F811
                                                               lost, then, device):
    """Review 2 B1. Eve got F after the backup and was lowered (or removed),
    which re-keyed F; Dave synced it. The second desktop settles Eve's access
    another way, so nothing asks for a re-key of F any more and nobody makes
    one: Dave waited for it for good, his private items too."""
    team = _team(server, tmp_path, monkeypatch)
    dave = team.vaults["dave"]
    other = team.laptop.create_node("G0")
    _client(team.laptop, team.url).push()
    _grant(team, team.laptop, "eve", other)  # in the log, without F
    for vault in (team.laptop, team.second, dave):
        _sync(vault, team.url)
    refresh, close = _dave_on(device, team)
    try:
        backup = copy.deepcopy(team.db._storage)
        first_key = _key(team)
        _grant(team, team.laptop, "eve", team.folder)
        _sync(team.laptop, team.url)
        _grant(team, team.laptop, "eve", team.folder, "read") if lost == "lowered" else _revoke(
            team, team.laptop, "eve")
        for vault in (team.laptop, dave):
            _sync(vault, team.url)
        assert refresh(False) == ["v1"]
        assert _key(team) != first_key
        _restored(team, backup)
        _resync(team, team.second)
        if then == "read":
            _grant(team, team.second, "eve", team.folder, "read")
        else:
            _revoke(team, team.second, "eve")
        _sync(team.second, team.url)

        _resync(team, team.laptop)
        _sync(team.laptop, team.url)
        # Eve reads F: nobody keys it again. Removed, she may hold its key (review 3 B1).
        assert (_key(team) == first_key) == (then == "read")
        assert refresh(True) == ["v1"]
        _resync(team, dave)
        # Eve as a reader: the laptop makes her lost write level again, and its
        # envelope with it (rule D of D5, lost grant D).
        kept = ("eve",) if then == "read" else ()
        _everybody_ends_synced(team, members=("dave", "carol", *kept), removed=("eve",) if then == "removed" else ())
        assert sorted(refresh(False)) == ["later", "v1"]
        private = dave.create_entry(dave.db.get_meta("root_node_id"), "private", _pw("p"))
        _sync(dave, team.url)
        assert _on_server(team, private)
    finally:
        close()


def _readmit(team, name) -> None:
    """As 'sezam team-log readmit' without a folder: remove and add in one append, then the re-key."""
    client, user_id = _client(team.laptop, team.url), team.ids[name]
    keys = client.team_state().members[user_id]
    client.append_team_log([("member.remove", {"user_id": user_id}), ("member.add", {
        "user_id": user_id, "signing_pk": keys.signing_pk, "encryption_pk": keys.encryption_pk, "role": "member"})])
    client.pin_envelope_holder_keys(exclude=(user_id,))
    assert team.laptop.rekey_after_revocation(user_id) > 0


@pytest.mark.parametrize("lost, then, first", [
    ("lowered", "removed", "laptop"), ("removed", "removed", "laptop"),
    ("lowered", "removed", "page"), ("removed", "removed", "page"),
    ("lowered", "removed and added back", "laptop"), ("removed", "removed and added back", "laptop"),
    ("removed", "removed and added back", "page"),
    pytest.param("removed", "removed and added back", "phone", marks=DEVICES.args[1][1].marks),
    ("readmitted", "removed", "laptop"), ("readmitted", "removed", "page"),
])
def test_who_took_the_replaced_key_after_the_backup_does_not_keep_it(server, tmp_path, monkeypatch,  # noqa: F811
                                                                     lost, then, first):
    """Review 3 B1. Eve and Frank got F after the backup, their devices took
    its key, and both were lowered (or removed), which re-keyed F. The second
    desktop removes them after the restore (and lets them in again, without
    F): the log served never named them in F and asks for no new key. New
    items went under the key they hold.

    Review 1 of int10-b, B1: removed by both and let in again, the device that
    follows the log made the lost grant again without the removal after it:
    they got the folder back, and nobody was told.

    Integration of lost grant D ("readmitted"): the lost part removed them and
    let them in again in one append. The server's log holds one half of that,
    so the laptop follows it without the readmit and the grant before it; that
    grant still says who holds the key."""
    team = _team(server, tmp_path, monkeypatch)
    team.ids["frank"], team.vaults["frank"] = _join(
        team.url, _client(team.laptop, team.url), tmp_path, monkeypatch, "frank")
    lost_holders = ("eve", "frank")
    other = team.laptop.create_node("G0")
    _client(team.laptop, team.url).push()
    for name in lost_holders:
        _grant(team, team.laptop, name, other)  # in the log, without F
    for vault in (team.laptop, team.second, *team.vaults.values()):
        _sync(vault, team.url)
    refresh, close = _page_or_phone(first, team) if first != "laptop" else (None, lambda: None)

    def level(name):
        return _state(team.db).access[team.folder].get(team.ids[name])
    try:
        backup = copy.deepcopy(team.db._storage)
        first_key = _key(team)
        for name in lost_holders:
            _grant(team, team.laptop, name, team.folder)
        _sync(team.laptop, team.url)
        for name in lost_holders:
            _sync(team.vaults[name], team.url)
            assert team.vaults[name].opens_key(first_key)
        for name in lost_holders:
            if lost == "lowered":
                _grant(team, team.laptop, name, team.folder, "read")
            elif lost == "removed":
                _revoke(team, team.laptop, name)
            else:
                _readmit(team, name)
            _sync(team.laptop, team.url)
        assert _key(team) != first_key
        _sync(team.vaults["dave"], team.url)
        if refresh:
            assert refresh(False) == ["v1"]
        _restored(team, backup)
        _resync(team, team.second)
        for name in lost_holders:
            _revoke(team, team.second, name)
            if then == "removed and added back":
                keys = _state(team.db).members[team.ids[name]]
                _client(team.second, team.url).append_team_log([("member.add", {
                    "user_id": team.ids[name], "signing_pk": keys.signing_pk, "encryption_pk": keys.encryption_pk,
                    "role": "member"})])
        _sync(team.second, team.url)

        if refresh:
            assert refresh(True) == ["v1"]
            # R13 restore-2: the page noted them itself; the phone keys nothing.
            assert (_key(team) == first_key) == (first == "phone")
            assert [level(name) for name in lost_holders] == [None, None]
        _resync(team, team.laptop)
        _sync(team.laptop, team.url)
        assert [level(name) for name in lost_holders] == [None, None]
        assert not any(team.vaults[name].opens_key(_key(team)) for name in lost_holders)
        _resync(team, team.vaults["dave"])
        _everybody_ends_synced(team, members=("dave", "carol"), removed=lost_holders if then == "removed" else ())
        key = _key(team)
        assert key != first_key
        if then == "removed and added back":
            for name in lost_holders:
                _sync(team.vaults[name], team.url)
        assert not any(team.vaults[name].opens_key(key) for name in lost_holders)
    finally:
        close()


@pytest.mark.parametrize("device", ["laptop", *DEVICES.args[1]])
def test_a_level_a_lost_removal_took_does_not_come_back(server, tmp_path, monkeypatch, device):  # noqa: F811
    """Review 1 of int10-b, B1. Eve read F, was raised to write after the
    backup and removed. The second desktop removes her too and lets her in
    again as a reader: she stays one."""
    team = _team(server, tmp_path, monkeypatch)
    _grant(team, team.laptop, "eve", team.folder, "read")
    for vault in (team.laptop, team.second):
        _sync(vault, team.url)
    refresh, close = _page_or_phone(device, team) if device != "laptop" else (None, lambda: None)
    try:
        backup = copy.deepcopy(team.db._storage)
        _grant(team, team.laptop, "eve", team.folder)
        _sync(team.laptop, team.url)
        _revoke(team, team.laptop, "eve")
        if refresh:
            assert refresh(False) == ["v1"]
        _restored(team, backup)
        _resync(team, team.second)
        keys = _state(team.db).members[team.ids["eve"]]
        _revoke(team, team.second, "eve")
        _client(team.second, team.url).append_team_log([("member.add", {
            "user_id": team.ids["eve"], "signing_pk": keys.signing_pk, "encryption_pk": keys.encryption_pk,
            "role": "member"})])
        _grant(team, team.second, "eve", team.folder, "read")

        if refresh:
            assert refresh(True) == ["v1"]
        else:
            _resync(team, team.laptop)
            _sync(team.laptop, team.url)
        assert _state(team.db).access[team.folder][team.ids["eve"]] == "read"
        assert not _client(team.laptop, team.url).set_aside_team_changes()
    finally:
        close()


def test_only_who_was_let_into_a_re_keyed_folder_is_noted(tmp_path):
    """The rule behind it: F1 went from K1 to K2 after B got it; C got only F2,
    whose first key replaces none. A member's device notes nobody."""
    log = Log().genesis().member(B).member(C).key(F1, 0, K[1], None)
    fork = len(log.records)
    log.access(F1, B, "write").key(F2, 0, K[3], None).access(F2, C, "write").key(F1, 1, K[2], K[1])
    vault = _vault(tmp_path / "v", "admin")
    for user, noted in ((C, None), (A, {K[1]: [B.uid]})):
        team_log_fork._note_who_held_the_replaced_keys(vault.db, user.uid, log.records[fork:])
        assert vault.db.get_meta_json(pending_states.LEAKED_GRANTS_META) == noted


@pytest.mark.parametrize("lost", ["a new folder and its re-key", "a level of a member removed since"])
def test_a_member_does_not_wait_for_what_nobody_makes_again(server, tmp_path, monkeypatch, lost):  # noqa: F811
    """The rest of B1's class. G, shared first after the backup and re-keyed
    by Carol's removal: its first key is named again, the second not. Carol's
    level, lowered on the laptop: the second desktop removed her since."""
    team = _team(server, tmp_path, monkeypatch)
    dave = team.vaults["dave"]
    backup = copy.deepcopy(team.db._storage)
    if lost == "a new folder and its re-key":
        new_folder = team.laptop.create_node("G")
        _client(team.laptop, team.url).push()
        for name in ("dave", "carol"):
            _grant(team, team.laptop, name, new_folder)
        first_key = _key(team, new_folder)
        _revoke(team, team.laptop, "carol")
        _sync(team.laptop, team.url)
        assert _key(team, new_folder) != first_key
    else:
        _grant(team, team.laptop, "carol", team.folder, "read")
        _sync(team.laptop, team.url)
    _sync(dave, team.url)
    _restored(team, backup)
    _second_changes_the_team(team)
    if lost == "a level of a member removed since":
        _revoke(team, team.second, "carol")

    _resync(team, team.laptop)
    _sync(team.laptop, team.url)
    _resync(team, dave)
    _everybody_ends_synced(team)


def test_the_page_asks_for_no_more_keys_at_once_than_the_server_answers():
    """MAX_HELD_IDS (200): over it the server answers 422, on every pull."""
    out = _run_source(_function("webRekeysTheServerLost"), """(async () => {
      const asked = [];
      apiFetch = async (url, options) => {
        asked.push(options.body.ids.length);
        return { objects: options.body.ids.filter(id => id !== 'k7' && id !== 'k420').map(id => ({ id })) };
      };
      const bodies = Array.from({ length: 450 }, (_, i) => (
        { type: 'folder.key', data: { dek_id: `k${i}`, prev_dek_id: `p${i}` } }));
      const lost = await webRekeysTheServerLost(bodies);
      return { asked, lost: [...lost] };
    })()""")
    assert out == {"asked": [200, 200, 50], "lost": ["k7", "k420"]}
