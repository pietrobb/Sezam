"""One own key that opens nowhere on this device keeps nothing else shut.

SPEC G4: such a key is named and stops nothing. The right password is the one
that opens the private keys; it opens the vault whatever one folder's key does,
and a wrong one is refused as wrong. The row of the dead key is never written
over by a copy that does not open either, nor deleted: its key comes back from
the server, from another device of the account or from the admin.
"""

from __future__ import annotations

import os
import shutil
import sys

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault import oplock, outbox
from sezam.vault.crud import Vault
from sezam.vault.pending_states import pending_states
from sezam.vault.revocation import grant_member, push_with_queued_revocations
from sezam.vault.sync_client import KeyEpochStale
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_key_change_cut_everywhere import (  # noqa: F401
    NEW, _change, _learns, _never_kept, _syncs, _wrap_instead, pair,
)
from tests.test_key_change_keeps_the_last_copy import _in_step, _new_device_reads, _reads
from tests.test_r13_sa3_rejoin_drops_lost_servers_holds import _admin_behind_the_members_key_change
from tests.test_rollback_commit_token_sm7 import _restore
from tests.test_team_log_desktop import _forget_server_cache, team  # noqa: F401

SECRETS = {"gone": "treasure", "shelf": "r4ck", "db01": "s3cret", "bank": "pin", "only-me": "deep", "top": "floor"}
LATER = {"meanwhile": "kept"}
# Which key does not open, and what goes with it: what lies under it.
LOCKED = {
    "folder": {"gone"},
    "root": {"top"},
    "personal": {"bank"},
    "tier2": {"only-me"},
    "audit": set(),
}
WAYS = ["another password", "damaged", "no key at all"]


def _field(value: str) -> list[dict]:
    return [{"key": "password", "value": value, "sensitive": True}]


def _filled(path) -> Vault:
    vault = _vault(path, "admin")
    lab = vault.create_node("Old lab")
    vault.create_entry(lab, "gone", _field("treasure"))
    vault.create_entry(vault.create_node("Rack", lab), "shelf", _field("r4ck"))
    servers = vault.create_node("Servers")
    vault.create_entry(servers, "db01", _field("s3cret"))
    vault.create_entry(servers, "only-me", _field("deep"), tier=2)
    vault.create_entry(vault.create_personal_folder("Mine"), "bank", _field("pin"))
    vault.create_entry(vault.db.get_meta("root_node_id"), "top", _field("floor"))
    return vault


def _folder(vault, name: str) -> str:
    return next(n["id"] for n in vault.list_nodes() if n["name"] == name)


def _key(vault, which: str) -> str:
    """The id of the key ``which`` of LOCKED."""
    if which == "folder":
        return vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (_folder(vault, "Old lab"),))["dek_id"]
    return vault.db.fetchone("SELECT id FROM deks WHERE scope = ?", (which,))["id"]


def _row(vault, key: str) -> tuple[bytes, int]:
    row = vault.db.fetchone("SELECT encrypted_dek, version FROM deks WHERE id = ?", (key,))
    return bytes(row["encrypted_dek"]), row["version"]


def _dead_wrap(held: bytes, key: str, version: int, way: str) -> bytes:
    if way == "damaged":
        return held[:-1] + bytes([held[-1] ^ 1])
    if way == "no key at all":
        return b"\1" * 72
    return encrypt_dek_wrap(
        dek_to_wrap=os.urandom(32), wrapping_key=os.urandom(32), wrapping_key_id=ulid_to_bytes(new_ulid()),
        dek_archive_id=ulid_to_bytes(key), version=version)


def _kill(vault, *keys: str, way: str = "another password") -> None:
    """Nothing on this device opens ``keys`` any more; the vault is locked after."""
    with oplock.exclusive(vault.db.path):
        for key in keys:
            held, version = _row(vault, key)
            vault.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?",
                             (_dead_wrap(held, key, version, way), key))
        _never_kept(vault, *keys)
    vault.lock()


def _all_read(vault) -> set[str]:
    """Titles read with their right values, wherever a person finds them."""
    found, seen = set(), []

    def walk(folder):
        for entry in vault.list_entries(folder):
            seen.append(entry["name"])
            assert vault.get_field_value(entry["id"], "password") == {**SECRETS, **LATER}[entry["name"]]
            found.add(entry["name"])
        for child in vault.list_nodes(folder):
            walk(child["id"])

    walk(vault.db.get_meta("root_node_id"))
    assert len(seen) == len(found)  # nothing shows twice
    return found


def _wrong_password_is_wrong(path) -> None:
    with pytest.raises(ValueError, match="^Wrong master password$"):
        Vault(path).unlock("not-this-one!")


# ── The vault opens, with the right password only ──


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("which", LOCKED)
def test_the_right_password_opens_everything_else(tmp_path, which, way):
    vault = _filled(tmp_path / "v")
    key = _key(vault, which)
    _kill(vault, key, way=way)
    _wrong_password_is_wrong(tmp_path / "v")

    vault.unlock(PASSWORD)
    before = _row(vault, key)
    assert _all_read(vault) == set(SECRETS) - LOCKED[which]
    # It is named, with the folder a person knows it by, and it is typed into the rest.
    state = next(s for s in pending_states(vault) if s.key == "stale_own_wraps")
    assert "not open" in state.summary and vault.locked_by(key) in state.summary
    if which == "folder":
        assert "does not open on this device" in vault.why_closed(_folder(vault, "Old lab"))
        assert vault.why_closed(_folder(vault, "Servers")) is None
        assert "Old lab" in state.summary
        with pytest.raises(RuntimeError, match="does not open"):
            vault.create_entry(_folder(vault, "Old lab"), "new", _field("x"))
    if which != "root":
        vault.create_entry(vault.create_node("After"), "typed", _field("later"))
        assert _reads(vault, "typed") == "later"
    vault.update_entry(next(e["id"] for e in vault.list_entries(_folder_of(vault, "db01"))
                            if e["name"] == "db01"), fields=_field("s3cret"))
    # The same with a new password: the dead key stays as it was, and stays named.
    vault.change_password(PASSWORD, NEW)
    vault.lock()
    _wrong_password_is_wrong(tmp_path / "v")
    with pytest.raises(ValueError):
        Vault(tmp_path / "v").unlock(PASSWORD)
    vault.unlock(NEW)
    assert _row(vault, key) == before
    assert {"db01", "shelf"} <= {t for t in SECRETS if _anywhere(vault, t)}
    assert any(s.key == "stale_own_wraps" for s in pending_states(vault))
    vault.lock()


@pytest.mark.parametrize("which", ["folder", "personal"])
def test_an_item_with_a_key_of_its_own_is_typed_in_a_folder_that_does_not_open(tmp_path, which):
    vault = _filled(tmp_path / "v")
    folder = _folder(vault, {"folder": "Old lab", "personal": "Mine"}[which])
    kept, dropped = (vault.create_entry(folder, name, _field("own"), tier=2) for name in ("kept", "dropped"))
    _kill(vault, _key(vault, which))
    vault.unlock(PASSWORD)
    vault.update_entry(kept, fields=_field("typed"))
    vault.delete_entry(dropped)
    assert vault.get_field_value(kept, "password") == "typed"
    assert [e["id"] for e in vault.list_entries(folder)] == [kept]
    vault.lock()


def _folder_of(vault, title: str) -> str:
    """The folder ``title`` lies in, by its row (its name may not open)."""
    for row in vault.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0"):
        if any(e["name"] == title for e in vault.list_entries(row["id"])):
            return row["id"]
    raise AssertionError(title)


def _anywhere(vault, title: str) -> bool:
    try:
        return bool(_folder_of(vault, title))
    except AssertionError:
        return False


@pytest.mark.parametrize("way", WAYS)
def test_a_vault_whose_keys_are_all_damaged_opens_and_says_so(tmp_path, monkeypatch, way):
    """The password is right (the private keys open with it), so it is not called
    wrong and the vault is not shut: every folder says that it does not open, and
    a saved copy brings all of it back."""
    from sezam.vault.snapshots import list_snapshots, take_snapshot

    path = tmp_path / "v"
    vault = _filled(path)
    shares = vault.setup_org_recovery(2, 3)
    kek = bytes(vault.dek_mgr._kek)
    take_snapshot(vault.db, "import")
    _kill(vault, *[r["id"] for r in vault.db.fetchall("SELECT id FROM deks")], way=way)

    _wrong_password_is_wrong(path)
    for opens in (lambda v: v.unlock_with_kek(kek), lambda v: v.open_with_shares(shares[:2]),
                  lambda v: v.unlock(PASSWORD)):
        opens(vault)
        assert _all_read(vault) == set()
        assert len(vault.list_nodes()) == 3
        for folder in [vault.db.get_meta("root_node_id"), *(n["id"] for n in vault.list_nodes())]:
            assert "password is right" in vault.why_closed(folder)
            with pytest.raises(RuntimeError, match="does not open"):
                vault.create_entry(folder, "new", _field("x"))
        vault.lock()

    counted = []
    monkeypatch.setenv("SEZAM_VAULT", str(path))
    monkeypatch.setattr(cli, "_load_session", lambda: None)
    monkeypatch.setattr(cli, "_get_password", lambda *_a, **_k: PASSWORD)
    monkeypatch.setattr(cli, "_record_failed_attempt", lambda: counted.append(1))
    listed = CliRunner().invoke(cli.main, ["list"])
    assert listed.exit_code == 0 and listed.output.count("(does not open)") == 4, listed.output
    assert "password is right" in listed.output and "snapshot restore" in listed.output
    assert "Wrong" not in listed.output and counted == []
    [saved] = [s.name for s in list_snapshots(path) if s.reason == "import"]
    back = CliRunner().invoke(cli.main, ["snapshot", "restore", saved, "--yes"])
    assert back.exit_code == 0, back.output
    vault = Vault(path)
    vault.unlock(PASSWORD)
    assert _all_read(vault) == set(SECRETS)
    vault.lock()


@pytest.mark.parametrize("change", ["before", "after"])
def test_a_new_password_keeps_the_saved_copy_that_still_opens_the_key(tmp_path, change):
    """A new password deletes the copies the old one opens. While something here
    does not open, one of them may be the last that does. ``after``: the key was
    damaged after the change, before the new password opened the vault once."""
    from sezam.vault.snapshots import list_snapshots, take_snapshot

    path = tmp_path / "v"
    vault = _filled(path)
    key = _key(vault, "folder")
    if change == "before":
        take_snapshot(vault.db, "import")
        _kill(vault, key)
        vault.unlock(PASSWORD)
        vault.change_password(PASSWORD, NEW)
        vault.lock()
    else:
        vault.change_password(PASSWORD, NEW)
        _kill(vault, key)
    vault.unlock(NEW)
    assert vault.closed() == {"Old lab"}
    vault.lock()
    copies = []
    for n, saved in enumerate(list_snapshots(path)):
        (tmp_path / str(n)).mkdir()
        shutil.copy(saved.path, tmp_path / str(n) / "sezam.db")
        copy = Vault(tmp_path / str(n))
        copy.unlock(PASSWORD)
        copies.append(_all_read(copy))
        copy.lock()
    assert set(SECRETS) in copies


@pytest.mark.parametrize("change", ["before", "after"])
def test_a_dead_key_of_the_log_keeps_no_copy_the_old_password_opens(tmp_path, change):
    """The key of the log locks nothing anybody typed, and once it opens nowhere
    it never does again: a copy kept for it would open with the first password
    for good. It is named; every folder reads."""
    from sezam.vault.snapshots import list_snapshots, snapshots_of_other_passwords, take_snapshot, vault_salt

    path = tmp_path / "v"
    vault = _filled(path)
    key = _key(vault, "audit")
    if change == "before":
        take_snapshot(vault.db, "import")
        _kill(vault, key)
        vault.unlock(PASSWORD)
        vault.change_password(PASSWORD, NEW)
        vault.lock()
    else:
        vault.change_password(PASSWORD, NEW)
        _kill(vault, key)
    vault.unlock(NEW)
    assert vault.closed() == {"the details of earlier log records"}
    assert _all_read(vault) == set(SECRETS)
    assert not snapshots_of_other_passwords(path, vault_salt(path)), list_snapshots(path)


def test_a_colleagues_key_is_not_taken_for_a_dead_one_of_mine(team, server, tmp_path):  # noqa: F811
    """The server went back to before Bob's new keys. A full resync leaves the
    rows his old ones signed as they are, and so whose they are: his private
    folder is no folder of the admin's that does not open, and a new password
    of the admin deletes the copies the old one opens."""
    from sezam.vault.snapshots import list_snapshots, snapshots_of_other_passwords, take_snapshot, vault_salt

    url, db = server
    laptop, backups = _vault(tmp_path / "laptop", "admin"), []
    cli._server_connect_flow(url, laptop, PASSWORD)
    _admin_behind_the_members_key_change(team, url, behind=laptop, backups=backups)
    _restore(db, backups[0])
    _forget_server_cache()
    assert _client(laptop, url).pull()["rollback_warning"]
    _client(laptop, url).full_resync(confirmed=True, dirty_export_path=tmp_path / "kept.db")
    for _ in range(2):
        assert laptop.closed() == set() and [n["name"] for n in laptop.list_nodes()] == ["Ops"]
        _in_step(laptop, url)

    path = laptop.db.path.parent
    take_snapshot(laptop.db, "import")
    _change(laptop, url, "password")
    laptop.lock()
    laptop.unlock(NEW)
    assert not snapshots_of_other_passwords(path, vault_salt(path)), list_snapshots(path)


# ── Every way to open ──


def test_a_session_the_shares_and_the_programs_open_it(tmp_path, monkeypatch):
    path = tmp_path / "v"
    vault = _filled(path)
    shares = vault.setup_org_recovery(2, 3)
    kek = bytes(vault.dek_mgr._kek)
    _kill(vault, _key(vault, "folder"))
    rest = set(SECRETS) - {"gone"}

    vault.unlock_with_kek(kek)
    assert _all_read(vault) == rest
    vault.lock()
    vault.open_with_shares(shares[:2])
    assert _all_read(vault) == rest
    vault.lock()

    def sezam(*args, password=PASSWORD):
        monkeypatch.setenv("SEZAM_VAULT", str(path))
        monkeypatch.setattr(cli, "_load_session", lambda: None)
        monkeypatch.setattr(cli, "_get_password", lambda *_a, **_k: password)
        monkeypatch.setattr(cli.time, "sleep", lambda _s: None)
        return CliRunner().invoke(cli.main, list(args))

    listed = sezam("list")
    assert listed.exit_code == 0, listed.output
    assert "Old lab" in listed.output and "does not open" in listed.output
    assert "db01" in listed.output and "shelf" in listed.output
    assert "s3cret" in sezam("get", "Servers/db01", "--field", "password").output
    told = sezam("status")
    assert told.exit_code == 0 and "Old lab" in told.output, told.output
    into = sezam("set", "Old lab/new", "--field", "password", "--value", "x")
    assert into.exit_code == 1 and "does not open" in into.output and isinstance(into.exception, SystemExit)
    wrong = sezam("list", password="not-this-one!")
    assert wrong.exit_code == 1 and "Wrong master password" in wrong.output

    vault.org_recovery(shares[:2], NEW)
    vault.lock()
    vault.unlock(NEW)
    assert _all_read(vault) == rest
    vault.lock()


@pytest.mark.parametrize("which", ["folder", "root"])
def test_ai_access_sees_the_rest_and_nothing_it_may_not(tmp_path, which):
    """A folder's own rule may hide it from an AI program: one that cannot be
    read hides what is below it."""
    from sezam.mcp.approval import ApprovalManager
    from sezam.mcp.audit_view import entry_paths
    from sezam.mcp.broker import MCPBroker

    vault = _filled(tmp_path / "v")
    _kill(vault, _key(vault, which))
    vault.unlock(PASSWORD)
    broker = MCPBroker(vault, ApprovalManager())
    paths = {path for path, _entry, _tier in broker._visible_entries()}
    listed = broker.vault_list()
    assert paths == ({"Servers/db01", "Mine/bank", "top"} if which == "folder" else set())
    assert {n["name"] for n in listed["nodes"]} == ({"Old lab", "Servers", "Mine"} if which == "folder" else set())
    assert broker.vault_list("Old lab")["entries"] == []
    assert broker.vault_search("db01")["results"] == (
        [{"name": "db01", "path": "Servers"}] if which == "folder" else [])
    assert len(entry_paths(vault)) == len(SECRETS) - 1
    vault.lock()


def test_the_window_shows_the_folder_that_does_not_open(tmp_path, monkeypatch):
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    from sezam.gui import main_window
    from sezam.gui.unlock_dialog import UnlockWorker

    QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv)
    path = tmp_path / "v"
    vault = _filled(path)
    lab = _folder(vault, "Old lab")
    _kill(vault, _key(vault, "folder"))
    got = []
    worker = UnlockWorker(path, PASSWORD)
    worker.finished.connect(got.append)
    worker.run()
    assert isinstance(got[0], Vault), got[0]
    window = main_window.MainWindow(path)
    window._vault = got[0]
    try:
        assert window._rebuild_tree() == len(SECRETS) - 1
        shown = [window._tree.topLevelItem(i).text(0) for i in range(window._tree.topLevelItemCount())]
        assert any("Old lab" in text and "does not open" in text for text in shown), shown
        window._detail.show_folder(lab, got[0])
        words = " ".join(label.text() for label in window._detail.findChildren(QtWidgets.QLabel))
        assert "does not open" in words and "Empty folder" not in words
    finally:
        got[0].lock()
        window._vault = None
        window.deleteLater()


def test_a_saved_copy_opens_with_the_new_password_too(tmp_path):
    """The copies a full resync saved are sealed again with the vault."""
    from sezam.vault.snapshots import unsent_copy_path

    vault = _filled(tmp_path / "v")
    _kill(vault, _key(vault, "folder"))
    vault.unlock(PASSWORD)
    saved = unsent_copy_path(vault.db)
    vault.db.backup(saved)
    vault.change_password(PASSWORD, NEW)
    vault.lock()
    (tmp_path / "back").mkdir()
    saved.rename(tmp_path / "back" / "sezam.db")
    copy = Vault(tmp_path / "back")
    copy.unlock(NEW)
    assert _all_read(copy) == set(SECRETS) - {"gone"}
    assert any("Old lab" in s.summary for s in pending_states(copy))
    copy.lock()


# ── The key comes back ──


def _lab(laptop, url) -> str:
    """A folder of the account's own with something in it, on the server too."""
    folder = laptop.create_node("Old lab")
    laptop.create_entry(folder, "gone", _field("treasure"))
    _syncs(laptop, url)
    return laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]


def _send_dead(db, vault, url: str, key: str) -> None:
    """A program of this account's sends a copy of ``key`` that no password opens."""
    row = next(o for o in db._storage["vault_objects"] if o["id"] == key)
    client = _client(vault, url)
    sent = client._make_sync_object(
        id=key, object_type="dek", parent_ref=row["parent_ref"], version=row["version"] + 1,
        payload=_dead_wrap(b"", key, row["version"] + 1, "another password"))
    answer = client._request("POST", "/api/sync", {"objects": [sent]}, auth=True)
    assert not answer.get("conflicts"), answer


@pytest.mark.parametrize("way", WAYS)
def test_the_next_sync_takes_the_servers_copy(pair, way):  # noqa: F811
    url, _db, laptop, _desktop = pair
    key = _lab(laptop, url)
    _kill(laptop, key, way=way)
    laptop.unlock(PASSWORD)
    assert _reads(laptop, "gone") is None
    _syncs(laptop, url)
    assert _reads(laptop, "gone") == "treasure"
    assert not any(s.key == "stale_own_wraps" for s in pending_states(laptop))


@pytest.mark.parametrize("which", ["folder", "audit", "root"])
def test_dead_on_the_server_too_another_device_of_the_account_brings_it(pair, tmp_path, which):  # noqa: F811
    """Everything else goes on being synced; the dead row stays as it is and
    is never sent; the other device's next change of the password carries the
    key (SPEC G5), and this one takes it with that change."""
    url, db, laptop, desktop = pair
    key = _lab(laptop, url)
    _syncs(desktop, url)
    if which != "folder":
        key = laptop.dek_mgr.get_audit_dek()[0] if which == "audit" else _key(laptop, "root")
    dead = _dead_wrap(*_row(laptop, key)[:1], key, _row(laptop, key)[1], "another password")
    _wrap_instead(db, laptop, url, key, dead)
    _never_kept(laptop, key)
    laptop.lock()
    laptop.unlock(PASSWORD)

    servers = _folder_of(laptop, "db01")
    laptop.create_entry(servers, "meanwhile", _field("kept"))
    for _ in range(2):
        _syncs(laptop, url)
        assert _row(laptop, key)[0] == dead
    assert bytes(next(o for o in db._storage["vault_objects"] if o["id"] == key)["payload"]) == dead
    _client(laptop, url).full_resync(confirmed=True)
    assert _row(laptop, key)[0] == dead
    laptop.lock()
    laptop.unlock(PASSWORD)
    assert laptop.get_field_value(next(e["id"] for e in laptop.list_entries(servers) if e["name"] == "meanwhile"),
                                  "password") == "kept"
    _syncs(desktop, url)
    assert _reads(desktop, "gone") == "treasure" and _reads(desktop, "meanwhile") == "kept"

    _change(desktop, url, "password")
    _learns(laptop, url, NEW)

    assert _reads(laptop, "gone") == "treasure"
    assert not any(s.key == "stale_own_wraps" for s in pending_states(laptop))
    assert _new_device_reads(url, tmp_path / "after", "admin", NEW, "gone") == "treasure"


@pytest.mark.parametrize("change", [None, "password and own keys"])
@pytest.mark.parametrize("which", LOCKED)
def test_a_new_device_gets_a_dead_key_and_then_one_that_opens(server, tmp_path, which, change):  # noqa: F811
    """The account's root whose key does not open yet is the root of a new
    device all the same: a second root sent beside it hid every folder for good."""
    url, db = server
    old = _filled(tmp_path / "old")
    cli._server_connect_flow(url, old, PASSWORD)
    _syncs(old, url)
    key = _key(old, which)
    _send_dead(db, old, url, key)
    new = _vault(tmp_path / "new", "admin")
    cli._server_connect_flow(url, new, PASSWORD)
    _syncs(new, url)
    assert new.dek_mgr.unopened() == {key}
    assert {n["id"] for n in new.list_nodes()} == {n["id"] for n in old.list_nodes()}  # the closed one is shown too

    new.create_entry(next(n["id"] for n in new.list_nodes() if not new.does_not_open(n["id"])), "meanwhile", _field("kept"))
    _syncs(new, url)
    if change:
        assert len(_change(new, url, change).unopened) == 1  # named; the rest has the new keys
        _syncs(new, url)
        _learns(old, url, NEW)
    _syncs(old, url)
    _syncs(new, url)

    for device in (old, new):
        assert device.dek_mgr.unopened() == set()
        assert _all_read(device) == {*SECRETS, *LATER}
        assert device.db.fetchone("SELECT scope FROM deks WHERE id = ?", (key,))["scope"] == which
    assert new.get_tree() == old.get_tree()
    assert new.db.get_meta("root_node_id") == old.db.get_meta("root_node_id")


def test_a_members_new_device_takes_no_folder_that_does_not_open_for_its_root(server, tmp_path):  # noqa: F811
    """A member who began on the page or the phone has no root of his own, only
    his personal folder: taken for the root while its key does not open, it
    was shown as the whole vault."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    _bob_id, bob = _logged_member(url, tmp_path, admin, "bob", keep=True)
    bob.create_entry(bob.create_personal_folder("Mine"), "bank", _field("pin"))
    _in_step(bob, url)
    _send_dead(db, bob, url, _key(bob, "personal"))
    objects, root = db._storage["vault_objects"], bob.db.get_meta("root_node_id")
    objects[:] = [o for o in objects if o["id"] != root]
    new = _vault(tmp_path / "new", "bob")
    cli._server_connect_flow(url, new, PASSWORD)
    _in_step(new, url)
    assert new.dek_mgr.unopened() and _reads(new, "bank") is None
    assert new.db.get_meta("root_node_id") != _folder(bob, "Mine")
    for device in (bob, new, bob, new):
        _in_step(device, url)
    assert _reads(new, "bank") == "pin" and new.get_tree() == bob.get_tree()
    for vault in (admin, bob, new):
        vault.lock()


def test_a_member_changes_his_password_beside_a_personal_folder_that_does_not_open(server, tmp_path):  # noqa: F811
    """The key of an item in there names no folder of his, which only a
    personal folder's may not: the server refused the whole change."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    _bob_id, bob = _logged_member(url, tmp_path, admin, "bob", keep=True)
    mine = bob.create_personal_folder("Mine")
    bob.create_entry(mine, "bank", _field("pin"))
    item = bob.create_entry(mine, "only-me", _field("deep"), tier=2)
    _in_step(bob, url)
    key = _key(bob, "personal")
    _send_dead(db, bob, url, key)
    _kill(bob, key)
    bob.unlock(PASSWORD)
    _in_step(bob, url)
    assert len(_change(bob, url, "password").unopened) == 1
    _in_step(bob, url)
    assert bob.get_field_value(item, "password") == "deep"
    for vault in (admin, bob):
        vault.lock()


def test_new_own_keys_beside_a_row_that_is_not_the_servers(pair):  # noqa: F811
    """The row is damaged here and the server's copy does not open either: the
    new keys vouch for the server's copy, which verified, not for the row."""
    url, db, laptop, _desktop = pair
    key = _lab(laptop, url)
    _send_dead(db, laptop, url, key)
    _kill(laptop, key)
    laptop.unlock(PASSWORD)
    _syncs(laptop, url)
    before = _row(laptop, key)
    assert len(_change(laptop, url, "password and own keys").unopened) == 1
    _syncs(laptop, url)
    assert _row(laptop, key) == before and _reads(laptop, "db01") == "s3cret"


def test_a_key_that_was_damaged_before_it_was_ever_sent(pair):  # noqa: F811
    """Nothing opens it any more, on any device: it is not sent, and all the rest is."""
    url, db, laptop, desktop = pair
    lab = laptop.create_node("Old lab")
    laptop.create_entry(lab, "gone", _field("treasure"))
    laptop.create_entry(_folder_of(laptop, "db01"), "meanwhile", _field("kept"))
    key = _key(laptop, "folder")
    _kill(laptop, key)
    laptop.unlock(PASSWORD)
    _syncs(laptop, url)
    assert key not in {o["id"] for o in db._storage["vault_objects"]}
    _syncs(desktop, url)
    assert _reads(desktop, "meanwhile") == "kept"


def _damage_the_row(vault, key: str) -> None:
    """The row alone: the copy this device kept (key_store) still opens."""
    held, version = _row(vault, key)
    with oplock.exclusive(vault.db.path):
        vault.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (_dead_wrap(held, key, version, "damaged"), key))
    vault.lock()
    vault.unlock(PASSWORD)


@pytest.mark.parametrize("change", [False, True])
def test_a_key_that_opens_only_from_the_kept_copy_is_sent(pair, tmp_path, change):  # noqa: F811
    """Its row was damaged before the first push. This device reads the folder and
    says nothing; without its key on the server no other device ever would."""
    url, _db, laptop, desktop = pair
    laptop.create_entry(laptop.create_node("Old lab"), "gone", _field("treasure"))
    _damage_the_row(laptop, _key(laptop, "folder"))
    assert _reads(laptop, "gone") == "treasure"
    _syncs(laptop, url)
    if change:
        assert _change(laptop, url, "password").unopened == []
        _learns(desktop, url, NEW)
    else:
        _syncs(desktop, url)
    assert _reads(desktop, "gone") == _reads(laptop, "gone") == "treasure"
    assert _new_device_reads(url, tmp_path / "after", "admin", NEW if change else PASSWORD, "gone") == "treasure"


def test_a_key_that_opens_here_again_goes_above_the_servers_dead_copy(pair, tmp_path):  # noqa: F811
    """Neither the row nor the server's later copy opens. When the key opens
    here again, what this device sends is newer than that copy."""
    url, db, laptop, desktop = pair
    key = _lab(laptop, url)
    _syncs(desktop, url)
    _send_dead(db, laptop, url, key)
    kept = [dict(row) for row in desktop.db.fetchall("SELECT * FROM key_store WHERE id = ?", (key,))]
    _kill(desktop, key)
    desktop.unlock(PASSWORD)
    _syncs(desktop, url)
    assert desktop.closed() == {"Old lab"}
    with oplock.exclusive(desktop.db.path):
        for row in kept:
            desktop.db.execute(f"INSERT INTO key_store ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                               tuple(row.values()))
    _syncs(desktop, url)
    assert _reads(desktop, "gone") == "treasure" and not desktop.closed()
    assert _new_device_reads(url, tmp_path / "after", "admin", PASSWORD, "gone") == "treasure"


def test_a_full_resync_keeps_a_key_that_opens_only_from_the_kept_copy(pair, tmp_path):  # noqa: F811
    """The server does not list the key: the only copy of it is here."""
    url, db, laptop, _desktop = pair
    key = _lab(laptop, url)
    _damage_the_row(laptop, key)
    objects = db._storage["vault_objects"]
    objects[:] = [o for o in objects if o["id"] != key]
    _client(laptop, url).full_resync(confirmed=True)
    assert _reads(laptop, "gone") == "treasure"
    _syncs(laptop, url)
    assert _new_device_reads(url, tmp_path / "after", "admin", PASSWORD, "gone") == "treasure"


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("keys", ["the only one", "all of them"])
def test_a_vault_with_a_server_opens_with_no_key_and_heals(server, tmp_path, keys, way):  # noqa: F811
    """The server holds the good copies: shut, it could not ask for them, and what
    was typed here since stayed under a key that a new folder does not have."""
    url, _db = server
    vault = _vault(tmp_path / "v", "admin") if keys == "the only one" else _filled(tmp_path / "v")
    root = vault.db.get_meta("root_node_id")
    cli._server_connect_flow(url, vault, PASSWORD)
    _syncs(vault, url)
    typed = vault.create_entry(root, "meanwhile", _field("kept"))
    _kill(vault, *[row["id"] for row in vault.db.fetchall("SELECT id FROM deks")], way=way)
    vault.unlock(PASSWORD)
    assert vault.why_closed(root)
    _syncs(vault, url)
    assert vault.get_field_value(typed, "password") == "kept"
    after = _vault(tmp_path / "after", "admin")
    cli._server_connect_flow(url, after, PASSWORD)
    assert _all_read(vault) == _all_read(after) == {"meanwhile", *(SECRETS if keys == "all of them" else ())}


def test_the_old_top_folder_is_seen_when_its_key_opens_again(server, tmp_path, monkeypatch):  # noqa: F811
    """A former admin's new device gets a dead copy of his top folder's key and
    makes a root of its own. The key heals from his old device: all his devices
    show the same, also what was typed at the top of the new one."""
    from sezam.mcp.approval import ApprovalManager
    from sezam.mcp.broker import MCPBroker
    from sezam.vault.team_migration import hand_over_admin

    url, db = server
    old = _filled(tmp_path / "old")
    cli._server_connect_flow(url, old, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, old, "bob", keep=True)
    hand_over_admin(old, _client(old, url), bob_id, lambda _fp: True)
    _in_step(old, url)
    _in_step(bob, url)
    _send_dead(db, old, url, _key(old, "root"))
    new = _vault(tmp_path / "new", "admin")
    cli._server_connect_flow(url, new, PASSWORD)
    _in_step(new, url)
    assert new.db.get_meta("root_node_id") != old.db.get_meta("root_node_id")
    assert _all_read(new) == set(SECRETS) - {"top"}
    new.create_entry(new.db.get_meta("root_node_id"), "meanwhile", _field("kept"))
    for vault in (new, old, new, new, old):
        _in_step(vault, url)
    third = _vault(tmp_path / "third", "admin")
    cli._server_connect_flow(url, third, PASSWORD)
    for vault in (old, new, third):
        assert _all_read(vault) == {*SECRETS, "meanwhile"} and vault.get_tree() == old.get_tree()
    # Found by the path a person sees, and by an AI program under the same rules.
    for vault in (old, new):
        vault.lock()
        vault.unlock(PASSWORD)
    assert new.find_entry_by_path("Servers/db01") and new.find_entry_by_path("top")
    assert {hit["path"] for hit in new.search("db01")} == {hit["path"] for hit in old.search("db01")}
    visible = [sorted((path, tier) for path, _policy, tier in MCPBroker(vault, ApprovalManager())._visible_entries())
               for vault in (old, new)]
    assert visible[0] == visible[1] and ("top", 1) in visible[0] and "only-me" not in str(visible)
    # A top folder whose own rule does not open shows it nothing.
    monkeypatch.setattr(MCPBroker, "_require_access", lambda _self: None)
    assert "top" in str(MCPBroker(new, ApprovalManager()).vault_list()["entries"])
    new.db.execute("UPDATE nodes SET encrypted_meta = ? WHERE id = ?", (b"\1" * 90, old.db.get_meta("root_node_id")))
    assert "top" not in str(MCPBroker(new, ApprovalManager()).vault_list()["entries"])
    # Does that key stop opening on this device, its folder is closed, and all below it shows once.
    _kill(new, old.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (old.db.get_meta("root_node_id"),))["dek_id"])
    new.unlock(PASSWORD)
    assert _all_read(new) == {*SECRETS, "meanwhile"} - {"top"}
    for vault in (old, bob, new, third):
        vault.lock()


@pytest.mark.parametrize("which", ["opens here", "opens nowhere"])
def test_a_full_resync_beside_a_dead_key(pair, tmp_path, which):  # noqa: F811
    """The copy the server lists does not open. The key this device still
    opens goes back above it; the row of one that opens nowhere stays, also
    when the server does not list the key at all."""
    url, db, laptop, desktop = pair
    key = _lab(laptop, url)
    _syncs(desktop, url)
    if which == "opens here":
        _send_dead(db, laptop, url, key)
        _client(desktop, url).full_resync(confirmed=True)
        _client(desktop, url).push()
        assert _reads(desktop, "gone") == "treasure"
        assert _new_device_reads(url, tmp_path / "after", "admin", PASSWORD, "gone") == "treasure"
        return
    _kill(desktop, key)
    desktop.unlock(PASSWORD)
    dead = _row(desktop, key)
    objects = db._storage["vault_objects"]
    objects[:] = [o for o in objects if o["id"] != key]
    _client(desktop, url).full_resync(confirmed=True)
    assert _row(desktop, key) == dead and desktop.dek_mgr.unopened() == {key}


def test_a_copy_that_does_not_open_replaces_no_key_that_does(pair, tmp_path):  # noqa: F811
    """The server serves a newer own copy no password opens: the device that
    still has the key keeps it, and sends it again, so that every other opens it."""
    url, db, laptop, desktop = pair
    key = _lab(laptop, url)
    _syncs(desktop, url)
    _send_dead(db, laptop, url, key)
    held = _row(desktop, key)
    _never_kept(desktop, key)
    desktop.lock()
    desktop.unlock(PASSWORD)

    _client(desktop, url).pull()
    assert desktop.dek_mgr.can_unwrap(key, *_row(desktop, key))  # already now: a cut before the push loses nothing
    _syncs(desktop, url)
    assert _row(desktop, key) != held and _reads(desktop, "gone") == "treasure"
    desktop.lock()
    desktop.unlock(PASSWORD)
    assert _reads(desktop, "gone") == "treasure"
    assert _new_device_reads(url, tmp_path / "after", "admin", PASSWORD, "gone") == "treasure"
    assert _change(desktop, url, "password").unopened == []


def test_the_admin_brings_the_key_of_a_team_folder(server, tmp_path):  # noqa: F811
    """No key of the folder opens at her device any more, neither the one she
    made nor the next one; the admin shares the folder with her and it opens."""
    from sezam.vault.team_migration import hand_over_admin

    url, _db = server
    alice = _vault(tmp_path / "alice", "admin")
    ops = alice.create_node("Ops")
    alice.create_entry(ops, "vpn", _field("ops-pw"))
    cli._server_connect_flow(url, alice, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, alice, "bob", keep=True)
    grant_member(alice, _client(alice, url), bob_id, ops, "write", confirm_fingerprint=lambda _fp: True)
    hand_over_admin(alice, _client(alice, url), bob_id, lambda _fp: True)
    _in_step(bob, url)
    push_with_queued_revocations(bob, _client(bob, url))
    _in_step(alice, url)
    keys = [r["id"] for r in alice.db.fetchall("SELECT d.id FROM deks d JOIN nodes n ON n.id = d.node_id "
                                               "WHERE n.id = ?", (ops,))]
    alice.db.execute("DELETE FROM access_envelopes")
    _kill(alice, *keys)
    alice.unlock(PASSWORD)
    assert _reads(alice, "vpn") is None

    grant_member(bob, _client(bob, url), alice.db.get_meta("user_id"), ops, "read",
                 confirm_fingerprint=lambda _fp: True)
    _in_step(bob, url)
    _in_step(alice, url)
    assert _reads(alice, "vpn") == "ops-pw"
    assert not any(s.key == "stale_own_wraps" for s in pending_states(alice))  # hers locks nothing any more
    for vault in (alice, bob):
        vault.lock()


def _team_with_a_dead_key(server, tmp_path, which: str):  # noqa: F811
    """The admin's laptop, whose key of ``which`` no copy opens any more, here
    or on the server; his other device, which still has it; and Bob, who may
    write in both team folders."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folders = {name: laptop.create_node(name) for name in ("Ops", "Dev", "Mine")}
    for name, folder in folders.items():
        laptop.create_entry(folder, name.lower(), _field(f"{name} secret"))
    cli._server_connect_flow(url, laptop, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    for name in ("Ops", "Dev"):
        grant_member(laptop, _client(laptop, url), bob_id, folders[name], "write", confirm_fingerprint=lambda _fp: True)
    _in_step(laptop, url)
    _in_step(bob, url)
    laptop.lock()
    shutil.copytree(tmp_path / "laptop", tmp_path / "other")
    other = Vault(tmp_path / "other")
    for vault in (laptop, other):
        vault.unlock(PASSWORD)
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folders[which],))["dek_id"]
    _send_dead(db, laptop, url, key)
    _kill(laptop, key)
    laptop.unlock(PASSWORD)
    return url, laptop, other, bob_id, bob, folders, key


def test_what_was_typed_waits_beside_a_next_key_that_does_not_open(server, tmp_path):  # noqa: F811
    """Package 3.2 meets it: the folder's next key is here and opens nowhere.
    What was typed under the key before stays readable and waits, for that key
    is also the removed member's; it goes out once a copy comes that opens."""
    from sezam.vault.revocation import push_report, revoke_member

    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    ops = laptop.create_node("Ops")
    old = laptop.create_entry(ops, "vpn", _field("ops-pw"))
    cli._server_connect_flow(url, laptop, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    grant_member(laptop, _client(laptop, url), bob_id, ops, "write", confirm_fingerprint=lambda _fp: True)
    _in_step(laptop, url)
    laptop.lock()
    shutil.copytree(tmp_path / "laptop", tmp_path / "other")
    other = Vault(tmp_path / "other")
    for vault in (laptop, other):
        vault.unlock(PASSWORD)
    laptop.update_entry(old, fields=_field("typed again"))
    new = laptop.create_entry(ops, "meanwhile", _field("kept"))
    before = _key_of(laptop, ops)
    assert revoke_member(other, _client(other, url), bob_id) == 1
    dead = _key_of(other, ops)
    assert dead != before
    _send_dead(db, other, url, dead)

    client = _client(laptop, url)
    client.pull()
    assert laptop.dek_mgr.unopened() == {dead} and [c["id"] for c in client.get_pull_conflicts()] == [old]
    sent, send = set(), client._send_push
    client._send_push = lambda objects, *more: (sent.update(o["id"] for o in objects), send(objects, *more))[1]
    client.resolve_conflict(old, "local")
    for _ in range(2):
        said = push_with_queued_revocations(laptop, client)
        assert not sent & {old, new} and not said["conflicts"] and set(said["reseal_waits"]) == {old, new}
        assert any("2 change(s) wait" in line for _warning, line in push_report(laptop, said))
        assert (_reads(laptop, "vpn"), _reads(laptop, "meanwhile")) == ("typed again", "kept")

    _change(other, url, "password")
    with pytest.raises(KeyEpochStale):
        client.pull()
    client.adopt_rotated_key_material(laptop, NEW)
    _in_step(laptop, url)
    assert not outbox.queued_ids(laptop.db, "entries")
    _in_step(other, url)
    assert (_reads(other, "vpn"), _reads(other, "meanwhile")) == ("typed again", "kept")
    for vault in (laptop, other, bob):
        vault.lock()


def _key_of(vault, folder: str) -> str:
    return vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]


def test_a_member_is_removed_beside_a_team_folder_that_does_not_open(server, tmp_path):  # noqa: F811
    """The folder that opens gets its next key at once, the push ends well and
    says which one waits; the other device gives that one its next key."""
    from sezam.vault.revocation import (
        push_report, rekeys_elsewhere_lines, rekeys_this_device_cannot_make, revoke_member,
    )

    url, laptop, other, bob_id, bob, folders, dead = _team_with_a_dead_key(server, tmp_path, "Ops")
    assert revoke_member(laptop, _client(laptop, url), bob_id) == 1
    laptop.create_entry(folders["Dev"], "after", _field("Bob is gone"))
    said = push_with_queued_revocations(laptop, _client(laptop, url))
    assert list(said["rekeys_not_here"]) == [folders["Ops"]] and not said["conflicts"]
    assert any(folders["Ops"] in line and "another device" in line for _warning, line in push_report(laptop, said))
    [line] = rekeys_elsewhere_lines(rekeys_this_device_cannot_make(laptop))  # what 'sezam revoke-user' and the window say
    assert folders["Ops"] in line
    assert "Ops" in next(s for s in pending_states(laptop) if s.key == "stale_own_wraps").summary

    _in_step(other, url)
    assert _reads(other, "after") == "Bob is gone"
    push_with_queued_revocations(other, _client(other, url))
    _in_step(laptop, url)
    current = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folders["Ops"],))["dek_id"]
    assert current != dead and _reads(laptop, "ops") == "Ops secret"
    assert push_with_queued_revocations(laptop, _client(laptop, url))["rekeys_not_here"] == {}
    for vault in (laptop, other, bob):
        vault.lock()


@pytest.mark.parametrize("which", ["Ops", "Mine"])
def test_a_former_admins_other_device_brings_the_key_of_his_folder(server, tmp_path, which):  # noqa: F811
    """He may send no new key of a folder, but the one he made for it before
    he gave the role away is still his: refused, every push of that device was."""
    from sezam.vault.team_migration import hand_over_admin

    url, laptop, other, bob_id, bob, _folders, dead = _team_with_a_dead_key(server, tmp_path, which)
    hand_over_admin(laptop, _client(laptop, url), bob_id, lambda _fp: True)
    assert laptop.dek_mgr.unopened() == {dead}
    _client(other, url).pull()
    assert not push_with_queued_revocations(other, _client(other, url))["conflicts"]
    _client(laptop, url).pull()
    assert laptop.dek_mgr.unopened() == set() and _reads(laptop, which.lower()) == f"{which} secret"
    for vault in (laptop, other, bob):
        vault.lock()


def test_team_folders_stay_where_they_are_while_the_top_key_does_not_open(server, tmp_path):  # noqa: F811
    """Sent again to a restored server, they would hang below the top folder."""
    from sezam.vault.team_folders_home import bring_team_folders_home

    url, _db = server
    vault = _filled(tmp_path / "v")
    cli._server_connect_flow(url, vault, PASSWORD)
    _logged_member(url, tmp_path, vault, "bob")
    _kill(vault, _key(vault, "root"))
    vault.unlock(PASSWORD)
    assert bring_team_folders_home(vault.db, vault.dek_mgr) == []
