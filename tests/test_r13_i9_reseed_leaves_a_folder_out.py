"""R13 i9: what a reseed leaves out and the other devices still hold.

A server that lost its database is filled again by the admin's laptop, which
had never synced folder F, or whose pull stored the team log and stopped before
the objects. The reseed names nothing it lacks. Every other device is then told
to run a full resync, "the server's state wins", and on 3ab3b1e:

* the admin's desktop, which has F's key, kept the folder and dropped its items
  (an item on its folder's key names none, and was read as on no kept key);
* 'sezam restore' of the copy saved before sent again only what that desktop
  had sent itself. Bob's item stayed on the desktop alone, and nothing said so;
* Bob's own copy, restored, sent nothing: the rejoin had taken the server from
  0, so nothing marked the copy as from before the loss;
* a folder of Bob's own, made while he was the admin, went with every loss of
  the server: its key names a folder, which no server takes from a member;
* the page and the phone saved to their file only what their account had signed,
  and the phone put F back under a new key the team log does not know.

Nobody gets more than the log gives them: a copy goes up again only on a key
of the account's own or on the current key of a folder it still writes.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sezam import cli, teamlog
from sezam.vault import outbox, personal_root, revocation
from sezam.vault.dek import TeamKeyRefused
from sezam.vault.pending_states import pending_states
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.phone_device import PhoneDevice, flutter
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_restore_lost_key import Page
from tests.test_r13_restore_requeued_rekey import _restore
from tests.test_r13_saved_copy_restores_in_one_step import _restore_with_cli
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401


def _pw(value: str) -> list[dict]:
    return [{"key": "password", "value": value}]


def _yes(_fingerprint) -> bool:
    return True


def _refused(_dek_id):
    raise TeamKeyRefused("The confirmed team log does not permit this key")


class Story:
    """The admin's desktop and Bob hold everything; the laptop is behind."""

    def __init__(self, team, server, tmp_path, monkeypatch):  # noqa: F811
        _db, self.desktop, client, self.bob, bob_client = team
        self.url, self.db = server
        self.tmp_path, self.monkeypatch = tmp_path, monkeypatch
        self.laptop = _vault(tmp_path / "laptop", "admin")
        _found_with_bob(client, self.bob)
        _confirm_founder(self.desktop, self.bob)
        client.push()
        cli._server_connect_flow(self.url, self.laptop, PASSWORD)
        self.bob_id, self.admin_id = (v.db.get_meta("user_id") for v in (self.bob, self.desktop))
        self.backup = copy.deepcopy(self.db._storage)
        self.items: dict[str, str] = {}
        self.folder = self.desktop.create_node("Shared")
        revocation.grant_member(self.desktop, client, self.bob_id, self.folder, "write", confirm_fingerprint=_yes)
        self.add(self.desktop, self.folder, "of the desktop")
        self.sync(self.bob)
        self.add(self.bob, self.folder, "of Bob")
        self.sync(self.desktop)

    def client(self, vault):
        return _client(vault, self.url)

    def add(self, vault, folder: str, name: str) -> str:
        self.items[name] = vault.create_entry(folder, name, _pw(name))
        assert self.client(vault).push()["conflicts"] == []
        return self.items[name]

    def sync(self, *vaults) -> None:
        for vault in vaults:
            client = self.client(vault)
            client.pull()
            revocation.push_with_queued_revocations(vault, client)

    def bob_is_the_admin_for_a_while(self) -> None:
        """He makes the key change the handover owes, and a folder of his own."""
        hand_over_admin(self.desktop, self.client(self.desktop), self.bob_id, _yes)
        self.sync(self.bob)
        own = self.bob.create_node("Bob's own")
        self.client(self.bob).push()
        self.add(self.bob, own, "Bob's private")
        hand_over_admin(self.bob, self.client(self.bob), self.admin_id, _yes)
        self.client(self.desktop).pull()

    def server_is_lost_and_reseeded(self, missed="never") -> dict:
        if missed == "cut":  # what a pull stores first; the rest did not get through
            self.client(self.laptop)._refresh_team_log()
        _wipe(self.db)
        _forget_server_cache()
        result = reseed_server(self.laptop, self.url, PASSWORD)
        rejoin_server(self.bob, self.url, PASSWORD)
        return result

    def server_is_restored_from_the_backup(self) -> None:
        _restore(self.db, self.backup)
        _forget_server_cache()

    def resync(self, vault) -> dict:
        return self.client(vault).full_resync(confirmed=True)

    def restored(self, vault, resynced: dict):
        vault = _restore_with_cli(vault, Path(resynced["saved_to"]), self.monkeypatch)
        self.sync(vault)
        return vault

    def on_server(self) -> set[str]:
        live = {o["id"] for o in self.db._storage["vault_objects"] if not o["is_deleted"]}
        return {name for name, item in self.items.items() if item in live}

    def reads(self, vault, *names) -> bool:
        return all(vault.get_field_value(self.items[name], "password") == name for name in names)


SHARED = {"of the desktop", "of Bob"}


@pytest.fixture
def story(team, server, tmp_path, monkeypatch):  # noqa: F811
    story = Story(team, server, tmp_path, monkeypatch)
    yield story
    for vault in (story.laptop, story.desktop, story.bob):
        vault.lock()


@pytest.mark.parametrize("missed", ["never", "cut"])
def test_the_desktops_resync_puts_back_the_folder_with_every_item(story, missed):
    story.server_is_lost_and_reseeded(missed)
    assert not story.on_server()

    resynced = story.resync(story.desktop)
    story.sync(story.desktop)

    assert story.on_server() == SHARED
    assert resynced["lost_by_server"] == {"nodes": [], "entries": []}  # kept here and sent again
    story.resync(story.bob)
    new = _vault(story.tmp_path / "new", "admin")
    cli._server_connect_flow(story.url, new, PASSWORD)
    story.sync(story.laptop)
    for vault in (story.desktop, story.bob, story.laptop, new):
        assert story.reads(vault, *SHARED)
    new.lock()


@pytest.mark.parametrize("missed", ["never", "cut"])
def test_the_desktops_saved_copy_brings_back_a_folder_on_another_accounts_key(story, missed):
    own = story.desktop.create_node("Not shared")
    story.add(story.desktop, own, "private")
    story.bob_is_the_admin_for_a_while()
    story.server_is_lost_and_reseeded(missed)

    resynced = story.resync(story.desktop)
    story.desktop = story.restored(story.desktop, resynced)

    assert story.on_server() == {"private", "Bob's private", *SHARED}
    assert set(resynced["lost_by_server"]["nodes"]) == {story.folder, own}
    assert set(resynced["lost_by_server"]["entries"]) == {story.items[n] for n in ("private", *SHARED)}
    story.resync(story.bob)
    story.sync(story.laptop, story.bob)
    assert story.reads(story.laptop, "private", *SHARED)
    assert story.reads(story.bob, "Bob's private", *SHARED)


def test_the_restore_sends_what_another_device_wrote_in_a_folder_not_shared(story):
    """No team log names that folder's key, so the resync drops it."""
    second = _vault(story.tmp_path / "second", "admin")
    cli._server_connect_flow(story.url, second, PASSWORD)
    own = story.desktop.create_node("Not shared")
    story.client(story.desktop).push()
    story.sync(second)
    story.add(second, own, "of the second")
    second.lock()
    story.sync(story.desktop)
    story.server_is_lost_and_reseeded()

    story.desktop = story.restored(story.desktop, story.resync(story.desktop))
    assert "of the second" in story.on_server()
    story.sync(story.laptop)
    assert story.reads(story.laptop, "of the second")


def test_a_restore_leaves_an_item_changed_since_alone(story):
    story.server_is_lost_and_reseeded()
    resynced = story.resync(story.desktop)
    story.sync(story.desktop)
    story.sync(story.laptop)
    story.laptop.update_entry(story.items["of Bob"], fields=_pw("newer"))
    story.sync(story.laptop)

    story.desktop = story.restored(story.desktop, resynced)
    assert story.desktop.get_field_value(story.items["of Bob"], "password") == "newer"
    assert not story.desktop.db.fetchone("SELECT 1 FROM sync_conflicts")


def test_the_member_who_alone_still_holds_the_folder_brings_it_back_as_the_admin(story):
    """The desktop is gone too. The new server takes no team key from a member."""
    story.server_is_lost_and_reseeded()
    story.bob = story.restored(story.bob, story.resync(story.bob))
    assert story.reads(story.bob, *SHARED)
    assert any("the server refused" in state.summary for state in pending_states(story.bob))  # named, not silent

    hand_over_admin(story.laptop, story.client(story.laptop), story.bob_id, _yes)
    story.sync(story.bob)
    assert story.on_server() == SHARED
    hand_over_admin(story.bob, story.client(story.bob), story.admin_id, _yes)
    story.sync(story.laptop, story.bob, story.laptop)
    assert story.reads(story.laptop, *SHARED) and story.reads(story.bob, *SHARED)


def test_a_folder_a_member_made_as_the_admin_comes_back_when_it_rejoins(story, monkeypatch):
    story.bob_is_the_admin_for_a_while()
    story.client(story.laptop).pull()  # the laptop is not behind: every loss took it
    log, fold = story.client(story.bob).team_state(), personal_root.fold_personal_tree_keys
    own = next(n["id"] for n in story.bob.list_nodes() if n["name"] == "Bob's own")
    key = story.bob.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (own,))["dek_id"]
    foreign = story.bob.db.get_meta_json("foreign_dek_ids") or []
    story.bob.db.set_meta_json("foreign_dek_ids", [*foreign, key])
    assert fold(story.bob.db, story.bob.dek_mgr, log) == 0  # no key of another account
    story.bob.db.set_meta_json("foreign_dek_ids", foreign)
    with monkeypatch.context() as patch:  # and none the server holds, but in a rejoin
        patch.setattr(personal_root, "personal_root_ids", lambda db, _keys: [
            row["id"] for row in db.fetchall("SELECT id FROM nodes WHERE parent_id IS NULL")])
        assert fold(story.bob.db, story.bob.dek_mgr) == 0
    story.server_is_lost_and_reseeded()
    assert "Bob's private" in story.on_server()
    story.resync(story.bob)
    assert story.reads(story.bob, "Bob's private")
    # Team folders keep the keys the log names.
    assert story.bob.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (story.folder,))["dek_id"] in \
        story.client(story.bob).team_state().dek_index


def test_a_member_lowered_since_sends_no_ones_copy_again(story):
    """Judged by the log as it is now, not by the one the saved copy holds."""
    story.server_is_lost_and_reseeded()
    story.resync(story.desktop)
    story.sync(story.desktop)
    resynced = story.resync(story.bob)
    revocation.grant_member(story.desktop, story.client(story.desktop), story.bob_id, story.folder, "read",
                            confirm_fingerprint=_yes)
    story.sync(story.desktop)
    for item in story.items.values():  # as if the server lost these alone
        story.db._storage["vault_objects"] = [o for o in story.db._storage["vault_objects"] if o["id"] != item]
    bob = story.bob = _restore_with_cli(story.bob, Path(resynced["saved_to"]), story.monkeypatch)
    story.client(bob).pull()

    queued = {row["id"] for row in bob.db.fetchall(f"SELECT t.id FROM entries t WHERE {outbox.queued('t')}")}
    assert story.items["of the desktop"] not in queued
    revocation.push_with_queued_revocations(bob, story.client(bob))
    assert not story.on_server()


def test_a_rejoin_shows_no_one_a_private_folder_and_does_not_fail_on_one(story, monkeypatch):
    """Bob's own folder ended up in the shared one: under the shared key every
    member would read it. And one under a key that does not open stays put."""
    story.bob_is_the_admin_for_a_while()
    log, db = story.client(story.bob).team_state(), story.bob.db
    own = next(n["id"] for n in story.bob.list_nodes() if n["name"] == "Bob's own")
    parent = db.fetchone("SELECT parent_id, dek_id FROM nodes WHERE id = ?", (own,))

    def key_after_the_fold() -> str:
        personal_root.fold_personal_tree_keys(db, story.bob.dek_mgr, log)
        return db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (own,))["dek_id"]
    above = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (story.folder,))["parent_id"]
    db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (story.folder, own))
    for top in (above, parent["parent_id"]):  # the shared folder below the admin's root, or Bob's
        db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (top, story.folder))
        assert key_after_the_fold() == parent["dek_id"]
    db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (parent["parent_id"], own))
    root_key = db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (parent["parent_id"],))["dek_id"]
    foreign = db.get_meta_json("foreign_dek_ids") or []
    db.set_meta_json("foreign_dek_ids", [*foreign, root_key])
    assert key_after_the_fold() == parent["dek_id"]
    db.set_meta_json("foreign_dek_ids", foreign)
    with monkeypatch.context() as patch:
        patch.setattr(story.bob.dek_mgr, "unlock_dek", _refused)
        assert key_after_the_fold() == parent["dek_id"]
    assert key_after_the_fold() == root_key


def test_what_a_restored_copy_sends_of_what_others_wrote(story, monkeypatch):
    from sezam.vault.resync_went_back import confirmed_copies

    bob = story.client(story.bob)
    key = teamlog.current_key(bob.team_state(), story.folder)
    served, own = [{"id": key, "object_type": "dek", "is_deleted": 0}], {story.items["of Bob"]}

    def copies(served=served) -> set[str]:
        return {copy["id"] for copy in confirmed_copies(bob, own, served)}
    theirs = {story.folder, story.items["of the desktop"]}
    assert copies() & {*story.items.values(), story.folder} == theirs
    assert not copies([]) & theirs  # the server lost the key, and takes it from its author alone
    assert not copies([{**served[0], "is_deleted": 1}]) & theirs
    with monkeypatch.context() as patch:
        patch.setattr(bob, "team_state", lambda: None)  # another account's key no log names
        assert not copies() & theirs
    for name, answer in (("may_write", False), ("current_key", "another")):
        with monkeypatch.context() as patch:
            patch.setattr(teamlog, name, lambda *_args, answer=answer: answer)
            assert not copies() & theirs
    outbox.queue_write(story.bob.db, story.items["of the desktop"])
    assert copies() & theirs == {story.folder}


def test_the_first_resync_after_a_rejoin_marks_the_saved_copy_and_no_later_one(story):
    from sezam.vault.sync_common import REJOINED_META, SERVER_ROLLBACK_META

    story.server_is_lost_and_reseeded()
    assert story.bob.db.get_meta(REJOINED_META) == "1"
    first = story.resync(story.bob)
    assert story.bob.db.get_meta(REJOINED_META) is None
    assert "entries" in first["lost_by_server"]
    assert story.resync(story.bob)["lost_by_server"] == {}

    bob = story.bob = _restore_with_cli(story.bob, Path(first["saved_to"]), story.monkeypatch)
    assert bob.db.get_meta(REJOINED_META) is None and bob.db.get_meta(SERVER_ROLLBACK_META) is None


def test_the_command_names_what_the_server_never_had_and_the_way_back(story):
    from click.testing import CliRunner

    own = story.desktop.create_node("Not shared")
    story.add(story.desktop, own, "private")
    story.server_is_lost_and_reseeded()
    story.monkeypatch.setattr(cli, "_open_vault", lambda *_a, **_k: story.desktop)
    story.monkeypatch.setattr(cli, "_get_password", lambda *_a, **_k: PASSWORD)
    result = CliRunner().invoke(cli.main, ["pull", "--full-resync", "--yes"], catch_exceptions=False)

    assert "The server lost 1 folder(s) ('Not shared') and 1 item(s) this device held" in result.output, result.output
    copy = result.output.split("does: sezam restore ")[1].splitlines()[0]
    assert Path(copy).exists()
    assert "sezam team-log hand-over USER_ID" in result.output


def _lost_with_the_desktop(story, device, lose) -> None:
    device("before")
    lose()
    device("after")
    assert story.on_server() == SHARED
    story.sync(story.laptop)
    assert story.reads(story.laptop, *SHARED)
    story.resync(story.bob)
    assert story.reads(story.bob, *SHARED)


def test_the_admins_page_alone_brings_back_the_folder_with_every_item(story):
    """A restore from a backup: a reseed ends the page's session, and with it
    the copies it holds in memory."""
    page = Page(SimpleNamespace(url=story.url, tmp_path=story.tmp_path), "page")

    def device(when):
        shown = page.step("refresh", confirm=True)
        if when == "after":
            (file,) = shown["downloads"]
            page.step("import_unsent", text=file)
            page.step("retry")
            assert SHARED <= set(page.go())
    try:
        _lost_with_the_desktop(story, device, story.server_is_restored_from_the_backup)
    finally:
        page.tab.close()


def _newer(story, name="of Bob") -> str:
    """Bob's item, changed by the desktop."""
    story.desktop.update_entry(story.items[name], fields=_pw("newer"))
    story.sync(story.desktop)
    return story.items[name]


def test_the_page_saves_no_colleagues_copy_the_server_holds_newer(story):
    page = Page(SimpleNamespace(url=story.url, tmp_path=story.tmp_path), "page")
    try:
        assert SHARED <= set(page.go())
        story.server_is_restored_from_the_backup()
        story.desktop = story.restored(story.desktop, story.resync(story.desktop))
        item = _newer(story)
        assert not [text for text in page.step("refresh", confirm=True)["downloads"] if item in text]
        assert page.go()["of Bob"] == "newer"
    finally:
        page.tab.close()


@pytest.mark.parametrize("level", ["read", "write"])
def test_a_members_page_saves_a_colleagues_copy_only_where_it_writes(story, level):
    if level == "read":
        revocation.grant_member(story.desktop, story.client(story.desktop), story.bob_id, story.folder, "read",
                                confirm_fingerprint=_yes)
        story.sync(story.desktop, story.bob, story.desktop)
    page = Page(SimpleNamespace(url=story.url, tmp_path=story.tmp_path), "page", "bob")
    try:
        page.step("founder", open=True, fingerprint=story.desktop.keypair.fingerprint)
        assert SHARED <= set(page.go())
        story.server_is_restored_from_the_backup()
        saved = {o["id"] for text in page.step("refresh", confirm=True)["downloads"]
                 for o in json.loads(text)["objects"]}
        assert (story.items["of the desktop"] in saved) == (level == "write")
    finally:
        page.tab.close()


@pytest.mark.skipif(flutter() is None, reason="needs Flutter")
def test_the_admins_phone_alone_brings_back_the_folder_with_every_item(story):
    phone = PhoneDevice(story.url, story.tmp_path / "phone")

    def device(when):
        if when == "before":
            assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
            assert phone.do("sync")["error"] is None
            return
        assert phone.do("unlock", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("full_resync")["error"] is None
        phone.do("import_unsent")  # names the keys it does not replay
        assert phone.do("sync")["error"] is None
    try:
        _lost_with_the_desktop(story, device, story.server_is_lost_and_reseeded)
        # And no older copy of a colleague's item the server holds newer.
        story.add(story.bob, story.folder, "later")
        assert phone.do("sync")["error"] is None
        story.resync(story.desktop)
        item, before = _newer(story, "later"), set((story.tmp_path / "phone").rglob("*unsent*.json"))
        assert phone.do("full_resync")["error"] is None
        assert not [f for f in set((story.tmp_path / "phone").rglob("*unsent*.json")) - before if item in f.read_text()]
    finally:
        phone.close()
