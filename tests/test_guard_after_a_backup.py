"""After the server was put back to a backup, what was typed still comes back.

``test_guard_server_put_back`` has the plain cases. These are the ones with
something more in them: a removal that was not finished, new keys, a restored
copy, a new phone. Guards for the simplification (docs/SIMPLIFICATION.md, step
4): green before and after the old recovery after a loss (X) is taken out.
"""

from __future__ import annotations

import contextlib
import io
import json
from contextlib import closing

import pytest

from sezam import cli
from sezam.vault import pending_states, revocation, snapshots
from sezam.vault.crud import Vault
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault.sync_client import SyncClient
from tests.key_changes import change_keys
from tests.test_guard_held_back import _id_of, anna  # noqa: F401  (fixture)
from tests.test_guard_server_put_back import BACKUP, says_that_the_server_went_back, server, team  # noqa: F401  (fixtures)
from tests.test_integration_client_server import NEW_PASSWORD, PASSWORD, _client, _share_with_logged_member
from tests.test_review_web import pytestmark  # noqa: F401
from tests.three_programs import backup_of, put_back, read, secret


def _keys_of(db, folder: str) -> tuple[int, set]:
    """How many keys the log names for the folder, and who was given the newest."""
    records = [json.loads(row["body"]) for row in db._storage["team_log"]]
    keys = [body["data"]["dek_id"] for body in records
            if body["type"] == "folder.key" and body["data"]["folder"] == folder]
    return len(keys), {row["target_user_id"] for row in db._storage["vault_objects"]
                       if row["object_type"] == "envelope" and not row["is_deleted"] and row["parent_ref"] == keys[-1]}


def nothing_goes_out(patch, to: str) -> None:
    """What the desktops send to this address does not leave the computer."""
    real = SyncClient._request

    def request(client, method, path, *args, **kwargs):
        if method == "POST" and path == to:
            raise OSError("no network")
        return real(client, method, path, *args, **kwargs)

    patch.setattr(SyncClient, "_request", request)


@pytest.mark.parametrize("she_first", ["syncs", "drops the re-key"])
def test_a_removal_that_was_not_finished_is_finished_after_the_loss(team, anna, monkeypatch, she_first):  # noqa: F811
    """Dana is removed, and the network goes before the folder has its new key.
    Then the server goes back by a few items; it still knows of the removal.
    Anna does what Sezam tells her. In the end Dana has no key of the folder.

    Today only the second case can turn red: in "syncs" the old recovery sends
    the waiting key by itself, in her first sync after the loss. Once nothing
    is sent again (package X, step D3), "syncs" goes through "take the server's
    state" and guards the same as the other case."""
    team.joins("dana")
    bob_id, dana_id = _id_of(team, "bob"), _id_of(team, "dana")
    projects = anna.vault.create_node("Projects")
    assert anna.sync() is None
    _share_with_logged_member(team.url, anna.vault, bob_id, projects, "write")
    with monkeypatch.context() as offline, pytest.raises(revocation.RekeyPending):
        nothing_goes_out(offline, "/api/sync")
        revocation.revoke_member(anna.vault, _client(anna.vault, team.url), dana_id)
    assert _keys_of(team.db, team.servers) == (1, {bob_id, dana_id})
    backup = backup_of(team.db)
    with closing(team.device("desktop", "bob", name="bobs")) as bobs:
        bobs.sign_in()
        bobs.write("sent and lost", "1", projects)
        assert bobs.sync() is None
    _client(anna.vault, team.url).pull()
    assert pending_states.rekey_batch(anna.vault.db)
    put_back(team.db, backup)

    typed = BACKUP | {("sent and lost", "1"), ("typed after", "2")}
    anna.write("typed after", "2", projects)
    if she_first == "syncs":
        says_that_the_server_went_back("desktop", anna.sync())
    else:
        assert abandon_pending_rekey(_client(anna.vault, team.url))["member"] == dana_id
    assert anna.opened_without_the_server() == typed
    said = anna.take_the_servers_state()
    if said is not None:
        assert "'sezam abandon-rekey'" in said, said
        abandon_pending_rekey(_client(anna.vault, team.url))
        assert anna.take_the_servers_state() is None
    assert anna.shown() | anna.saved_copies() == typed
    assert anna.sync() is None

    keys, holders = _keys_of(team.db, team.servers)
    assert keys > 1 and holders == {bob_id}
    with closing(team.device("desktop", name="new")) as new:
        new.sign_in()
        assert new.sync() is None
        assert BACKUP <= new.shown() == anna.shown()


@pytest.mark.parametrize(("changed_to", "types"), [
    (PASSWORD, PASSWORD), (NEW_PASSWORD, NEW_PASSWORD), (NEW_PASSWORD, PASSWORD),
], ids=["the same password", "a new password", "a new password, connects with the old one"])
@pytest.mark.parametrize("username", ["anna", "bob"])
def test_connect_after_a_lost_change_of_keys_shuts_nobody_out(
        team, monkeypatch, username, changed_to, types):  # noqa: F811
    """New keys, then the server goes back to the keys before. The person
    clicks "connect" once more. Every text still opens, also after a restart."""
    with closing(team.device("desktop", username)) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        change_keys(hers.vault, PASSWORD, changed_to, rotate_identity=True)
        hers.write("sent", "1", team.servers)
        assert hers.sync() is None
        put_back(team.db, backup)
        hers.write("typed after", "2", team.servers)

        monkeypatch.setattr("sys.stdin", io.StringIO("\n"))  # no invitation, if it asks for one
        cli._server_connect_flow(team.url, hers.vault, types)
        hers.vault.lock()
        opened = {}
        for password in {changed_to, types}:
            with contextlib.suppress(ValueError):
                again = Vault(hers.where)
                again.unlock(password)
                opened[password] = read(again)
                again.create_entry(team.servers, "typed last", secret("3"))
                again.lock()
        assert opened and all(shown >= BACKUP | {("sent", "1"), ("typed after", "2")} for shown in opened.values())


@pytest.mark.parametrize("lost", ["items", "items and a change of the team"])
def test_a_copy_saved_after_the_loss_can_be_restored(team, anna, lost):  # noqa: F811
    """The full resync saved a copy. Anna takes it back ("sezam restore") and
    syncs. Nothing she typed is lost, and a new device can still sign in."""
    typed = BACKUP | {("sent", "1"), ("typed after", "2")}
    backup = backup_of(team.db)
    if lost != "items":
        team.joins("carol")
    anna.write("sent", "1", team.servers)
    assert anna.sync() is None
    put_back(team.db, backup)
    anna.write("typed after", "2", team.servers)
    says_that_the_server_went_back("desktop", anna.sync())
    refused = anna.take_the_servers_state()
    assert anna.shown() >= (typed if refused else BACKUP)
    saved = min(anna.where.glob("*-unsent-before-full-resync.db"))
    anna.vault.lock()
    anna.vault.db.close()
    snapshots.install_staged(anna.where, snapshots.stage_file(anna.where, saved, "x"))

    assert anna.opened_without_the_server() == typed
    for _twice in range(2):
        # Nothing to say today; without the old recovery the copy still belongs
        # to the server before the backup, and says so. Never anything else.
        if (said := anna.sync()) is not None:
            says_that_the_server_went_back("desktop", said)
    assert anna.shown() == typed
    with closing(team.device("desktop", name="new")) as new, closing(team.device("desktop", "bob", name="bobs")) as bobs:
        for person in (new, bobs):
            person.sign_in()
            assert person.sync() is None
            assert person.shown() >= BACKUP


def test_what_waited_on_the_page_under_the_old_password_is_sent_after_the_loss(team, anna):  # noqa: F811
    """The page set her unsent texts aside when the password changed on her
    laptop. Then the server lost a few items. She takes the server's state and
    gives the old password: her texts go out."""
    with closing(team.device("page")) as page:
        page.sign_in()
        page.edit("db01", "new")
        page.write("unsent", "2", team.servers)
        change_keys(anna.vault, PASSWORD, NEW_PASSWORD)
        backup = backup_of(team.db)
        assert page.sync() is not None  # it asks for the password
        page.new_tab()
        page.sign_in(NEW_PASSWORD)
        assert page.shown() == BACKUP
        anna.write("sent and lost", "1", team.servers)
        assert anna.sync() is None
        assert page.sync() is None
        put_back(team.db, backup)

        says_that_the_server_went_back("page", page.sync())
        page.new_tab()
        page.sign_in(NEW_PASSWORD, confirm=True)
        assert page.shown() == BACKUP
        assert page.do("restore_set_aside", password=PASSWORD, confirm=True) is None, page.last
        assert page.sync() is None
        assert page.shown() == {("db01", "new"), ("unsent", "2")}
    with closing(team.device("desktop", name="new")) as new:
        new.sign_in(NEW_PASSWORD)
        assert new.shown() == {("db01", "new"), ("unsent", "2")}


def test_the_phones_saved_copy_has_what_an_earlier_key_signed(team, anna):  # noqa: F811
    """Her phone sent two items, and the server lost them. Then her laptop made
    new keys for her account. The file the phone saves has both items, although
    the key before signed them, and the import brings them back."""
    with closing(team.device("phone")) as phone:
        phone.sign_in()
        assert phone.do("create_personal", name="Private") is None, phone.last
        assert phone.sync() is None
        private = next(node["id"] for node in phone.last["view"]["nodes"] if node["name"] == "Private")
        assert anna.sync() is None
        backup = backup_of(team.db)
        phone.write("shared", "1", team.servers)
        phone.write("her own", "2", private)
        assert phone.sync() is None
        put_back(team.db, backup)
        change_keys(anna.vault, PASSWORD, PASSWORD, rotate_identity=True)
        assert anna.sync() is None

        phone.write("typed after", "3", private)
        phone.password_changed(PASSWORD)
        assert phone.take_the_servers_state() is None
        assert phone.shown() == BACKUP
        assert phone.saved_copies() == BACKUP | {("shared", "1"), ("her own", "2"), ("typed after", "3")}
