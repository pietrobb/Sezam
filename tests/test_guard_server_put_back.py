"""The server is put back to last week's backup: what holds before, during and
after the old recovery is taken out (docs/SIMPLIFICATION.md, step 4; package X).

Until the new start exists a device does four things after a loss, and nothing
else is promised: it says in words a person understands what happened, it opens
without the server, it keeps and shows what was typed before and after, and the
full resync leaves a saved copy that opens. And it sends nothing that was typed
(more of the page in tests/test_page_sends_nothing_after_no.py). What today's
devices do beyond that (they put back records of the team log, keys and items by
themselves) is asked for nowhere here, so these tests are green with it and
without it.

The page is a case of its own: it opens only with the server. So of the page is
asked what must not be lost: each typed text is on the server, in the page, or
in the file it downloaded.
"""

from __future__ import annotations

import re
from contextlib import closing

import pytest

from sezam import cli
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    NEW_PASSWORD,
    PASSWORD,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_review_web import ROOT, pytestmark  # noqa: F401
from tests.three_programs import (
    PROGRAMS,
    Desktop,
    backup_of,
    commands_that_do_not_exist,
    items_on,
    program,
    put_back,
    secret,
)

BACKUP = {("db01", "old")}
TYPED = {("sent", "1"), ("db01", "new"), ("unsent", "2"), ("after", "3")}


class Team:
    """Anna, the admin, and Bob, who writes in her folder Servers: item db01."""

    def __init__(self, server, tmp_path):  # noqa: F811
        (self.url, self.db), self.tmp_path = server, tmp_path
        self.anna = _vault(tmp_path / "anna", "anna")
        self.servers = self.anna.create_node("Servers")
        self.anna.create_entry(self.servers, "db01", secret("old"))
        cli._server_connect_flow(self.url, self.anna, PASSWORD)
        self.joins("bob")

    def joins(self, name: str) -> None:
        """Invited, admitted, and the folder is shared with them: the team's log grows."""
        member, vault = _logged_member(self.url, self.tmp_path, self.anna, name, keep=True)
        vault.lock()
        _share_with_logged_member(self.url, self.anna, member, self.servers, "write")

    def device(self, kind: str, username: str = "anna", name: str = "hers"):
        return program(kind, self.url, self.tmp_path / name, username)

    def log(self) -> int:
        return len(self.db._storage["team_log"])


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    made = Team(server, tmp_path)
    yield made
    made.anna.lock()


def says_that_the_server_went_back(kind: str, said: str | None) -> None:
    """In words a person understands, and it sends nobody to a command this
    Sezam does not have."""
    assert said, "the device noticed nothing"
    if kind == "page":  # the test's page shows the names of its texts
        assert "sync.rollback_confirm" in said, said
        source = (ROOT / "web" / "static" / "js" / "i18n.js").read_text(encoding="utf-8")
        slovak, english = re.findall(r"'sync\.rollback_confirm': '((?:[^'\\]|\\.)*)'", source)
        assert "zo staršej zálohy" in slovak and "from an older backup" in english, (slovak, english)
        said = f"{slovak} {english}"
    elif kind == "phone":  # the Sync button opens this dialog instead of showing the error
        assert "FullResyncRequired" in said, said
        source = (ROOT / "mobile" / "lib" / "screens" / "vault_screen.dart").read_text(encoding="utf-8")
        assert "on FullResyncRequiredException" in source and "restored from an older backup" in source
    else:
        assert re.search(r"went back|rollback", said, re.I) and "restored from a backup" in said, said
    assert not commands_that_do_not_exist(said), said


def keeps_what_was_typed(kind: str, hers, team, typed: set, password: str | None = None) -> None:
    """The server went back. She syncs, goes on typing, closes and opens it, and
    then takes the server's state."""
    on_the_server = items_on(team.db)
    says_that_the_server_went_back(kind, hers.sync())
    hers.write("after", "3", team.servers)
    says_that_the_server_went_back(kind, hers.sync())
    if kind == "page":  # that was only a download; this button sends
        says_that_the_server_went_back(kind, hers.do("retry"))
    assert items_on(team.db) == on_the_server, "something typed went out"
    if kind == "page":
        hers.new_tab()
        hers.sign_in(password or hers.password, confirm=True)
        assert typed <= hers.shown() | hers.saved_copies()
        return
    assert hers.opened_without_the_server() >= typed
    assert hers.sync() is not None
    refused = hers.take_the_servers_state(password)
    assert items_on(team.db) == on_the_server, "something typed went out"
    if refused is None:
        assert hers.shown() >= BACKUP, "the server's state is not here"
    else:
        assert hers.shown() >= typed, f"refused ({refused}), and something is gone"
    assert typed <= hers.saved_copies(), "the saved copy lacks something"


@pytest.mark.parametrize("lost", ["items", "items and a change of the team"])
@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_device_says_it_opens_and_keeps_what_was_typed(team, kind, lost):
    with closing(team.device(kind)) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        if lost != "items":
            team.joins("carol")
            assert hers.sync() is None
        hers.write("sent", "1", team.servers, **({"send": True} if kind == "page" else {}))
        hers.edit("db01", "new", **({"send": True} if kind == "page" else {}))
        assert hers.sync() is None
        hers.write("unsent", "2", team.servers)

        put_back(team.db, backup)
        if lost != "items":
            # Another device was quicker: the server's numbers have passed hers.
            with closing(team.device("desktop", name="quicker")) as quicker:
                quicker.sign_in()
                for n in range(8):
                    quicker.write(f"new {n}", "4", team.servers)
                assert quicker.sync() is None
        keeps_what_was_typed(kind, hers, team, TYPED)


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_password_changed_since_the_backup_shuts_nobody_out(team, kind):
    """The server knows the old password again. Her device opens with the new
    one; what she typed is not lost when it takes the old one over."""
    backup = backup_of(team.db)
    change_keys(team.anna, PASSWORD, NEW_PASSWORD)
    with closing(team.device(kind)) as hers:
        hers.sign_in(NEW_PASSWORD)
        hers.write("unsent", "2", team.servers)
        put_back(team.db, backup)
        if kind == "page":
            # Its session ended with the account's keys; the old password opens it.
            assert hers.sync() is not None
            hers.new_tab()
            hers.sign_in(PASSWORD, confirm=True)
            assert hers.shown() == BACKUP
            assert hers.do("restore_set_aside", password=NEW_PASSWORD, confirm=True) is None, hers.last
            assert hers.shown() | hers.saved_copies() >= {("unsent", "2")}
            return
        says_that_the_server_went_back(kind, hers.sync())
        assert hers.opened_without_the_server() == BACKUP | {("unsent", "2")}
        keeps_what_was_typed(kind, hers, team, BACKUP | {("unsent", "2"), ("after", "3")}, PASSWORD)


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_member_the_backup_does_not_know_keeps_what_was_typed(team, kind):
    """Carol joined after the backup: the server knows neither her name nor her
    password. Only the admin can invite her again; until then she reads and types."""
    backup = backup_of(team.db)
    team.joins("carol")
    with closing(team.device(kind, "carol")) as hers:
        hers.sign_in()
        hers.write("sent", "1", team.servers, **({"send": True} if kind == "page" else {}))
        assert hers.sync() is None
        hers.write("unsent", "2", team.servers)
        before_the_loss = backup_of(team.db)
        put_back(team.db, backup)
        on_the_server = items_on(team.db)
        said = hers.sync()
        if kind == "page":
            # It is signed out, and nobody can sign in. The text stays in the
            # browser, sealed, for the day the server knows her again.
            assert said is not None and not hers.last["view"]["unlocked"]
            hers.new_tab()
            assert hers.do("login", username="carol", password=PASSWORD) is not None
            put_back(team.db, before_the_loss)
            hers.new_tab()
            hers.sign_in()
            assert hers.shown() == BACKUP | {("sent", "1"), ("unsent", "2")}
            return
        assert "restored from a backup" in said and "export your own items" in said, said
        assert not commands_that_do_not_exist(said), said
        hers.write("after", "3", team.servers)
        assert hers.sync() is not None
        assert hers.opened_without_the_server() == BACKUP | {("sent", "1"), ("unsent", "2"), ("after", "3")}
        assert items_on(team.db) == on_the_server


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_new_device_has_the_state_of_the_backup_and_goes_on(team, kind):
    backup = backup_of(team.db)
    team.joins("carol")
    with closing(Desktop(team.url, team.tmp_path / "anna", "anna", team.anna)) as laptop:
        laptop.edit("db01", "new")
        laptop.write("sent", "1", team.servers)
        assert laptop.sync() is None
        put_back(team.db, backup)

        with closing(team.device(kind, name="new")) as new:
            new.sign_in()
            assert new.shown() == BACKUP
            new.write("monday", "5", team.servers, **({"send": True} if kind == "page" else {}))
            assert new.sync() is None
            assert new.shown() == BACKUP | {("monday", "5")}
        with closing(team.device("desktop", "bob", name="bobs")) as bobs:
            bobs.sign_in()
            assert bobs.shown() == BACKUP | {("monday", "5")}
        # Her laptop was in the week that is gone: it says so, and shows all of it.
        says_that_the_server_went_back("desktop", laptop.sync())
        assert laptop.shown() == {("db01", "new"), ("sent", "1")}
