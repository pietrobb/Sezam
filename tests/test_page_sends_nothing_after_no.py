"""The server was put back to an older backup and the person answers "No" to the
page's question "take the server's older data?".

From then on this browser sends the server nothing: no item, no key, no change
of the team. Before, only the pull stopped. The next save went out all the
same, on top of data the person had just refused, and so did a removal that
was waiting. What is typed stays in the browser, is shown and can be changed.

Nobody may be stuck with it: every save and every Retry asks the server again.
If it has its data back, what waited goes out with the Retry of the bar, as
after a day offline; after a "Yes" it is in the file the page downloaded
(Settings, import unsent changes).
"""

from __future__ import annotations

from contextlib import closing

import pytest

from sezam.vault.team_migration import hand_over_admin
from tests.test_guard_server_put_back import (  # noqa: F401  (fixtures)
    BACKUP,
    PASSWORD,
    TYPED,
    pytestmark,
    says_that_the_server_went_back,
    server,
    team,
)
from tests.test_integration_client_server import _client, _logged_member
from tests.three_programs import OFFLINE, Desktop, backup_of, put_back

SENDS = ("/api/sync", "/api/sync/stage", "/api/team-log")


def everything_on(db) -> dict:
    """What a device can change on the server: items, keys, grants, the team's
    log, who there is and with which password."""
    return {
        "objects": {row["id"]: (row["object_type"], row["version"], row["payload_hash"], row["is_deleted"], row["parent_ref"])
                    for row in db._storage["vault_objects"]},
        "log": [row["body"] for row in db._storage["team_log"]],
        "accounts": {row["id"]: bytes(row["encrypted_keypair"]) for row in db._storage["users"]},
    }


def sent(page) -> list[tuple[str, int]]:
    """The requests of the last step that would change something."""
    return [(call["path"], call["status"]) for call in page.last["calls"] if call["method"] == "POST" and call["path"] in SENDS]


def save(page, name: str, value: str, **step) -> str | None:
    """Saved in the form, the network works; what the page says if it did not go out."""
    return page.do("save_object", mode="entry", name=name, fields=[{"key": "password", "value": value}], **step)


def private_folder(page) -> str:
    """A folder of hers alone, which the team's log says nothing about."""
    assert page.do("save", mode="personal", name="mine") is None, page.last
    return next(node["id"] for node in page.last["view"]["nodes"] if node["name"] == "mine")


def a_week_is_lost(team, hers, log_too: bool = False) -> None:  # noqa: F811
    """Sent, seen again, and gone from the server; one more text waits. With
    ``log_too`` a member joined that week: the team's log is shorter now."""
    backup = backup_of(team.db)
    if log_too:
        team.joins("carol")
        assert hers.sync() is None
    hers.write("sent", "1", team.servers, send=True)
    hers.edit("db01", "new", send=True)
    assert hers.sync() is None
    hers.write("unsent", "2", team.servers)
    put_back(team.db, backup)


@pytest.mark.parametrize("log_too", [False, True], ids=["the same log", "a shorter log"])
def test_after_no_nothing_on_the_server_changes(team, log_too):  # noqa: F811
    """Red before: the save after the "No" was taken by the server (200)."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        mine = private_folder(hers)
        a_week_is_lost(team, hers, log_too)
        on_the_server = everything_on(team.db)
        says_that_the_server_went_back("page", hers.sync())

        for said in (save(hers, "after", "3", parent=team.servers),
                     save(hers, "unsent", "2, longer", id=hers.find("unsent")),
                     save(hers, "of mine", "4", parent=mine),
                     hers.do("retry")):
            assert everything_on(team.db) == on_the_server and not sent(hers), "it went out"
            says_that_the_server_went_back("page", said)
            assert hers.last["error"].count("sync.rollback_cancelled") == 1, "said once, whatever waits"
        # All of it is here, and it opens: also what was changed after the "No".
        assert hers.shown() == {("sent", "1"), ("db01", "new"), ("unsent", "2, longer"), ("after", "3"), ("of mine", "4")}
        assert len(hers.last["view"]["dirty"]) == 3
        assert hers.last["retry_offered"] and "sync.rollback_cancelled" in hers.last["banner"], "the bar says why, and has the way out"


def test_the_first_save_after_the_loss_does_not_go_out_either(team):  # noqa: F811
    """No pull has noticed anything yet: the server itself refuses the save, for
    the page says which commit it saw last. Red before: taken (200)."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        a_week_is_lost(team, hers)
        on_the_server = everything_on(team.db)
        said = save(hers, "after", "3", parent=team.servers)
        assert everything_on(team.db) == on_the_server, "it went out"
        says_that_the_server_went_back("page", said)
        assert hers.last["error"].count("sync.rollback_cancelled") == 1, "said once: by the refused save or by the pull after it"
        assert sent(hers) == [("/api/sync", 409)], "the server is asked once, not once for each text"
        assert hers.shown() == TYPED


def test_the_first_new_folder_after_the_loss_does_not_go_out_either(team):  # noqa: F811
    """A new folder and its key go up in one request, all or nothing. That
    request says too which commit the page saw last."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        a_week_is_lost(team, hers)
        on_the_server = everything_on(team.db)
        said = hers.do("save", mode="personal", name="new folder")
        assert everything_on(team.db) == on_the_server, "it went out"
        says_that_the_server_went_back("page", said)
        assert sent(hers) == [("/api/sync", 409)]
        assert "new folder" in {node["name"] for node in hers.last["view"]["nodes"]}
        assert hers.shown() == TYPED - {("after", "3")}


def test_a_server_that_has_its_data_again_gets_all_that_waited(team):  # noqa: F811
    """An operator put the wrong backup in, or the server lied once. Nobody has
    to answer anything: the next save finds the server right and goes out, and
    Retry sends the rest."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        newest = backup_of(team.db)
        put_back(team.db, backup)
        says_that_the_server_went_back("page", hers.sync())
        assert save(hers, "after", "3", parent=team.servers) is not None

        put_back(team.db, newest)
        assert save(hers, "db01", "new", id=hers.find("db01")) is None, hers.last
        assert not hers.last["confirms"], "nothing to ask"
        assert "sync.queued_unsent" in hers.last["banner"] and "sync.rollback_cancelled" not in hers.last["banner"]
        assert hers.do("retry") is None and hers.last["view"]["dirty"] == [], hers.last
        with closing(Desktop(team.url, team.tmp_path / "anna", "anna", team.anna)) as laptop:
            assert laptop.sync() is None
            assert laptop.shown() == {("sent", "1"), ("after", "3"), ("db01", "new")}


@pytest.mark.parametrize("log_too", [False, True], ids=["the same log", "a shorter log"])
def test_yes_later_puts_all_that_waited_into_the_file(team, log_too):  # noqa: F811
    with closing(team.device("page")) as hers:
        hers.sign_in()
        mine = private_folder(hers)
        a_week_is_lost(team, hers, log_too)
        says_that_the_server_went_back("page", hers.sync())
        save(hers, "after", "3", parent=team.servers)
        assert hers.take_the_servers_state() is None, hers.last
        assert hers.last["view"]["dirty"] == []
        assert hers.saved_copies() >= TYPED
        # And the door is open again.
        assert save(hers, "monday", "5", parent=mine) is None, hers.last
        assert hers.last["view"]["dirty"] == []


@pytest.mark.parametrize("log_too", [False, True], ids=["the same log", "a shorter log"])
def test_a_reload_asks_again_and_keeps_what_waited(team, log_too):  # noqa: F811
    """The "No" is not stored: the next sign-in asks. With "No" the vault stays
    shut there, as before; the text waits in the browser."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        a_week_is_lost(team, hers, log_too)
        says_that_the_server_went_back("page", hers.sync())
        save(hers, "after", "3", parent=team.servers)
        items = everything_on(team.db)["objects"]
        hers.new_tab()
        said = hers.do("login", username="anna", password=PASSWORD)
        says_that_the_server_went_back("page", said)
        assert not hers.last["view"]["unlocked"]
        assert everything_on(team.db)["objects"] == items
        hers.new_tab()
        hers.sign_in(confirm=True)
        assert hers.shown() | hers.saved_copies() >= TYPED


def test_a_reload_on_a_server_that_is_right_again_sends_what_waited(team):  # noqa: F811
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        newest = backup_of(team.db)
        put_back(team.db, backup)
        says_that_the_server_went_back("page", hers.sync())
        save(hers, "after", "3", parent=team.servers)
        put_back(team.db, newest)
        hers.new_tab()
        hers.sign_in()
        assert hers.sync() is None and hers.last["view"]["dirty"] == []
        assert hers.shown() == BACKUP | {("sent", "1"), ("after", "3")}


@pytest.fixture
def windows(team):  # noqa: F811
    """Two windows of one browser that have seen the week the server then lost."""
    with closing(team.device("page")) as first, closing(team.device("page", name="other window")) as second:
        first.sign_in()
        backup = backup_of(team.db)
        first.write("sent", "1", team.servers, send=True)
        assert first.sync() is None
        first.tab.share_storage(second.tab)
        second.sign_in()
        newest = backup_of(team.db)
        put_back(team.db, backup)
        yield first, second, newest


def test_the_other_window_of_this_browser_sends_nothing_either(team, windows):  # noqa: F811
    """Two windows share the texts that wait, not the answer: each finds the
    loss by itself, before it sends anything."""
    first, second, newest = windows
    on_the_server = everything_on(team.db)

    says_that_the_server_went_back("page", first.sync())
    save(first, "after", "3", parent=team.servers)
    first.tab.share_storage(second.tab)
    says_that_the_server_went_back("page", save(second, "unsent", "2", parent=team.servers))
    assert everything_on(team.db) == on_the_server
    assert second.shown() >= {("after", "3"), ("unsent", "2")}
    second.tab.share_storage(first.tab)

    put_back(team.db, newest)
    assert second.do("retry") is None and second.last["view"]["dirty"] == [], second.last
    second.tab.share_storage(first.tab)
    assert first.do("retry") is None and first.last["view"]["dirty"] == [], first.last
    assert first.shown() == second.shown() == BACKUP | {("sent", "1"), ("after", "3"), ("unsent", "2")}


def test_yes_in_one_window_loses_nothing_that_the_other_one_holds(team, windows):  # noqa: F811
    """She says "Yes" in the second window: what the first one typed meanwhile
    is no change of the second one, so it is in no file, and goes out from
    there. The first one still knows the lost week: it is asked for itself."""
    first, second, _newest = windows
    says_that_the_server_went_back("page", first.sync())
    save(first, "after", "3", parent=team.servers)
    first.tab.share_storage(second.tab)
    assert second.take_the_servers_state() is None and ("sent", "1") in second.saved_copies(), second.last
    assert second.do("retry") is None and second.last["view"]["dirty"] == [], second.last
    assert second.shown() == BACKUP | {("sent", "1"), ("after", "3")}, "the first came with the file, the second with Retry"
    second.tab.share_storage(first.tab)

    on_the_server = everything_on(team.db)
    says_that_the_server_went_back("page", save(first, "later", "6", parent=team.servers))
    assert everything_on(team.db) == on_the_server and ("later", "6") in first.shown()
    assert first.take_the_servers_state() is None, first.last
    assert ("later", "6") in first.saved_copies()
    assert first.sync() is None and first.last["view"]["dirty"] == []


def test_after_no_the_password_stays_the_old_one_too(team):  # noqa: F811
    """A new password would seal the keys the server still has, and not those it lost."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        newest = backup_of(team.db)
        put_back(team.db, backup)
        says_that_the_server_went_back("page", hers.sync())
        save(hers, "after", "3", parent=team.servers)
        on_the_server = everything_on(team.db)
        change = {"password": PASSWORD, "new_password": "A-new-passphrase-9!"}
        says_that_the_server_went_back("page", hers.do("change_password", **change))
        assert everything_on(team.db) == on_the_server
        assert ("after", "3") in hers.shown()

        put_back(team.db, newest)
        assert hers.do("change_password", **change) is None, hers.last
        assert hers.sync() is None and hers.last["view"]["dirty"] == [], hers.last
        hers.new_tab()
        hers.sign_in(change["new_password"])
        assert hers.shown() == BACKUP | {("sent", "1"), ("after", "3")}


# ── A removal that waits ──


@pytest.fixture
def dan(team):  # noqa: F811
    """A member of the team who shares nothing: his removal is one record of the log and no key."""
    return _logged_member(team.url, team.tmp_path, team.anna, "dan")


def member(team, name: str) -> str:  # noqa: F811
    return next(row["id"] for row in team.db._storage["users"] if row["username"] == name)


def is_out(team, user_id: str) -> bool:  # noqa: F811
    return next(row for row in team.db._storage["users"] if row["id"] == user_id)["status"] == "revoked"


@pytest.fixture(params=["shares nothing", "shares a folder"])
def leaver(request, team):  # noqa: F811
    """Whom she removes. Bob writes in her folder, so his removal gives the
    folder a new key: one request with the keys, the items and the record."""
    if request.param == "shares nothing":
        return request.getfixturevalue("dan")
    return member(team, "bob")


def removed_offline(page, user_id: str, **step) -> None:
    """She removes the member, and no request leaves the browser."""
    assert page.do("revoke", user_id=user_id, fail={**OFFLINE, "paths": SENDS}, **step) is not None, page.last
    assert page.last["failure"]["fired"], page.last


def test_a_removal_that_waited_does_not_go_out_after_no(team, dan):  # noqa: F811
    """Red before: the record went into the log the person had just refused to
    take. The same button asks again, so the removal is not stuck."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        newest = backup_of(team.db)
        assert hers.do("revoke", user_id=dan, fail={**OFFLINE, "path": "/api/team-log"}) is not None
        assert hers.last["failure"]["fired"], hers.last
        put_back(team.db, backup)
        on_the_server = everything_on(team.db)
        says_that_the_server_went_back("page", hers.sync())
        for button in ("revoke", "retry"):
            says_that_the_server_went_back("page", hers.do(button, user_id=dan))
            assert everything_on(team.db) == on_the_server and not is_out(team, dan)

        put_back(team.db, newest)
        assert hers.do("revoke", user_id=dan) is None, hers.last
        assert is_out(team, dan)


@pytest.mark.parametrize("dialog", [{"cancel_password": True}, {"takeover_password": "not hers"}],
                         ids=["the dialog is closed", "a wrong password"])
def test_yes_without_the_password_is_a_no(team, dan, dialog):  # noqa: F811
    """She says "Yes", and the page asks for her password. Without it nothing
    was taken, so nothing goes out, the removal that waits neither."""
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        removed_offline(hers, dan)
        put_back(team.db, backup)
        on_the_server = everything_on(team.db)
        for button in ("refresh", "revoke", "retry"):
            says_that_the_server_went_back("page", hers.do(button, user_id=dan, confirm=True, **dialog))
            assert everything_on(team.db) == on_the_server and not sent(hers) and not is_out(team, dan)


def test_a_change_too_big_for_one_request_sends_no_part_either(team):  # noqa: F811
    """Bob is removed: the folder's new key and the items sealed again are more
    than one request takes, so the page sends them in parts. A part changes
    nothing yet, but after "No" not even the first one goes."""
    bob = member(team, "bob")
    with closing(team.device("page")) as hers:
        hers.sign_in()
        backup = backup_of(team.db)
        hers.write("sent", "1", team.servers, send=True)
        newest = backup_of(team.db)
        removed_offline(hers, bob, one_per_request=True)
        put_back(team.db, backup)
        says_that_the_server_went_back("page", hers.sync())
        for button in ("revoke", "retry"):
            says_that_the_server_went_back("page", hers.do(button, user_id=bob, one_per_request=True))
            assert not sent(hers) and not is_out(team, bob)

        put_back(team.db, newest)
        assert hers.do("revoke", user_id=bob, one_per_request=True) is None and is_out(team, bob), hers.last
        assert ("/api/sync/stage", 200) in sent(hers), "it fits into one request: the test tests nothing"


def test_a_log_this_browser_refuses_gets_no_change_and_private_texts_go(team, leaver, monkeypatch):  # noqa: F811
    """No loss here: only the team's log does not fit. The team waits, her
    private texts do not (they would never have gone out): not the one typed
    now, and not the one that lay behind the removal, typed without a network."""
    from server.app.routers import sync

    with closing(team.device("page")) as hers:
        hers.sign_in()
        mine = private_folder(hers)
        removed_offline(hers, leaver)
        assert save(hers, "typed offline", "3", parent=mine, fail=OFFLINE) is not None
        hers.write("of the team", "5", team.servers)
        right, log = sync.team_log.head, len(team.db._storage["team_log"])
        monkeypatch.setattr(sync.team_log, "head", lambda state: {**right(state), "hash": "ab" * 32})
        hers.do("refresh")
        assert hers.last["view"]["teamLogRefused"] and len(hers.last["view"]["dirty"]) == 2, hers.last
        said = save(hers, "of mine", "4", parent=mine)
        assert said is None and ("/api/sync", 200) in sent(hers), hers.last
        for button in ("retry", "retry", "revoke"):
            hers.do(button, user_id=leaver)
            assert len(hers.last["view"]["dirty"]) == 1, "what was typed offline goes with the first Retry"
            assert hers.last["error"].count("TEAM LOG MISMATCH") == 1, "said once, whatever waits"
            assert len(team.db._storage["team_log"]) == log and not is_out(team, leaver), "the refused log grew"

        monkeypatch.setattr(sync.team_log, "head", right)
        assert hers.do("retry") is None and is_out(team, leaver) and not hers.last["view"]["dirty"], hers.last
        assert hers.shown() == BACKUP | {("typed offline", "3"), ("of mine", "4"), ("of the team", "5")}


def test_a_removal_she_may_not_do_any_more_keeps_no_text_back(team, dan, leaver):  # noqa: F811
    """No loss: while the removal waits she makes somebody else the admin, on
    her other computer. The removal is that person's now. What she typed
    offline goes out. Red before: every Retry stopped at the removal, for good."""
    bob = member(team, "bob")
    with closing(team.device("page")) as hers, \
            closing(Desktop(team.url, team.tmp_path / "anna", "anna", team.anna)) as laptop:
        hers.sign_in()
        mine = private_folder(hers)
        removed_offline(hers, leaver)
        assert save(hers, "typed offline", "3", parent=mine, fail=OFFLINE) is not None
        assert laptop.sync() is None
        hand_over_admin(team.anna, _client(team.anna, team.url), bob if leaver == dan else dan, lambda fp: True)

        said = [hers.do("retry"), hers.do("retry")]
        assert not hers.last["view"]["dirty"], "what she typed never goes out"
        assert all("not an admin in the team log" in one for one in said) and not is_out(team, leaver), said
        assert laptop.sync() is None and ("typed offline", "3") in laptop.shown()
