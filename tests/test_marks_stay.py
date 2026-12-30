"""What the server keeps of a deleted item (its mark) stays for ever (step 4.1).

It went after 90 days, by a clock of its own. A device that was away for longer
then had to start over, and what it did with the items the server no longer
knew was a source of errors for years. A mark is 1 to 1.5 KB; a team of 100
that deletes 50 items a year each adds about 6 MB a year.

A mark is also the only thing that deletes: what a list from the server leaves
out was not deleted, and stays or is in the saved copy.
"""

from __future__ import annotations

import asyncio
import threading
import time
from contextlib import closing

import pytest

from sezam import cli
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)
from tests.test_r13_x2_push_conflict_no_pull_explains import FROM_ZERO, _leave_out_once, _lists_asked
from tests.test_review_web import pytestmark  # noqa: F401
from tests.three_programs import PROGRAMS, Desktop, items_on, leaving_out, program

DAY_MS = 86_400_000


def _clean_up_once(db, monkeypatch) -> None:
    """One round of what the server does every few minutes."""
    from server.app import main
    from server.app.config import ServerConfig

    async def leader():
        return True

    wait, here = asyncio.sleep, threading.get_ident()

    async def stop(seconds, *rest):
        # The test's server runs in a thread of its own and waits with the same function.
        if threading.get_ident() != here:
            return await wait(seconds, *rest)
        raise asyncio.CancelledError

    monkeypatch.setattr(db, "hold_maintenance_lock", leader, raising=False)
    with monkeypatch.context() as once:
        once.setattr(main.asyncio, "sleep", stop)
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(main._periodic_cleanup(db, ServerConfig(hmac_server_secret="x" * 32)))


@pytest.fixture
def laptop(server, tmp_path):  # noqa: F811
    """Anna's laptop: Team with the items old, kept and also, and the folder
    Gone with the item inside."""
    url, db = server
    vault = _vault(tmp_path / "laptop", "anna")
    made = Desktop(url, tmp_path / "laptop", "anna", vault)
    made.db, made.team, made.gone = db, vault.create_node("Team"), vault.create_node("Gone")
    for name in ("old", "kept", "also"):
        made.write(name, "x", made.team)
    made.write("inside", "x", made.gone)
    cli._server_connect_flow(url, vault, PASSWORD)
    with closing(made):
        yield made


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_device_that_was_away_for_200_days_learns_of_a_delete(laptop, tmp_path, monkeypatch, caplog, kind):
    """And what was typed on it and never sent is still there."""
    db = laptop.db
    with closing(program(kind, laptop.url, tmp_path / "away", "anna")) as away:
        away.sign_in()
        assert away.shown() == {("old", "x"), ("kept", "x"), ("also", "x"), ("inside", "x")}
        away.edit("kept", "typed and not sent")

        old = laptop.find("old")
        laptop.vault.delete_entry(old)
        laptop.vault.delete_node(laptop.gone)
        assert laptop.sync() is None
        marks = {row["id"] for row in db._storage["vault_objects"] if row["is_deleted"]}
        assert marks >= {old, laptop.gone}
        for row in db._storage["vault_objects"]:
            row["modified_at"] = int(time.time() * 1000) - 200 * DAY_MS
        _clean_up_once(db, monkeypatch)
        assert "Periodic cleanup failed" not in caplog.text
        assert marks == {row["id"] for row in db._storage["vault_objects"] if row["is_deleted"]}

        # The next pull is an ordinary one: no question, no start over.
        if kind == "desktop":  # 'sezam pull' alone; the others pull within their sync
            assert not _client(away.vault, laptop.url).pull().get("rollback_warning")
            assert away.shown() == {("kept", "typed and not sent"), ("also", "x")}
        assert away.sync() is None
        assert away.shown() == {("kept", "typed and not sent"), ("also", "x")}
    assert laptop.sync() is None
    assert laptop.shown() == {("kept", "typed and not sent"), ("also", "x")}


def test_a_list_from_0_that_leaves_rows_out_deletes_nothing(laptop, tmp_path):
    """The desktop asks it by itself when a push meets a copy no pull brought."""
    with closing(program("desktop", laptop.url, tmp_path / "other", "anna")) as other:
        other.sign_in()
        laptop.edit("kept", "the laptop's")
        assert laptop.sync() is None
        client = _client(other.vault, laptop.url)
        _leave_out_once(client, laptop.find("kept"))
        client.pull()
        other.edit("kept", "typed here")
        assert client._push()["conflicts"]  # only the sending: push() pulls by itself afterwards
        laptop.write("later", "x", laptop.team)
        assert laptop.sync() is None

        asked = _lists_asked(client)
        with leaving_out(laptop.db, {laptop.find(name) for name in ("old", "kept", "inside")} | {laptop.gone}):
            assert not client.pull().get("rollback_warning")
        assert FROM_ZERO in asked, asked
        here = {("old", "x"), ("kept", "typed here"), ("also", "x"), ("inside", "x"), ("later", "x")}
        assert other.shown() == here
        assert not client.pull().get("rollback_warning")
        assert other.shown() == here
        assert not [row for row in laptop.db._storage["vault_objects"] if row["is_deleted"]]


@pytest.mark.parametrize("kind", PROGRAMS)
def test_the_servers_whole_state_with_rows_left_out_loses_nothing(laptop, tmp_path, kind):
    """The other lists from 0: the full resync of the desktop and the phone, and
    each sign-in of the page. What is typed here and left out there is not lost,
    and the server is told to delete nothing."""
    before = {("old", "x"), ("kept", "typed and not sent"), ("also", "x"), ("inside", "x")}
    with closing(program(kind, laptop.url, tmp_path / "other", "anna")) as other:
        other.sign_in()
        other.edit("kept", "typed and not sent")
        laptop.write("later", "x", laptop.team)  # the server moves on
        assert laptop.sync() is None
        on_the_server = items_on(laptop.db)
        with leaving_out(laptop.db, {laptop.find(name) for name in ("old", "kept", "inside")} | {laptop.gone}):
            if kind == "page":
                other.new_tab()
                other.sign_in()
            else:
                assert other.take_the_servers_state() is None
            assert ("also", "x") in other.shown()
        assert items_on(laptop.db) == on_the_server
        if kind == "page":  # it keeps no copies of its own: the next sign-in shows them
            laptop.write("later still", "x", laptop.team)
            assert laptop.sync() is None
            other.new_tab()
            other.sign_in()
        assert other.shown() | other.saved_copies() >= before


@pytest.mark.parametrize("days", ["0", "90", "no number"])
def test_an_old_setting_for_the_clean_up_stops_no_server(monkeypatch, days):
    """It is in the settings of servers that run today; one that refused to
    start over it would take the whole team's database away."""
    from server.app.config import ServerConfig

    monkeypatch.setenv("SEZAM_HMAC_SECRET", "x" * 32)
    monkeypatch.setenv("SEZAM_TOMBSTONE_GC_DAYS", days)
    assert ServerConfig.from_env().hmac_server_secret == "x" * 32
