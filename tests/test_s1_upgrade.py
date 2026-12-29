"""Rule R1: an upgrade never asks for an empty database again.

The server of 16893f6 refused every database an older one had made and told the
operator to start an empty one and refill it from the devices. The database now
has a number and the server runs the steps it has not had (server/app/upgrade.py).

There is no step before the first release: a database of a trial version is
refused and stays as it was. What will carry the first real upgrade is tried on
one made-up step (tests/schema_double.py, STEP); tests/test_s1_upgrade_mariadb.py
is the same on a real MariaDB.
"""

from __future__ import annotations

import asyncio
import copy

import pytest

pytest.importorskip("aiomysql")

import pymysql  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from server.app import database, upgrade  # noqa: E402
from tests.schema_double import STEP, THROWN_AWAY, TODAY, VERSION, Maria, next_sezam, read  # noqa: E402

INSTANCE = b"\x07" * 32


def _old() -> Maria:
    """The database of one account that sent something, as this program left it
    before the next one (``next_sezam``) comes to it."""
    maria = Maria(TODAY + THROWN_AWAY)
    maria.storage["server_instance"].append({"id": 1, "instance_id": INSTANCE, "schema_version": VERSION})
    maria.storage["commit_counter"].append({"id": 1, "next_seq": 3, "gc_floor_seq": 0, "log_seq": -1, "log_hash": ""})
    maria.storage["commit_log"].append({"last_seq": 2, "first_seq": 1, "token": "t" * 32})
    maria.storage["users"].append({"id": "U1", "username": "simon"})
    maria.storage["sync_state"].append({"user_id": "U1", "key_epoch": 0})
    maria.storage["vault_objects"] += [
        {"id": f"O{seq}", "owner_id": "U1", "commit_seq": seq, "is_deleted": 0} for seq in (1, 2)]
    return maria


@pytest.fixture
def the_next_one(monkeypatch):
    next_sezam(monkeypatch)


def _start(maria: Maria):
    db = maria.server()
    asyncio.run(db.create_schema())
    return db


def _refusal(maria: Maria):
    """The start refuses (a clear answer to the operator, not a crash)."""
    db = maria.server()
    with pytest.raises(HTTPException) as refused:
        asyncio.run(db.create_schema())
    assert refused.value.status_code == 503
    return refused.value


@pytest.fixture
def backups(monkeypatch):
    """The versions a backup was asked for, with the statements run before it."""
    made = []

    async def backup(_config, version):
        made.append(version)

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    return made


@pytest.mark.usefixtures("the_next_one")
def test_an_upgraded_database_has_the_tables_of_a_new_one_and_keeps_its_data():
    maria, new = _old(), Maria()
    kept = copy.deepcopy(dict(maria.storage))
    db = _start(maria)
    _start(new)
    # Exactly the tables of a new database; its data as it was, and its id
    # (the JWT key hangs on it: nobody is signed out).
    assert {(c["TABLE_NAME"], c["COLUMN_NAME"]) for c in maria.columns} == {
        (c["TABLE_NAME"], c["COLUMN_NAME"]) for c in new.columns}
    assert db.instance_id == INSTANCE
    for table in ("sync_state", "vault_objects", "commit_log"):
        assert maria.storage[table] == kept[table]
    assert maria.storage["users"] == [kept["users"][0] | {"later": 1}]
    assert maria.storage["commit_counter"] == [kept["commit_counter"][0] | {"later": -1, "later_hash": ""}]
    maria.sql.clear()
    _start(maria)
    assert maria.changes() == []


def test_a_database_of_a_newer_sezam_is_refused_and_not_touched():
    maria = Maria()
    _start(maria)
    maria.storage["server_instance"][0]["schema_version"] = 99
    maria.sql.clear()
    refused = _refusal(maria)
    assert "version 99" in refused.reason and "newer" in refused.way_out
    assert maria.changes() == []


def _of_a_trial(number: int | None) -> Maria:
    """What a server from before the first release left: with the number of the
    last build, with 0, or without the column. A restore was cut off in it."""
    maria = _old()
    if number is None:
        maria.columns = [c for c in maria.columns if c["COLUMN_NAME"] != "schema_version"]
        del maria.storage["server_instance"][0]["schema_version"]
    else:
        maria.storage["server_instance"][0]["schema_version"] = number
    maria.rename("thrown_away", "replaced__users")
    return maria


@pytest.mark.parametrize("number", [None, 0, 1])
def test_a_database_of_a_trial_version_gets_one_sentence_and_stays_as_it_was(number, backups):
    maria = _of_a_trial(number)
    before = copy.deepcopy((dict(maria.storage), maria.columns, maria.indexes))
    refused = _refusal(maria)
    assert "trial version" in refused.reason and "nothing was changed" in refused.reason
    assert "new, empty database" in refused.way_out
    assert (dict(maria.storage), maria.columns, maria.indexes) == before
    assert backups == [] and maria.changes() == []


@pytest.mark.usefixtures("the_next_one")
def test_the_backup_comes_before_the_first_step_and_only_for_an_upgrade(monkeypatch):
    before = []

    async def backup(_config, version):
        before.append((version, maria.changes()))

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    maria = _old()
    _start(maria)
    assert before == [(VERSION, [])] and maria.changes()
    _start(maria)  # up to date
    maria = Maria()
    _start(maria)  # new
    assert len(before) == 1


@pytest.mark.usefixtures("the_next_one")
def test_no_step_runs_without_a_good_backup(monkeypatch):
    async def backup(_config, _version):
        raise OSError("no space left on the backup volume")

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    maria = _old()
    refused = _refusal(maria)
    assert "no space left on the backup volume" in refused.reason
    assert "Nothing is lost" in refused.way_out
    assert maria.changes() == []


@pytest.mark.usefixtures("the_next_one")
def test_a_server_killed_anywhere_in_a_step_finishes_it_at_its_next_start(backups):
    whole = _old()
    _start(whole)
    statements = [" ".join(s.split()) for s in STEP] + ["UPDATE server_instance SET schema_version"]
    for statement in statements:
        maria = _old()
        maria.dies_before = statement
        assert "Lost connection" in _refusal(maria).reason
        assert maria.storage["server_instance"][0]["schema_version"] == VERSION, statement
        maria.dies_before = None
        _start(maria)
        assert maria.storage == whole.storage and maria.indexes == whole.indexes, statement
        assert sorted(map(str, maria.columns)) == sorted(map(str, whole.columns)), statement
    # Asked for again after each crash, for the same version (app/upgrade.py
    # tells s2 to keep the first one).
    assert backups == [VERSION] * (1 + 2 * len(statements))


def test_a_server_killed_anywhere_while_it_makes_a_new_database_finishes_it():
    """The last two rows, which say that it is finished, come together."""
    tables = sorted(database.SCHEMA_SHAPE)
    for statement in [f"CREATE TABLE IF NOT EXISTS {table} (" for table in tables] + [
            "INTO commit_counter", "INSERT INTO server_instance"]:
        maria = Maria()
        maria.dies_before = statement
        with pytest.raises(pymysql.err.OperationalError):
            _start(maria)
        asyncio.run(maria.connection.rollback())  # MariaDB does, once the connection is gone
        maria.dies_before = None
        db = _start(maria)
        assert maria.tables() == set(tables) and len(db.instance_id) == 32, statement
        assert maria.storage["server_instance"][0]["schema_version"] == upgrade.SCHEMA_VERSION
        assert [row["next_seq"] for row in maria.storage["commit_counter"]] == [1], statement


def test_the_next_sezam_finishes_a_new_database_this_one_was_killed_in(the_next_one):
    """The tables that are there get their step before all are compared."""
    maria = Maria(TODAY)
    maria.lose_table("team_log")
    db = _start(maria)
    assert maria.tables() == set(database.SCHEMA_SHAPE) and len(db.instance_id) == 32
    assert maria.storage["server_instance"][0]["schema_version"] == VERSION + 1


@pytest.mark.usefixtures("the_next_one")
def test_the_steps_run_in_order_and_only_the_missing_ones(monkeypatch, backups):
    maria = _old()
    _start(maria)
    monkeypatch.setattr(upgrade, "STEPS", (
        *upgrade.STEPS,
        ("ALTER TABLE users ADD COLUMN IF NOT EXISTS last INTEGER NOT NULL DEFAULT 5",),
        ("UPDATE users SET last = 0",)))
    monkeypatch.setattr(upgrade, "SCHEMA_VERSION", VERSION + 3)
    maria.sql.clear()
    _start(maria)
    assert backups == [VERSION, VERSION + 1]
    assert maria.changes() == [
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS last INTEGER NOT NULL DEFAULT 5",
        "UPDATE server_instance SET schema_version = %s WHERE id = 1",
        "UPDATE users SET last = 0",
        "UPDATE server_instance SET schema_version = %s WHERE id = 1"]
    assert maria.storage["server_instance"][0]["schema_version"] == VERSION + 3


@pytest.mark.usefixtures("the_next_one")
@pytest.mark.parametrize("table", ["users", "team_log", "commit_counter"])
def test_an_old_database_that_lost_a_table_is_refused_before_anything_changes(table, backups):
    maria = _old()
    maria.lose_table(table)
    refused = _refusal(maria)
    assert f"lacks table {table}" in refused.reason and "Restore the whole backup" in refused.way_out
    assert backups == [] and maria.changes() == []


@pytest.mark.parametrize("lost", ["row", "table"])
def test_a_database_that_lost_its_number_is_not_taken_for_a_new_one(lost):
    maria = _old()
    if lost == "row":
        maria.storage["server_instance"][:] = []
    else:
        maria.lose_table("server_instance")
    assert "server_instance has lost its row" in _refusal(maria).reason
    assert maria.changes() == []


def test_what_today_s_tables_have_and_a_step_adds_is_said_once_each():
    """SCHEMA_SQL and the steps: a table a step makes is the one of SCHEMA_SQL.
    Before the first upgrade there is no step."""
    today, _ = read(TODAY)
    made, _ = read(";".join(s for step in upgrade.STEPS for s in step))
    assert bool(made) == bool(upgrade.STEPS) and all(column in today for column in made)
