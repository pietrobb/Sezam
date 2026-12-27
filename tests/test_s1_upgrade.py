"""Rule R1: an upgrade never asks for an empty database again.

The server of 16893f6 refused every database an older one had made and told the
operator to start an empty one and refill it from the devices. The database now
has a number and the server runs the steps it has not had (server/app/upgrade.py).

The double of tests/schema_double.py starts from the tables the older servers
really made; tests/test_s1_upgrade_mariadb.py is the same on a real MariaDB.
"""

from __future__ import annotations

import asyncio
import copy

import pytest

pytest.importorskip("aiomysql")

from fastapi import HTTPException  # noqa: E402

from tests.schema_double import OLD_SQL, OLDER, Maria, read  # noqa: E402

INSTANCE = b"\x07" * 32


def _old(rev: str) -> Maria:
    """The database of one account that sent something, as ``rev`` left it."""
    maria = Maria(OLD_SQL)
    for table in OLDER[rev]:
        maria.lose_table(table)
    maria.storage["server_instance"].append({"id": 1, "instance_id": INSTANCE})
    maria.storage["commit_counter"].append({"id": 1, "next_seq": 3, "gc_floor_seq": 0})
    maria.storage["commit_log"].append({"last_seq": 2, "first_seq": 1, "token": "t" * 32})
    maria.storage["users"].append({"id": "U1", "username": "simon"})
    maria.storage["sync_state"].append({"user_id": "U1", "last_push_seq": 2, "last_pull_seq": 0, "key_epoch": 0})
    maria.storage["vault_objects"] += [
        {"id": f"O{seq}", "owner_id": "U1", "commit_seq": seq, "is_deleted": 0} for seq in (1, 2)]
    return maria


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
    from server.app import upgrade
    made = []

    async def backup(_config, version):
        made.append(version)

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    return made


@pytest.mark.parametrize("rev", sorted(OLDER))
def test_the_database_of_every_public_sezam_is_upgraded_and_keeps_its_data(rev):
    maria, new = _old(rev), Maria()
    kept = copy.deepcopy(dict(maria.storage))
    db = _start(maria)
    _start(new)
    # Exactly the tables of a new database; its data as it was, and its id
    # (the JWT key hangs on it: nobody is signed out).
    assert {(c["TABLE_NAME"], c["COLUMN_NAME"]) for c in maria.columns} == {
        (c["TABLE_NAME"], c["COLUMN_NAME"]) for c in new.columns}
    assert db.instance_id == INSTANCE
    for table in ("users", "sync_state", "vault_objects", "commit_log"):
        assert maria.storage[table] == kept[table]
    assert maria.storage["commit_counter"][0].items() >= kept["commit_counter"][0].items()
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


def test_the_backup_comes_before_the_first_step_and_only_for_an_upgrade(monkeypatch):
    from server.app import upgrade
    before = []

    async def backup(_config, version):
        before.append((version, maria.changes()))

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    maria = _old("06c2adf")
    _start(maria)
    assert before == [(0, [])] and maria.changes()
    _start(maria)  # up to date
    maria = Maria()
    _start(maria)  # new
    assert len(before) == 1


def test_no_step_runs_without_a_good_backup(monkeypatch):
    from server.app import upgrade

    async def backup(_config, _version):
        raise OSError("no space left on the backup volume")

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    maria = _old("6692bf3")
    refused = _refusal(maria)
    assert "no space left on the backup volume" in refused.reason
    assert "Nothing is lost" in refused.way_out
    assert maria.changes() == []


def test_a_server_killed_anywhere_in_a_step_finishes_it_at_its_next_start(backups):
    from server.app import upgrade
    whole = _old("6692bf3")
    _start(whole)
    statements = [" ".join(s.split()) for s in upgrade.STEPS[0]] + ["UPDATE server_instance SET schema_version"]
    for statement in statements:
        maria = _old("6692bf3")
        maria.dies_before = statement
        assert "Lost connection" in _refusal(maria).reason
        assert not maria.storage["server_instance"][0].get("schema_version"), statement
        maria.dies_before = None
        _start(maria)
        assert maria.storage == whole.storage and maria.indexes == whole.indexes, statement
        assert sorted(map(str, maria.columns)) == sorted(map(str, whole.columns)), statement
    # Asked for again after each crash, for the same version (app/upgrade.py
    # tells s2 to keep the first one).
    assert backups == [0] * (1 + 2 * len(statements))


def test_the_steps_run_in_order_and_only_the_missing_ones(monkeypatch, backups):
    from server.app import upgrade
    maria = Maria()
    _start(maria)
    first = len(upgrade.STEPS)
    monkeypatch.setattr(upgrade, "STEPS", (
        *upgrade.STEPS,
        ("ALTER TABLE users ADD COLUMN IF NOT EXISTS later INTEGER NOT NULL DEFAULT 5",),
        ("UPDATE users SET later = 0",)))
    monkeypatch.setattr(upgrade, "SCHEMA_VERSION", first + 2)
    maria.sql.clear()
    _start(maria)
    assert backups == [first]
    assert maria.changes() == [
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS later INTEGER NOT NULL DEFAULT 5",
        "UPDATE server_instance SET schema_version = %s WHERE id = 1",
        "UPDATE users SET later = 0",
        "UPDATE server_instance SET schema_version = %s WHERE id = 1"]
    assert maria.storage["server_instance"][0]["schema_version"] == first + 2


@pytest.mark.parametrize("table", ["users", "team_log", "commit_counter"])
def test_an_old_database_that_lost_a_table_is_refused_before_anything_changes(table, backups):
    maria = _old("6692bf3")
    maria.lose_table(table)
    refused = _refusal(maria)
    assert f"lacks table {table}" in refused.reason and "restore the backup" in refused.way_out
    assert backups == [] and maria.changes() == []


@pytest.mark.parametrize("lost", ["row", "table"])
def test_a_database_that_lost_its_number_is_not_taken_for_a_new_one(lost):
    maria = _old("9a7b17a")
    _start(maria)
    maria.sql.clear()
    if lost == "row":
        maria.storage["server_instance"][:] = []
    else:
        maria.lose_table("server_instance")
    assert "server_instance has lost its row" in _refusal(maria).reason
    assert maria.changes() == []


def test_a_creation_an_older_server_did_not_finish_is_finished():
    """It wrote the row of commit_counter before the last tables."""
    maria = Maria(OLD_SQL)
    for table in ("server_instance", "team_log"):
        maria.lose_table(table)
    maria.storage["commit_counter"].append({"id": 1, "next_seq": 1, "gc_floor_seq": 0})
    _start(maria)
    assert maria.storage["commit_counter"][0]["log_seq"] == -1
    assert maria.storage["server_instance"][0]["schema_version"] == 1


def test_what_today_s_tables_have_and_a_step_adds_is_said_once_each():
    """SCHEMA_SQL and the steps: a table a step makes is the one of SCHEMA_SQL."""
    from server.app import upgrade
    from server.app.database import SCHEMA_SQL
    today, _ = read(SCHEMA_SQL)
    made, _ = read(";".join(s for step in upgrade.STEPS for s in step))
    assert made and all(column in today for column in made)
