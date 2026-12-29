"""Review 12 of d70aba5, part 3 (legacy): one schema, exactly.

A new database gets it. One that lacks part of it is refused at startup with
what it lacks and is not patched column by column. How an older database gets
there is tests/test_s1_upgrade.py; a real MariaDB answers in
tests/test_review2_server_mariadb.py (SEZAM_TEST_MARIADB).
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("aiomysql")

from fastapi import HTTPException  # noqa: E402

from server.app import database  # noqa: E402
from tests.schema_double import Maria, read  # noqa: E402


def _today() -> Maria:
    """A finished database with today's schema."""
    maria = Maria()
    asyncio.run(maria.server().create_schema())
    maria.sql.clear()
    return maria


def _not_finished(maria: Maria) -> None:
    """Its last two rows were not written yet: they come together."""
    for table in ("commit_counter", "server_instance"):
        maria.storage[table][:] = []


def _refused(maria: Maria, named: str) -> None:
    db = maria.server()
    with pytest.raises(HTTPException) as refused:
        asyncio.run(db.create_schema())
    assert named in refused.value.reason
    assert [s for s in maria.changes() if not s.startswith("INSERT")] == []


def test_a_new_database_gets_the_schema():
    maria = _today()
    columns, indexes = read(database.SCHEMA_SQL)
    assert sorted(maria.indexes) == sorted(indexes)
    assert sorted(map(str, maria.columns)) == sorted(map(str, columns))


def test_a_database_with_today_s_schema_starts_unaltered():
    maria = _today()
    asyncio.run(maria.server().create_schema())
    assert maria.changes() == []


@pytest.mark.parametrize("table, column", [
    ("users", "token_epoch"), ("org_recovery_blobs", "log_seq"), ("user_key_archives", "retired_seq"),
    ("commit_counter", "gc_clock_wall_ms"),
])
def test_a_database_that_lacks_a_column_is_refused_unaltered(table, column):
    maria = _today()
    maria.columns = [c for c in maria.columns if (c["TABLE_NAME"], c["COLUMN_NAME"]) != (table, column)]
    _refused(maria, f"{table}.{column}")


def test_a_missing_index_or_an_older_collation_is_refused():
    maria = _today()
    maria.indexes.remove(("key_vouchers", "uq_kv_list"))
    _refused(maria, "key_vouchers.uq_kv_list")

    maria = _today()
    for column in maria.columns:
        column["COLLATION_NAME"] = column["COLLATION_NAME"] and "utf8mb4_general_ci"
    _refused(maria, "utf8mb4_general_ci")


@pytest.mark.parametrize("table, column, fields, named", [
    # Every name is there, the type is not.
    ("users", "recovery_trusted_nets", {"DATA_TYPE": "varchar", "CHARACTER_MAXIMUM_LENGTH": 100},
     "users.recovery_trusted_nets as text, not varchar(100)"),
    ("users", "username", {"CHARACTER_MAXIMUM_LENGTH": 64}, "users.username as varchar("),
    ("users", "token_epoch", {"IS_NULLABLE": "YES"}, "users.token_epoch as "),
    ("vault_objects", "client_signature", {"IS_NULLABLE": "YES"}, "vault_objects.client_signature as "),
])
def test_a_column_of_another_type_length_or_nullability_is_refused(table, column, fields, named):
    """Capability review 858: the check compared names only."""
    maria = _today()
    next(c for c in maria.columns if (c["TABLE_NAME"], c["COLUMN_NAME"]) == (table, column)).update(fields)
    _refused(maria, named)


@pytest.mark.parametrize("tables", [("server_instance", "team_log"), ("team_log",)],
                         ids=["before the marker's table", "before its row"])
def test_a_schema_a_stopped_server_left_unfinished_is_completed(tables):
    """Review 13 of 06c2adf, recommendation 3: the server killed during the
    first schema creation was then refused for good as an older version's
    database; the operator had to drop it."""
    maria = _today()
    _not_finished(maria)
    for table in tables:
        maria.lose_table(table)
    db = maria.server()
    asyncio.run(db.create_schema())
    assert maria.tables() == set(database.SCHEMA_SHAPE)
    assert len(db.instance_id) == 32


def test_a_finished_database_lacking_a_whole_table_is_still_refused():
    """The marker is there: a table missing now was lost."""
    maria = _today()
    maria.lose_table("team_log")
    _refused(maria, "table team_log")
    assert "team_log" not in maria.tables()


@pytest.mark.parametrize("table, column", [("users", "token_epoch"), ("server_instance", "schema_version")])
def test_an_unfinished_schema_with_a_changed_column_is_refused(table, column):
    """Without the marker a missing table is made; a column of another shape
    was not made by this version and is not patched. Such a database holds
    nothing, so it is not told to have lost data, and it stays unfinished."""
    maria = _today()
    _not_finished(maria)
    maria.lose_table("team_log")
    maria.columns = [c for c in maria.columns if (c["TABLE_NAME"], c["COLUMN_NAME"]) != (table, column)]
    db = maria.server()
    with pytest.raises(HTTPException) as refused:
        asyncio.run(db.create_schema())
    assert "never finished it; it holds nothing" in refused.value.reason
    assert "new, empty database" in refused.value.way_out
    assert not maria.storage["commit_counter"] and not maria.storage["server_instance"]
