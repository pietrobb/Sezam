"""Review 12 of d70aba5, part 3 (legacy): "~30 migrácií ALTER TABLE".

create_schema carried ~30 ALTER TABLE migrations, two backfills and a second
schema in the collation an older version had used, each run on every start of
every worker. Without backward compatibility there is one schema: a new
database gets it, an existing one must already have it. One an older version
created is refused at startup with what it lacks, and nothing is altered;
before, it was patched column by column and the server ran on it.

A fake MariaDB answers information_schema here; the real one is
tests/test_review2_server_mariadb.py (SEZAM_TEST_MARIADB).
"""

from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

pytest.importorskip("aiomysql")

from server.app import database  # noqa: E402
from server.app.database import Database  # noqa: E402

UCA = "utf8mb4_uca1400_ai_ci"


def _current() -> tuple[list[dict], list[tuple]]:
    """information_schema rows of a database with today's schema, read off
    SCHEMA_SQL by hand (not by the code under test)."""
    columns, indexes = [], []
    for statement in database.SCHEMA_SQL.split(";"):
        found = re.search(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*)\)", statement, re.S)
        if not found:
            continue
        table, primary = found.group(1), set()
        for line in found.group(2).splitlines():
            line = line.strip().rstrip(",")
            words = line.split()
            if not words or words[0].startswith(("FOREIGN", "CHECK")):
                continue
            if words[0] == "PRIMARY":
                primary |= set(re.findall(r"\w+", line.split("(", 1)[1]))
            elif words[0] == "INDEX":
                indexes.append((table, words[1]))
            elif words[0] == "UNIQUE":
                indexes.append((table, words[2]))
            else:
                kind = words[1].split("(")[0].rstrip(",").lower().replace("integer", "int")
                size = re.search(r"\((\d+)\)", words[1])
                columns.append({
                    "TABLE_NAME": table, "COLUMN_NAME": words[0],
                    "COLLATION_NAME": UCA if table != "team_log" and "CHAR" in words[1] else None,
                    "DATA_TYPE": kind,
                    "CHARACTER_MAXIMUM_LENGTH": int(size.group(1)) if size else None,
                    "IS_NULLABLE": "NO" if "NOT NULL" in line or "PRIMARY KEY" in line else "YES",
                })
        for row in columns:
            if row["TABLE_NAME"] == table and row["COLUMN_NAME"] in primary:
                row["IS_NULLABLE"] = "NO"
    return columns, indexes


def _changed(columns, table, column, **fields) -> list[dict]:
    return [{**c, **fields} if (c["TABLE_NAME"], c["COLUMN_NAME"]) == (table, column) else c for c in columns]


class _Cursor:
    def __init__(self, columns, indexes):
        self.columns, self.indexes, self.result, self.sql = columns, indexes, [], []

    async def execute(self, sql, args=()):
        self.sql.append(sql)
        if "information_schema.COLUMNS" in sql:
            # Only the fields asked for, as MariaDB would answer them.
            fields = [f.strip() for f in re.search(r"SELECT (.*?) FROM", sql, re.S).group(1).split(",")]
            self.result = [tuple(c[f] for f in fields) for c in self.columns]
        elif "information_schema.STATISTICS" in sql:
            self.result = list(self.indexes)
        elif sql.startswith("SELECT GET_LOCK"):
            self.result = [(1,)]
        elif sql.startswith("SHOW COLLATION"):
            self.result = [(UCA,)]
        elif sql.startswith("SELECT instance_id"):
            self.result = [(b"\x01" * 32,)]
        else:
            self.result = []

    async def fetchone(self):
        return self.result[0] if self.result else None

    async def fetchall(self):
        return self.result

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _db(cursor) -> Database:
    db = Database(SimpleNamespace())

    class _Conn:
        def cursor(self):
            return cursor

        async def commit(self):
            pass

    @asynccontextmanager
    async def acquire():
        yield _Conn()

    db.acquire = acquire
    return db


def _altered(cursor) -> list[str]:
    return [s for s in cursor.sql if re.match(r"\s*(ALTER|UPDATE|DELETE)\b", s)]


def test_a_new_database_gets_the_schema_and_no_migration():
    cursor = _Cursor([], [])
    asyncio.run(_db(cursor).create_schema())
    assert sum("CREATE TABLE IF NOT EXISTS" in s for s in cursor.sql) == database.SCHEMA_SQL.count("CREATE TABLE")
    assert _altered(cursor) == []


def test_a_database_with_today_s_schema_starts_unaltered():
    cursor = _Cursor(*_current())
    asyncio.run(_db(cursor).create_schema())
    assert _altered(cursor) == []


@pytest.mark.parametrize("lacks, named", [
    (("users", "token_epoch"), "users.token_epoch"),
    (("org_recovery_blobs", "log_seq"), "org_recovery_blobs.log_seq"),
    (("user_key_archives", "retired_seq"), "user_key_archives.retired_seq"),
    (("commit_counter", "gc_clock_wall_ms"), "commit_counter.gc_clock_wall_ms"),
])
def test_a_database_an_older_version_created_is_refused_unaltered(lacks, named):
    columns, indexes = _current()
    cursor = _Cursor([c for c in columns if (c["TABLE_NAME"], c["COLUMN_NAME"]) != lacks], indexes)
    with pytest.raises(RuntimeError, match=re.escape(named)):
        asyncio.run(_db(cursor).create_schema())
    assert _altered(cursor) == []
    assert not any("CREATE TABLE" in s for s in cursor.sql)


def test_a_missing_index_or_an_older_collation_is_refused():
    columns, indexes = _current()
    cursor = _Cursor(columns, [i for i in indexes if i != ("key_vouchers", "uq_kv_list")])
    with pytest.raises(RuntimeError, match="key_vouchers.uq_kv_list"):
        asyncio.run(_db(cursor).create_schema())
    assert _altered(cursor) == []

    general = [{**c, "COLLATION_NAME": "utf8mb4_general_ci" if c["COLLATION_NAME"] else None} for c in columns]
    cursor = _Cursor(general, indexes)
    with pytest.raises(RuntimeError, match="utf8mb4_general_ci"):
        asyncio.run(_db(cursor).create_schema())
    assert not any("CREATE TABLE" in s for s in cursor.sql)


@pytest.mark.parametrize("table, column, fields, named", [
    # d70aba5 widened it by MODIFY COLUMN: every name is there, the type is not.
    ("server_audit", "commit_seq_range", {"DATA_TYPE": "varchar", "CHARACTER_MAXIMUM_LENGTH": 100},
     "server_audit.commit_seq_range as text, not varchar(100)"),
    ("users", "username", {"CHARACTER_MAXIMUM_LENGTH": 64}, "users.username as varchar("),
    ("users", "token_epoch", {"IS_NULLABLE": "YES"}, "users.token_epoch as "),
])
def test_a_column_of_another_type_length_or_nullability_is_refused(table, column, fields, named):
    """Capability review 858: the check compared names only."""
    columns, indexes = _current()
    assert any((c["TABLE_NAME"], c["COLUMN_NAME"]) == (table, column) for c in columns)
    cursor = _Cursor(_changed(columns, table, column, **fields), indexes)
    with pytest.raises(RuntimeError, match=re.escape(named)):
        asyncio.run(_db(cursor).create_schema())
    assert _altered(cursor) == []
    assert not any("CREATE TABLE" in s for s in cursor.sql)


def test_no_migration_code_is_left():
    source = open(database.__file__, encoding="utf-8").read()
    for gone in ("ALTER TABLE", "MIGRATIONS_SQL", "BACKFILL_", "schema_sql_for"):
        assert gone not in source
