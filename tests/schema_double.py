"""Enough of a MariaDB to start the real ``Database`` on without one.

``tests/test_server_spec.MockCursor`` keeps the rows; this adds what the start
of the server asks and does: the columns and indexes there are, CREATE, ALTER
and DROP TABLE (each commits by itself, as in MariaDB), a lost connection. The
same statements run on a real MariaDB in tests/test_s1_upgrade_mariadb.py.
"""

from __future__ import annotations

import pathlib
import re
from types import SimpleNamespace

import pymysql

from server.app import database
from tests.test_server_spec import MockConnection, MockCursor, _Storage

UCA = "utf8mb4_uca1400_ai_ci"
OLD_SQL = (pathlib.Path(__file__).parent / "fixtures" / "schema_9a7b17a.sql").read_text(encoding="utf-8")
# What the older public servers did not have yet, by the commit that made the database.
OLDER = {
    "6692bf3": {"vault_team_log_copy", "ai_anchors", "key_vouchers"},
    "06c2adf": {"vault_team_log_copy"},
    "9a7b17a": set(),
}


def read(sql: str) -> tuple[list[dict], list[tuple]]:
    """information_schema rows of the tables in ``sql`` (SCHEMA_SQL, or what
    SHOW CREATE TABLE says), read by hand and not by the code under test."""
    columns, indexes = [], []
    for statement in sql.replace("`", "").split(";"):
        found = re.search(r"CREATE TABLE (?:IF NOT EXISTS )?(\w+) \((.*)\)(.*)", statement, re.S)
        if not found:
            continue
        table, primary = found.group(1), set()
        ascii_text = "ascii" in found.group(3)
        for line in found.group(2).splitlines():
            line = line.strip().rstrip(",")
            words = line.split()
            if not words or words[0].startswith(("FOREIGN", "CHECK", "CONSTRAINT", "--")):
                continue
            if words[0] == "PRIMARY":
                primary |= set(re.findall(r"\w+", line.split("(", 1)[1]))
            elif words[0] in ("INDEX", "KEY"):
                indexes.append((table, words[1]))
            elif words[0] == "UNIQUE":
                indexes.append((table, words[2]))
            else:
                columns.append(_column(table, line, ascii_text))
        for row in columns:
            if row["TABLE_NAME"] == table and row["COLUMN_NAME"] in primary:
                row["IS_NULLABLE"] = "NO"
    return columns, indexes


def _column(table: str, line: str, ascii_text: bool = False) -> dict:
    name, declared = line.split()[:2]
    kind = declared.split("(")[0].rstrip(",").lower().replace("integer", "int")
    size = re.search(r"\((\d+)\)", declared)
    text = "char" in kind or "text" in kind
    return {
        "TABLE_NAME": table, "COLUMN_NAME": name,
        "COLLATION_NAME": UCA if text and not ascii_text else None,
        "DATA_TYPE": kind,
        "CHARACTER_MAXIMUM_LENGTH": int(size.group(1)) if size and "int" not in kind else None,
        "IS_NULLABLE": "NO" if "NOT NULL" in line or "PRIMARY KEY" in line else "YES",
    }


class Maria:
    """The database itself. ``storage``: rows of a MockDatabase to stand on."""

    def __init__(self, sql: str = "", storage=None):
        self.columns, self.indexes = read(sql)
        self.storage = storage if storage is not None else _Storage()
        for table in {column["TABLE_NAME"] for column in self.columns}:
            self.storage.setdefault(table, [])
        self.sql: list[str] = []
        self.dies_before = None  # part of the statement MariaDB does not get to
        self.connection = _Connection(self)

    def tables(self) -> set[str]:
        return {column["TABLE_NAME"] for column in self.columns}

    def lose_table(self, table: str) -> None:
        self.columns = [c for c in self.columns if c["TABLE_NAME"] != table]
        self.indexes = [i for i in self.indexes if i[0] != table]
        self.storage.pop(table, None)

    def reconnect(self) -> None:
        """MariaDB was restarted: the pool's next connection is a new one."""
        self.connection = _Connection(self)

    def server(self) -> database.Database:
        """A worker of the real server on this database."""
        db = database.Database(SimpleNamespace())
        db._pool = _Pool(self)
        db._storage = self.storage
        return db

    def changes(self) -> list[str]:
        """The statements that may have changed something."""
        return [s for s in self.sql if re.match(r"\s*(CREATE|ALTER|DROP|INSERT|UPDATE|DELETE)\b", s)]


class _Pool:
    freesize, size, maxsize = 1, 2, 10

    def __init__(self, maria: Maria):
        self.maria = maria

    async def acquire(self):
        return self.maria.connection

    def release(self, conn) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


class _Connection(MockConnection):
    def __init__(self, maria: Maria):
        super().__init__(maria.storage)
        self.maria = maria

    def cursor(self):
        return _Cursor(self.maria)


class _Cursor(MockCursor):
    def __init__(self, maria: Maria):
        super().__init__(maria.storage)
        self.maria = maria

    async def execute(self, query, args=()):
        maria, sql = self.maria, " ".join(re.sub(r"(?m)^--.*$", "", query).split())
        if maria.dies_before is not None and maria.dies_before in sql:
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")
        maria.sql.append(sql)
        self._results = []
        if "information_schema.COLUMNS" in sql:
            # Only the fields asked for, as MariaDB would answer them.
            fields = [f.strip() for f in re.search(r"SELECT (.*?) FROM", sql).group(1).split(",")]
            self._results = [tuple(c[f] for f in fields) for c in maria.columns]
        elif "information_schema.STATISTICS" in sql:
            self._results = list(maria.indexes)
        elif "_LOCK(" in sql:
            self._results = [(1,)]
        elif sql.startswith("SHOW COLLATION"):
            self._results = [(UCA,)]
        elif sql.startswith("CREATE TABLE"):
            table = re.search(r"IF NOT EXISTS (\w+)", sql).group(1)
            if table not in maria.tables():
                columns, indexes = read(query)
                maria.columns += columns
                maria.indexes += indexes
                maria.storage.setdefault(table, [])
        elif sql.startswith("ALTER TABLE"):
            table = sql.split()[2]
            self._there(table)
            for added in re.findall(r"ADD COLUMN IF NOT EXISTS ([^,]+)", sql):
                column = _column(table, added)
                if not any(c["COLUMN_NAME"] == column["COLUMN_NAME"] for c in maria.columns
                           if c["TABLE_NAME"] == table):
                    maria.columns.append(column)
                    default = added.split("DEFAULT ")[1]
                    for row in maria.storage[table]:
                        row[column["COLUMN_NAME"]] = default.strip("'") if "'" in default else int(default)
        elif sql.startswith("DROP TABLE IF EXISTS"):
            maria.lose_table(sql.split()[4])
        else:
            for table in re.findall(r"(?:\bFROM|\bINTO|^UPDATE) (\w+)", sql):
                self._there(table)
            await super().execute(query, args)

    def _there(self, table: str) -> None:
        if table not in self.maria.tables():
            raise pymysql.err.ProgrammingError(1146, f"Table 'sezam.{table}' doesn't exist")
