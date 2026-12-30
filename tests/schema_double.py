"""Enough of a MariaDB to start the real ``Database`` on without one.

``tests/test_server_spec.MockCursor`` keeps the rows; this adds what the start
of the server asks and does: the columns and indexes there are, CREATE, ALTER
and DROP TABLE (each commits by itself, as in MariaDB), a lost connection. And
what a backup and a restore ask and do (tests/test_s2_backup.py): connections of
their own (``aiomysql.connect`` with a ``Maria`` for the host), named locks, a
snapshot, KILL, the text of a table, rows as literals, RENAME TABLE. The same
statements run on a real MariaDB in tests/test_s1_upgrade_mariadb.py and
tests/test_s2_backup_mariadb.py.
"""

from __future__ import annotations

import asyncio
import copy
import json
import pathlib
import re
import tempfile
import time
from types import SimpleNamespace

import aiomysql
import pymysql

from server.app import database, upgrade
from tests.test_server_spec import MockConnection, MockCursor, _Storage

UCA = "utf8mb4_uca1400_ai_ci"
TODAY, VERSION = database.SCHEMA_SQL, upgrade.SCHEMA_VERSION

# The first upgrade after the release, as it might be. No step exists yet, and
# the engine that will run it (server/app/upgrade.py) must not wait for one to
# be tried: STEP has each kind of statement a step can have.
MADE_UP = """CREATE TABLE IF NOT EXISTS made_up (
    id              VARCHAR(26) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_made_up_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci"""
THROWN_AWAY = MADE_UP.replace("made_up", "thrown_away")
STEP = (
    MADE_UP,
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS later INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE commit_counter ADD COLUMN IF NOT EXISTS later BIGINT NOT NULL DEFAULT -1, "
    "ADD COLUMN IF NOT EXISTS later_hash VARCHAR(64) NOT NULL DEFAULT ''",
    "UPDATE users SET later = 1 WHERE later = 0",
    "DROP TABLE IF EXISTS thrown_away",
)


def next_sezam(monkeypatch) -> None:
    """From here on this program is the next one: it has STEP, and its tables."""
    sql = TODAY + MADE_UP + ";"
    for table, columns in {
        "users": ["later INTEGER NOT NULL DEFAULT 0"],
        "commit_counter": ["later BIGINT NOT NULL DEFAULT -1", "later_hash VARCHAR(64) NOT NULL DEFAULT ''"],
    }.items():
        start = sql.index(f"CREATE TABLE IF NOT EXISTS {table} (")
        end = sql.index("\n) ENGINE", start)
        sql = sql[:end] + "".join(f",\n    {column}" for column in columns) + sql[end:]
    monkeypatch.setattr(database, "SCHEMA_SQL", sql)
    monkeypatch.setattr(database, "SCHEMA_SHAPE", database._schema_shape(sql))
    monkeypatch.setattr(upgrade, "STEPS", (*upgrade.STEPS, STEP))
    monkeypatch.setattr(upgrade, "SCHEMA_VERSION", VERSION + 1)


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
        self.views: set[str] = set()
        self.sql: list[str] = []
        self.dies_before = None  # part of the statement MariaDB does not get to
        self.at = {}  # part of a statement -> what happens just before it, once
        self.locks: dict[str, _Connection] = {}
        self.connections: list[_Connection] = []
        self.connection = _Connection(self)
        self._directory = tempfile.TemporaryDirectory()
        self.backups = pathlib.Path(self._directory.name)
        self.config = SimpleNamespace(db_host=self, db_port=0, db_user="", db_password="", db_name="",
                                      backup_dir=str(self.backups))

    def tables(self) -> set[str]:
        return {column["TABLE_NAME"] for column in self.columns}

    def lose_table(self, table: str) -> None:
        self.columns = [c for c in self.columns if c["TABLE_NAME"] != table]
        self.indexes = [i for i in self.indexes if i[0] != table]
        self.storage.pop(table, None)

    async def connect_alone(self) -> _Connection:
        return _Connection(self)

    def reconnect(self) -> None:
        """MariaDB was restarted: the pool's next connection is a new one."""
        self.connection = _Connection(self)

    def server(self) -> database.Database:
        """A worker of the real server on this database."""
        db = database.Database(self.config)
        db._pool = _Pool(self)
        db._storage = self.storage
        return db

    def changes(self) -> list[str]:
        """The statements that may have changed something."""
        return [s for s in self.sql if re.match(r"\s*(CREATE|ALTER|DROP|INSERT|UPDATE|DELETE)\b", s)]

    def rename(self, old: str, new: str) -> None:
        self.columns = [c | {"TABLE_NAME": new} if c["TABLE_NAME"] == old else c for c in self.columns]
        self.indexes = [(new, i[1]) if i[0] == old else i for i in self.indexes]
        dict.__setitem__(self.storage, new, self.storage.pop(old))


def _connect(host=None, **rest):
    return host.connect_alone() if isinstance(host, Maria) else _real_connect(host=host, **rest)


_real_connect, aiomysql.connect = aiomysql.connect, _connect


def _value(literal: str):
    """One value of an INSERT, as MariaDB reads it."""
    if literal == "NULL":
        return None
    if not literal.endswith("'"):
        return int(literal)
    text = re.sub(r"\\(.)", lambda m: {"0": "\0", "n": "\n", "r": "\r", "Z": "\x1a"}.get(m[1], m[1]),
                  literal[literal.index("'") + 1:-1], flags=re.S)
    return text.encode("utf-8", "surrogateescape") if literal.startswith("_binary") else text


class _Pool:
    freesize, size, maxsize = 1, 2, 10

    def __init__(self, maria: Maria):
        self.maria = maria

    async def acquire(self):
        if self.maria.connection.closed:
            self.maria.reconnect()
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
        self.maria, self.closed, self.seen = maria, False, None
        maria.connections.append(self)

    def cursor(self, kind=None):
        return _Cursor(self.maria, self) if kind is None else _Unbuffered(self.maria, self)

    async def query(self, sql: bytes) -> None:
        await asyncio.sleep(0)  # somebody else's turn, as while MariaDB works
        await self.cursor().execute(sql.decode("utf-8", "surrogateescape"))

    async def rollback(self) -> None:
        self.seen = None
        await super().rollback()

    def close(self) -> None:
        self.closed = True
        for name in [name for name, conn in self.maria.locks.items() if conn is self]:
            del self.maria.locks[name]


class _Opening:
    """aiomysql: ``await conn.cursor()`` or ``async with conn.cursor()``."""

    def __await__(self):
        return self.__aenter__().__await__()


class _Cursor(_Opening, MockCursor):
    def __init__(self, maria: Maria, conn: _Connection):
        super().__init__(maria.storage if conn.seen is None else conn.seen)
        self.maria, self.conn = maria, conn

    async def execute(self, query, args=()):
        maria, sql = self.maria, " ".join(re.sub(r"(?m)^--.*$", "", query).split())
        for part in [part for part in maria.at if part in sql]:
            maria.at.pop(part)()
        if self.conn.closed or (maria.dies_before is not None and maria.dies_before in sql):
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")
        maria.sql.append(sql)
        self._results = []
        if "information_schema.COLUMNS" in sql:
            # Only the fields asked for, as MariaDB would answer them.
            fields = [f.strip() for f in re.search(r"SELECT (.*?) FROM", sql).group(1).split(",")]
            self._results = [tuple(c[f] for f in fields) for c in maria.columns]
        elif "information_schema.STATISTICS" in sql:
            self._results = list(maria.indexes)
        elif "SELECT GET_LOCK(" in sql:
            until = time.monotonic() + min(args[1] if len(args) > 1 else 0, 0.5)  # nobody waits a minute here
            while maria.locks.setdefault(args[0], self.conn) is not self.conn and time.monotonic() < until:
                await asyncio.sleep(0.01)
            self._results = [(int(maria.locks[args[0]] is self.conn),)]
            if not self._results[0][0]:
                await asyncio.sleep(0)  # waited for, in vain
        elif "RELEASE_LOCK(" in sql:
            self._results = [(maria.locks.pop(args[0]) is self.conn,)]
        elif "IS_USED_LOCK(" in sql:  # ... <> CONNECTION_ID()
            holder = maria.locks.get(args[0])
            self._results = [(None if holder is None else int(holder is not self.conn),)]
        elif "information_schema.PROCESSLIST" in sql:
            self._results = [(n,) for n, c in enumerate(maria.connections) if not c.closed and c is not self.conn]
        elif "information_schema.TABLES" in sql:
            self._results = [(sum(len(repr(rows)) for rows in maria.storage.values()),)]
        elif sql.startswith("KILL "):
            maria.connections[int(sql[5:])].close()
        elif sql.startswith("START TRANSACTION WITH CONSISTENT SNAPSHOT"):
            self._storage = self.conn.seen = copy.deepcopy(maria.storage)
        elif sql.startswith(("SET SESSION ", "SET NAMES ", "SET FOREIGN_KEY_CHECKS ")):
            pass
        elif sql.startswith("SHOW FULL TABLES"):
            views = [] if "Table_type = 'BASE TABLE'" in sql else [(view, "VIEW") for view in maria.views]
            self._results = [(table, "BASE TABLE") for table in sorted(maria.tables())] + views
        elif sql.startswith("SHOW CREATE TABLE"):
            table = sql.split("`")[1]
            shape = [c for c in maria.columns if c["TABLE_NAME"] == table], [i for i in maria.indexes if i[0] == table]
            self._results = [(table, f"CREATE TABLE `{table}` (\n  {json.dumps(shape)}\n)")]
            if table in maria.views:
                self._results = [(table, f"CREATE VIEW `{table}` AS select 1")]
        elif sql.startswith("CREATE TABLE `"):  # what SHOW CREATE TABLE said
            table = sql.split("`")[1]
            columns, indexes = json.loads(sql[sql.index("(") + 1:sql.rindex(")")])
            maria.columns += [c | {"TABLE_NAME": table} for c in columns]
            maria.indexes += [(table, name) for _, name in indexes]
            maria.storage[table] = []
        elif sql.startswith("SELECT * FROM `"):
            table = sql.split("`")[1]
            names = [c["COLUMN_NAME"] for c in maria.columns if c["TABLE_NAME"] == table]
            self._results = [tuple(row.get(name) for name in names) for row in self._storage[table]]
        elif sql.startswith("SELECT id, username FROM restoring__users"):
            self._results = [(u["id"], u["username"]) for u in self._storage["restoring__users"]
                             if u["encrypted_keypair"] is not None or "encrypted_keypair IS NOT NULL" not in sql]
        elif sql.startswith("INSERT INTO `"):
            table = sql.split("`")[1]
            names = [c["COLUMN_NAME"] for c in maria.columns if c["TABLE_NAME"] == table]
            literals = re.findall(r"(?:_binary)?'(?:[^'\\]|\\.)*'|NULL|-?\d+", query[query.index("VALUES") + 6:], re.S)
            values = [_value(literal) for literal in literals]
            maria.storage[table] += [
                dict(zip(names, values[n:n + len(names)])) for n in range(0, len(values), len(names))]
        elif sql.startswith("RENAME TABLE "):
            for old, new in re.findall(r"`(\w+)` TO `(\w+)`", sql):
                maria.rename(old, new)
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
            for table in re.findall(r"\w+", sql[len("DROP TABLE IF EXISTS"):]):
                maria.lose_table(table)
        else:
            for table in re.findall(r"(?:\bFROM|\bINTO|^UPDATE) (\w+)", sql):
                self._there(table)
            await super().execute(query, args)

    def _there(self, table: str) -> None:
        if table not in self.maria.tables():
            raise pymysql.err.ProgrammingError(1146, f"Table 'sezam.{table}' doesn't exist")


class _Unbuffered(_Cursor):
    """aiomysql.SSCursor: the rows come over the connection one by one."""

    async def fetchone(self):
        for part in [part for part in self.maria.at if part == "the next row"]:
            self.maria.at.pop(part)()
        if self.conn.closed:
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")
        return await super().fetchone()

    async def close(self) -> None:
        if self.conn.closed:
            raise AttributeError("'NoneType' object has no attribute 'readexactly'")  # what it really does

    async def __aexit__(self, *_):
        await self.close()
