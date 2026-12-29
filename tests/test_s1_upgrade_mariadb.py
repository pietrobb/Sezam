"""Rule R1 on a real MariaDB: a made-up upgrade (tests/schema_double.py, STEP), a
server killed in the middle of it or of its first start, workers starting at
once, a database of a trial version, and a server whose MariaDB comes back with
less in it.

Skipped without SEZAM_TEST_MARIADB (see tests/test_review2_server_mariadb.py).
"""

from __future__ import annotations

import asyncio
import tempfile
from types import SimpleNamespace

import pytest
import pytest_asyncio

pytest.importorskip("aiomysql")

import aiomysql  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from server.app import team_log, upgrade  # noqa: E402
from server.app.database import Database  # noqa: E402
from tests.schema_double import STEP, THROWN_AWAY, TODAY, VERSION, next_sezam  # noqa: E402
from tests.test_review2_server_mariadb import _DSN, _parse_dsn, _push, _signed, mariadb  # noqa: E402,F401
from tests.test_review9_server_mariadb import _append, _founded, _scalar  # noqa: E402

INSTANCE = b"\x07" * 32
BACKUPS = tempfile.TemporaryDirectory()  # an upgrade makes one before its first step


async def _run(name: str, *statements: str) -> None:
    """By hand, past the server (and past the foreign keys, as a dump is poured)."""
    params = _parse_dsn(_DSN)
    conn = await aiomysql.connect(host=params["host"], port=params["port"], user=params["user"],
                                  password=params["password"], db=name, autocommit=True)
    async with conn.cursor() as cur:
        for statement in ("SET FOREIGN_KEY_CHECKS = 0", *statements):
            await cur.execute(statement)
    conn.close()


async def _worker(name: str) -> Database:
    params = _parse_dsn(_DSN)
    db = Database(SimpleNamespace(db_host=params["host"], db_port=params["port"], db_user=params["user"],
                                  db_password=params["password"], db_name=name, backup_dir=BACKUPS.name))
    await db.connect()
    return db


async def everything(db) -> dict:
    """The text of every table and every row of it, past the look whether it is whole."""
    found = {}
    async with db._connection() as conn, conn.cursor() as cur:
        await cur.execute("SHOW TABLES")
        for (table,) in await cur.fetchall():
            await cur.execute(f"SHOW CREATE TABLE `{table}`")
            created = (await cur.fetchone())[1]
            await cur.execute(f"SELECT * FROM `{table}`")
            found[table] = (created, sorted(await cur.fetchall(), key=repr))
    return found


async def _shape(db) -> dict[str, str]:
    """SHOW CREATE TABLE of every table, word for word."""
    return {table: text for table, (text, _) in (await everything(db)).items()}


@pytest.fixture
def name(mariadb):  # noqa: F811
    """The database of the ``mariadb`` fixture, which is a new one."""
    return mariadb._config.db_name


async def _empty(name: str) -> None:
    await _run(name, f"DROP DATABASE `{name}`", f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4")


async def _before_the_step(name: str) -> None:
    """The database becomes one this program left, with an account and its items."""
    await _empty(name)
    await _run(
        name, *(s.strip() for s in (TODAY + THROWN_AWAY).split(";") if s.strip()),
        f"INSERT INTO server_instance (id, instance_id, schema_version) VALUES (1, 0x{INSTANCE.hex()}, {VERSION})",
        "INSERT INTO commit_counter (id, next_seq) VALUES (1, 3)",
        "INSERT INTO commit_log (last_seq, first_seq, token) VALUES (2, 1, REPEAT('t', 32))",
        "INSERT INTO users (id, username, signing_pk, encryption_pk, key_fingerprint, status, is_admin, created_at) "
        "VALUES ('U1', 'simon', 'k', 'k', 'f', 'active', 1, 1)",
        "INSERT INTO sync_state (user_id) VALUES ('U1')",
        *(f"INSERT INTO vault_objects (id, object_type, owner_id, payload, payload_hash, client_signature, "
          f"signature_user_id, commit_seq, modified_at) VALUES ('O{n}', 'entry', 'U1', 'p', 'h', 's', 'U1', {n}, 1)"
          for n in (1, 2)))


async def _started(name: str):
    db = await _worker(name)
    await db.create_schema()
    return db


@pytest_asyncio.fixture
async def new(mariadb, name, monkeypatch):  # noqa: F811
    """This program is the next one from here on; the tables of a new database of it."""
    next_sezam(monkeypatch)
    await _empty(name)
    db = await _started(name)
    shape = await _shape(db)
    await db.close()
    return shape


@pytest.mark.asyncio
async def test_an_upgraded_database_is_word_for_word_a_new_one(name, new):
    await _before_the_step(name)
    db = await _started(name)
    try:
        assert await _shape(db) == new and "made_up" in new
        assert db.instance_id == INSTANCE
        assert await _scalar(db, "SELECT schema_version FROM server_instance") == VERSION + 1
        assert await _scalar(db, "SELECT COUNT(*) FROM vault_objects") == 2
        assert await _scalar(db, "SELECT next_seq FROM commit_counter") == 3
        assert await _scalar(db, "SELECT username FROM users WHERE later = 1") == "simon"
    finally:
        await db.close()


async def _killed_after(monkeypatch, name: str, last: int, changing: tuple[str, ...]) -> bool:
    """A server starts and is gone after its ``last`` statement of these. False:
    it had fewer, and is ready."""
    execute, done = aiomysql.Cursor.execute, 0

    async def killed(self, query, args=None):
        nonlocal done
        answer = await execute(self, query, args)
        if query.startswith(changing):
            done += 1
            if done == last:
                self.connection.close()  # as MariaDB sees a server that is gone
                raise RuntimeError("killed")
        return answer

    first = await _worker(name)
    with monkeypatch.context() as patched:
        patched.setattr(aiomysql.Cursor, "execute", killed)
        try:
            await first.create_schema()
        except Exception:  # whatever a dead connection ends in
            if done != last:
                raise
    await first.close()
    return done == last


@pytest.mark.asyncio
async def test_a_server_killed_after_any_statement_finishes_at_its_next_start(name, new, monkeypatch):
    changing = ("CREATE", "ALTER", "DROP", "UPDATE")
    for last in range(1, len(STEP) + 2):
        await _before_the_step(name)
        assert await _killed_after(monkeypatch, name, last, changing)
        second = await _started(name)
        try:
            assert await _shape(second) == new, last
            assert await _scalar(second, "SELECT COUNT(*) FROM vault_objects") == 2
            assert await _scalar(second, "SELECT later FROM users") == 1
        finally:
            await second.close()


@pytest.mark.asyncio
async def test_a_new_database_is_finished_whatever_statement_killed_its_first_server(mariadb, name, monkeypatch):  # noqa: F811
    today, last = await _shape(mariadb), 0
    while True:
        last += 1
        await _empty(name)
        if not await _killed_after(monkeypatch, name, last, ("CREATE", "--", "INSERT")):
            break
        second = await _started(name)
        try:
            assert await _shape(second) == today, last
            assert await _scalar(second, "SELECT next_seq FROM commit_counter") == 1
            assert await _scalar(second, "SELECT COUNT(*) FROM server_instance") == 1
        finally:
            await second.close()
    assert last > len(today) + 2  # each table, and the two rows that say it is finished


@pytest.mark.asyncio
async def test_workers_starting_at_once_back_up_and_upgrade_once(name, new, monkeypatch):
    await _before_the_step(name)
    backups = []

    async def backup(_config, version):
        backups.append(version)
        await asyncio.sleep(0.5)

    monkeypatch.setattr(upgrade, "backup_before_upgrade", backup)
    workers = [await _worker(name) for _ in range(4)]
    try:
        await asyncio.gather(*(db.create_schema() for db in workers))
        assert backups == [VERSION]
        assert await _shape(workers[3]) == new
    finally:
        for db in workers:
            await db.close()


@pytest.mark.parametrize("number", ["no number", 0, 1, 2])
@pytest.mark.asyncio
async def test_a_database_of_a_trial_version_is_refused_and_stays_as_it_was(mariadb, name, number):  # noqa: F811
    await _before_the_step(name)
    await _run(name, "RENAME TABLE thrown_away TO replaced__users",
               "ALTER TABLE server_instance DROP COLUMN schema_version" if number == "no number"
               else f"UPDATE server_instance SET schema_version = {number}")
    before = await everything(mariadb)
    db = await _worker(name)
    try:
        with pytest.raises(HTTPException) as refused:
            await db.create_schema()
        assert "trial version" in refused.value.reason
        assert await everything(mariadb) == before and "replaced__users" in before
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_a_database_of_a_newer_sezam_is_refused(mariadb, name):  # noqa: F811
    await _run(name, "UPDATE server_instance SET schema_version = 99")
    db = await _worker(name)
    try:
        with pytest.raises(HTTPException) as refused:
            await db.create_schema()
        assert "version 99" in refused.value.reason
        with pytest.raises(HTTPException):
            async with db.acquire():
                pass
    finally:
        await db.close()


async def _team(db):
    team = await _founded(db)
    await _append(db, team.admin, team.folder_keys(3))
    pushed = await _push(db, team.admin["id"], [_signed(team.admin["sk"], "01JF0000000000000000000009", 1, "node")])
    assert pushed.accepted, pushed
    return team


async def _drop_connections(db) -> None:
    """MariaDB was restarted: every pooled connection is dead."""
    async with db.acquire() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT ID FROM information_schema.PROCESSLIST WHERE DB = DATABASE() "
                              "AND ID <> CONNECTION_ID()")
            others = [row[0] for row in await cur.fetchall()]
            for other in others:
                await cur.execute(f"KILL {other}")
        conn.close()
    await asyncio.sleep(0.2)


@pytest.mark.parametrize("lost, reason", [
    ("DELETE FROM team_log", "lacks number 5"),
    ("DELETE FROM team_log WHERE seq = 5", "lacks number 5"),
    ("DELETE FROM team_log WHERE seq = 2", "the team log (team_log)"),
    ("DROP TABLE team_log", "lacks table team_log"),
    ("DELETE FROM commit_log", "ends at 0"),
    ("DELETE FROM vault_objects", "in vault_objects"),
    ("DELETE FROM users", "not in users"),
    ("DELETE FROM sync_state", "not in sync_state"),
    ("DELETE FROM commit_counter", "commit_counter has lost its row"),
])
@pytest.mark.asyncio
async def test_what_mariadb_comes_back_without_is_not_served(mariadb, name, lost, reason):  # noqa: F811
    team = await _team(mariadb)
    await _drop_connections(mariadb)
    assert await _scalar(mariadb, "SELECT COUNT(*) FROM team_log") == 6  # whole: served on
    team_log.forget_cache()
    await _drop_connections(mariadb)
    await _run(name, lost)
    with pytest.raises(HTTPException) as refused:
        await _append(mariadb, team.admin, team.folder_keys(1, 3))
    assert refused.value.status_code == 503 and reason in mariadb.refusal.reason, mariadb.refusal
    again = await _worker(name)  # and so does the next start
    try:
        with pytest.raises(HTTPException):
            await again.create_schema()
        assert reason in again.refusal.reason
    finally:
        await again.close()


@pytest.mark.asyncio
async def test_a_look_in_the_middle_of_pushes_and_appends_is_no_false_alarm(mariadb, name, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    done = False
    looks = 0

    async def workers_come_and_go():
        nonlocal looks
        while not done:
            db = await _worker(name)
            try:
                await db.create_schema()
                looks += 1
            finally:
                await db.close()

    looking = [asyncio.create_task(workers_come_and_go()) for _ in range(3)]
    for n in range(25):
        await _append(mariadb, team.admin, team.folder_keys(1, 3 + n))
        pushed = await _push(mariadb, team.admin["id"], [
            _signed(team.admin["sk"], f"01JE{n:022d}", 1, "node")])
        assert pushed.accepted, pushed
    done = True
    await asyncio.gather(*looking)
    assert looks > 3
    assert await _scalar(mariadb, "SELECT log_seq FROM commit_counter") == await _scalar(
        mariadb, "SELECT MAX(seq) FROM team_log")


@pytest.mark.asyncio
async def test_a_push_onto_a_log_cut_by_hand_stores_nothing(mariadb, name):  # noqa: F811
    team = await _team(mariadb)
    await _run(name, "DELETE FROM team_log WHERE seq = 5")
    before = await _scalar(mariadb, "SELECT next_seq FROM commit_counter")
    with pytest.raises(HTTPException) as refused:
        await _push(mariadb, team.admin["id"], [_signed(team.admin["sk"], "01JE0000000000000000000001", 1, "node")])
    assert refused.value.status_code == 503
    assert "not where the server had left it" in mariadb.refusal.reason
    mariadb.refusal = None  # to read what is there
    assert await _scalar(mariadb, "SELECT next_seq FROM commit_counter") == before
    assert await _scalar(mariadb, "SELECT COUNT(*) FROM vault_objects") == 1
