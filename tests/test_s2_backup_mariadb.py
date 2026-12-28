"""Backup and restore on a real MariaDB: word for word, killed after any
statement, two at once, in the middle of pushes, and of a service that runs.

Skipped without SEZAM_TEST_MARIADB (see tests/test_review2_server_mariadb.py).
"""

from __future__ import annotations

import asyncio
import pathlib

import pytest

pytest.importorskip("aiomysql")

import aiomysql  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from server.app import backup, restore, team_log  # noqa: E402
from tests.schema_double import OLDER  # noqa: E402
from tests.test_review2_server_mariadb import _push, _signed, mariadb  # noqa: E402,F401
from tests.test_review9_server_mariadb import _append, _scalar  # noqa: E402
from tests.test_s1_upgrade_mariadb import _made_by, _run, _shape, _team, _worker, name  # noqa: E402,F401


@pytest.fixture
def config(mariadb, tmp_path):  # noqa: F811
    mariadb._config.backup_dir = str(tmp_path)
    return mariadb._config


async def _all(db) -> dict:
    """The text of every table and every row of it."""
    found = {}
    async with db.acquire() as conn, conn.cursor() as cur:
        for table, created in (await _shape(db)).items():
            await cur.execute(f"SELECT * FROM `{table}`")
            found[table] = (created, sorted(await cur.fetchall(), key=repr))
    return found


async def _restore(config, path=None, **options) -> list[str]:
    said = []
    chosen = restore.choose(config.backup_dir, (path or backup.newest(config.backup_dir).path).name, input)
    await restore.restore(config, chosen, said.append, **options)
    team_log.forget_cache()
    return said


@pytest.mark.asyncio
async def test_a_restored_database_is_the_old_one_word_for_word(mariadb, name, config):  # noqa: F811
    team = await _team(mariadb)
    blob = bytes(range(256)) * 40_000  # every byte there is, ten megabytes in one row
    async with mariadb.acquire() as conn, conn.cursor() as cur:
        await cur.execute("INSERT INTO shared_links (id, encrypted_blob, created_by, created_at, expires_at) "
                          "VALUES ('s', %s, %s, 1, 1)", (blob, team.admin["id"]))
        await cur.execute("UPDATE users SET username = %s WHERE id = %s",
                          ("Šimon \\ ' \" \n \r \x1a \0 % %s 🔑", team.admin["id"]))
    then = await _all(mariadb)
    await _run(name, "CREATE VIEW people AS SELECT username FROM users")  # the operator's own; it is not in the way
    path = await backup._now(config)
    await _push(mariadb, team.admin["id"], [_signed(team.admin["sk"], "01JE0000000000000000000001", 1, "node")])
    await _append(mariadb, team.admin, team.folder_keys(1, 3))
    await _restore(config, path)
    again = await _worker(name)
    try:
        await again.create_schema()
        assert await _scalar(again, "SELECT COUNT(*) FROM people") == len(then["users"][1])
        await _run(name, "DROP VIEW people")
        assert await _all(again) == then
        # The foreign keys hold as before.
        with pytest.raises(aiomysql.IntegrityError):
            await _scalar(again, "DELETE FROM users WHERE id = '" + team.admin["id"] + "'")
    finally:
        await again.close()


@pytest.mark.parametrize("rev", sorted(OLDER))
@pytest.mark.asyncio
async def test_the_backup_of_before_an_upgrade_restores_and_is_upgraded_again(mariadb, name, config, rev):  # noqa: F811
    await _made_by(rev, name)
    db = await _worker(name)
    db._config.backup_dir = config.backup_dir
    try:
        await db.create_schema()
        upgraded = await _all(db)
        path, = pathlib.Path(config.backup_dir).glob("*-before-upgrade.sql.gz")
        await _run(name, "DELETE FROM vault_objects")
        await _restore(config, path)
        again = await _worker(name)
        await again.create_schema()
        assert await _all(again) == upgraded
        await again.close()
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_a_restore_killed_after_any_statement_leaves_the_old_or_the_new(mariadb, name, config, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    then = await _all(mariadb)
    path = await backup._now(config)
    await _push(mariadb, team.admin["id"], [_signed(team.admin["sk"], "01JE0000000000000000000001", 1, "node")])
    before = await _all(mariadb)
    execute, query = aiomysql.Cursor.execute, aiomysql.Connection.query
    changing = (b"CREATE TABLE", b"INSERT INTO", b"RENAME", b"DROP", b"SET FOREIGN_KEY_CHECKS = 1")
    done, last, statements = 0, None, []

    async def counted(self, sql, unbuffered=False):
        nonlocal done
        answer = await query(self, sql, unbuffered)
        text = sql.encode() if isinstance(sql, str) else bytes(sql)
        if self is victim and text.startswith(changing):
            statements.append(text[:12])
            done += 1
            if done == last:
                self.close()
                raise RuntimeError("killed")
        return answer

    connect, victim = backup.connect, None

    async def connected(config):
        nonlocal victim
        victim = await connect(config)
        return victim

    monkeypatch.setattr(aiomysql.Connection, "query", counted)
    monkeypatch.setattr(backup, "connect", connected)
    await _restore(config, path)  # how many there are
    total, swapped = len(statements), statements.index(b"RENAME TABLE") + 1
    kept = next(pathlib.Path(config.backup_dir).glob("*-before-restore.sql.gz"))
    await _restore(config, kept)
    seen = set()
    for last in [*range(1, swapped, 9), *range(swapped - 1, total + 1)]:
        victim, done = None, 0
        with pytest.raises(Exception):
            await _restore(config, path)
        monkeypatch.setattr(aiomysql.Connection, "query", query)
        team_log.forget_cache()
        server = await _worker(name)
        try:
            await server.create_schema()
            assert await _all(server) == (then if last >= swapped else before), last
            seen.add(last >= swapped)
        finally:
            await server.close()
        if last >= swapped:
            await _restore(config, kept)
        monkeypatch.setattr(aiomysql.Connection, "query", counted)
    assert seen == {True, False} and aiomysql.Cursor.execute is execute


@pytest.mark.asyncio
async def test_what_mariadb_once_took_is_restored(mariadb, name, config):  # noqa: F811
    """Rows next to each other that are too much for one statement
    (max_allowed_packet), and the longest one that ever fitted into one."""
    team = await _team(mariadb)
    packet = await _scalar(mariadb, "SELECT @@max_allowed_packet")
    sql = ("INSERT INTO shared_links (id, encrypted_blob, created_by, created_at, expires_at, max_views, "
           "view_count, pin_hash, pin_attempts, is_locked, notify_on_view) "
           "VALUES (%s, %s, %s, 1, 1, 1, 0, NULL, 0, 0, 1)")  # as app/routers/share.py
    async with mariadb.acquire() as conn, conn.cursor() as cur:
        for n, blob in enumerate((b"x" * 990_000, b"\0" * 7_950_000, b"x" * 990_000)):
            await cur.execute(sql, (f"s{n}", blob, team.admin["id"]))
        room = packet - 2 - len(cur.mogrify(sql, ("z", b"", team.admin["id"])))  # one byte more is refused
        await cur.execute(sql, ("z", b"\0" * (room // 2) + b"x" * (room % 2), team.admin["id"]))
        assert room > 16_000_000
    then = await _all(mariadb)
    await _restore(config, await backup._now(config))
    again = await _worker(name)
    try:
        await again.create_schema()
        assert await _all(again) == then
    finally:
        await again.close()


@pytest.mark.asyncio
async def test_a_worker_that_starts_in_the_middle_of_a_restore_waits_for_it(mariadb, name, config, monkeypatch):  # noqa: F811
    await _team(mariadb)
    path = await backup._now(config)
    query, starting = aiomysql.Connection.query, []
    server = await _worker(name)

    async def slow(self, sql, unbuffered=False):
        answer = await query(self, sql, unbuffered)
        if not starting and bytes(sql if isinstance(sql, bytes) else sql.encode()).startswith(
                b"INSERT INTO `restoring__server_instance"):
            starting.append(asyncio.create_task(server.create_schema()))
            await asyncio.sleep(1)
        return answer

    monkeypatch.setattr(aiomysql.Connection, "query", slow)
    try:
        await _restore(config, path)
        await starting[0]
        assert await _scalar(server, "SELECT COUNT(*) FROM vault_objects") == 1
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_backups_in_the_middle_of_pushes_are_whole_and_one_at_a_time(mariadb, name, config, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    writing, most = 0, 0
    write = backup.write

    async def counted(*args, **kwargs):
        nonlocal writing, most
        writing += 1
        most = max(most, writing)
        try:
            return await write(*args, **kwargs)
        finally:
            writing -= 1

    monkeypatch.setattr(backup, "write", counted)
    stop = False

    async def push(offset: int):
        n = 0
        while not stop:
            await _append(mariadb, team.admin, team.folder_keys(1, 3 + n)) if offset == 0 else await _push(
                mariadb, team.admin["id"], [_signed(team.admin["sk"], f"01JE{offset}{n:021d}", 1, "node")])
            n += 1
        return n

    pushing = [asyncio.create_task(push(offset)) for offset in range(3)]
    made = await asyncio.gather(*(backup._now(config) for _ in range(6)))
    stop = True
    assert min(await asyncio.gather(*pushing)) > 3
    assert most == 1 and len(set(made)) == 6
    # Each says it is whole; a restore looks again, and the service keeps no old connection.
    for path in made[::2]:
        await _restore(config, path)
        server = await _worker(name)
        await server.create_schema()
        assert await _scalar(server, "SELECT next_seq FROM commit_counter") == backup.Backup(path, 0, "").head["next_seq"]
        await server.close()


@pytest.mark.asyncio
async def test_a_running_service_is_stopped_and_takes_no_write_until_the_end(mariadb, name, config, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    path = await backup._now(config)
    stop, refused, taken = False, 0, 0

    async def push():
        nonlocal refused, taken
        n = 0
        while not stop:
            n += 1
            try:
                await _push(mariadb, team.admin["id"], [_signed(team.admin["sk"], f"01JE{n:022d}", 1, "node")])
                taken += 1
            except (HTTPException, aiomysql.MySQLError, RuntimeError, OSError):
                refused += 1
            await asyncio.sleep(0.01)

    pushing = asyncio.create_task(push())
    while taken < 3:
        await asyncio.sleep(0.01)
    # Nothing was written behind the copy of the present database: that would stop the restore.
    await _restore(config, path)
    at_the_end = taken
    await asyncio.sleep(0.3)
    stop = True
    await pushing
    assert refused and taken == at_the_end and "restored" in mariadb.refusal.reason
    kept, = pathlib.Path(config.backup_dir).glob("*-before-restore.sql.gz")
    assert backup.Backup(kept, 0, "").head["whole"] == "yes"
    server = await _worker(name)
    await server.create_schema()
    assert await _scalar(server, "SELECT COUNT(*) FROM vault_objects") == 1
    await server.close()


@pytest.mark.asyncio
async def test_a_connection_lost_in_the_middle_of_a_table_says_so(mariadb, name, config):  # noqa: F811
    """aiomysql hid it behind an AttributeError, and the server made no backup from then on."""
    team = await _team(mariadb)
    async with mariadb.acquire() as conn, conn.cursor() as cur:
        for n in range(20):
            await cur.execute("INSERT INTO shared_links (id, encrypted_blob, created_by, created_at, expires_at) "
                              "VALUES (%s, %s, %s, 1, 1)", (f"s{n}", bytes(2_000_000), team.admin["id"]))

    async def kill(number: int) -> None:
        async with mariadb.acquire() as conn, conn.cursor() as cur:
            await cur.execute(f"KILL {number}")

    async with backup.alone(config) as conn:
        put, killed = 0, None

        def count(_line: bytes) -> None:
            nonlocal put, killed
            put += len(_line)
            if put > 4_000_000 and killed is None:
                killed = asyncio.create_task(kill(conn.thread_id()))

        with pytest.raises(aiomysql.OperationalError):
            async with conn.cursor() as cur:
                await backup._dump(conn, cur, count)
        await killed
