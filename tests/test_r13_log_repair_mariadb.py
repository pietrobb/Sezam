"""R13 log-repair on a real MariaDB: requests and appends while rows vanish,
two workers starting at once, a repair that dies half way.

Skipped without SEZAM_TEST_MARIADB (see tests/test_review2_server_mariadb.py).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("aiomysql")

from server.app import log_copy, team_log  # noqa: E402
from server.app.database import Database  # noqa: E402
from server.app.routers import sync  # noqa: E402
from server.app.routers import team_log as team_log_router  # noqa: E402
from tests.test_review2_server_mariadb import _DSN, _parse_dsn, _push, _signed, mariadb  # noqa: E402,F401
from tests.test_review9_server_mariadb import _append, _founded, _scalar  # noqa: E402

LOG = "SELECT seq, hash, body, sig FROM team_log ORDER BY seq"
COPY = "SELECT seq, hash, body, sig FROM vault_team_log_copy ORDER BY seq"


async def _all(db, sql: str) -> list:
    async with db.acquire() as conn:
        async with conn.cursor() as cur:
            await cur.execute(sql)
            return list(await cur.fetchall())


async def _run(db, sql: str) -> None:
    async with db.transaction() as conn:
        async with conn.cursor() as cur:
            await cur.execute(sql)


async def _team(db, records: int):
    """``records`` keys of one folder, a push after them, then Carol's removal."""
    team = await _founded(db)
    for start in range(0, records, 40):
        await _append(db, team.admin, team.folder_keys(min(40, records - start), start))
    pushed = await _push(db, team.admin["id"], [_signed(team.admin["sk"], "01JF0000000000000000000009", 1, "node")])
    assert pushed.accepted, pushed
    removal = team.record("member.remove", team.admin, {"user_id": team.carol["id"]})
    team.accept(removal)
    await _append(db, team.admin, [removal])
    return team


@pytest.fixture
def separate_workers(monkeypatch):
    """No gate and no replayed log shared between the requests."""
    monkeypatch.setattr(sync, "_push_gate", lambda: asyncio.Lock())
    monkeypatch.setattr(team_log_router, "_push_gate", lambda: asyncio.Lock())
    monkeypatch.setattr(team_log, "_remember", lambda entry, stale: None)


@pytest.mark.parametrize("keep", [0, 5])
@pytest.mark.asyncio
async def test_requests_at_once_all_meet_the_whole_log(mariadb, separate_workers, caplog, keep):  # noqa: F811
    await _team(mariadb, 80)
    whole = await _all(mariadb, LOG)
    assert await _all(mariadb, COPY) == whole
    for _ in range(3):
        await _run(mariadb, f"DELETE FROM team_log WHERE seq >= {keep}")
        await _run(mariadb, "UPDATE users SET status = 'active'")

        async def request():
            await log_copy.repaired(mariadb)
            return await _scalar(mariadb, "SELECT COUNT(*) FROM team_log")

        assert await asyncio.gather(*(request() for _ in range(9))) == [len(whole)] * 9
        assert await _all(mariadb, LOG) == whole == await _all(mariadb, COPY)
        assert await _scalar(mariadb, "SELECT COUNT(*) FROM users WHERE status = 'revoked'") == 1
    assert caplog.text.count("put back") == 3
    assert "not compared" not in caplog.text and "made again" not in caplog.text


@pytest.mark.asyncio
async def test_appends_and_requests_at_once_raise_no_false_alarm(mariadb, separate_workers, caplog):  # noqa: F811
    team = await _team(mariadb, 40)
    caplog.clear()
    done = False

    async def reader():
        while not done:
            await log_copy.repaired(mariadb)

    readers = [asyncio.create_task(reader()) for _ in range(4)]
    for start in range(40, 70):
        await _append(mariadb, team.admin, team.folder_keys(1, start))
    done = True
    await asyncio.gather(*readers)
    assert not [r for r in caplog.records if r.name == log_copy.__name__]
    assert await _all(mariadb, LOG) == await _all(mariadb, COPY)


@pytest.mark.asyncio
async def test_two_workers_starting_at_once_repair_once(mariadb, separate_workers, caplog):  # noqa: F811
    await _team(mariadb, 10)
    whole = await _all(mariadb, LOG)
    await _run(mariadb, "DELETE FROM team_log")
    params = _parse_dsn(_DSN)
    workers = [Database(SimpleNamespace(
        db_host=params["host"], db_port=params["port"], db_user=params["user"],
        db_password=params["password"], db_name=await _scalar(mariadb, "SELECT DATABASE()"))) for _ in range(2)]

    async def start(db):
        await db.connect()
        await db.create_schema()
        await log_copy.repair(db)

    try:
        await asyncio.gather(*(start(db) for db in workers))
    finally:
        for db in workers:
            await db.close()
    assert await _all(mariadb, LOG) == whole == await _all(mariadb, COPY)
    assert caplog.text.count("put back") == 1


@pytest.mark.asyncio
async def test_a_repair_that_dies_half_way_leaves_nothing_and_is_made_again(
        mariadb, separate_workers, monkeypatch):  # noqa: F811
    await _team(mariadb, 10)
    whole = await _all(mariadb, LOG)
    await _run(mariadb, "DELETE FROM team_log WHERE seq >= 2")
    await _run(mariadb, "UPDATE users SET status = 'active'")
    apply, reached = team_log._apply_to_users, asyncio.Event()

    async def dies_at_the_removal(cur, body, step):
        if body["type"] == "member.remove":
            reached.set()
            await asyncio.sleep(60)
        await apply(cur, body, step)

    monkeypatch.setattr(team_log, "_apply_to_users", dies_at_the_removal)
    repair = asyncio.create_task(log_copy.repaired(mariadb))
    await reached.wait()
    repair.cancel()  # the client went away, or the worker is stopped
    await asyncio.gather(repair, return_exceptions=True)
    assert await _all(mariadb, LOG) == whole[:2]
    assert await _all(mariadb, COPY) == whole
    monkeypatch.setattr(team_log, "_apply_to_users", apply)
    await log_copy.repaired(mariadb)
    assert await _all(mariadb, LOG) == whole
    assert await _scalar(mariadb, "SELECT COUNT(*) FROM users WHERE status = 'revoked'") == 1


@pytest.mark.asyncio
async def test_a_database_from_before_the_copy_gets_it_at_its_start(mariadb):  # noqa: F811
    team = await _team(mariadb, 10)
    await _run(mariadb, "DROP TABLE vault_team_log_copy")
    await _append(mariadb, team.admin, team.folder_keys(1, 10))  # no table: nothing refused
    await log_copy.repaired(mariadb)
    await mariadb.create_schema()
    await log_copy.repair(mariadb)
    assert await _all(mariadb, COPY) == await _all(mariadb, LOG)
    assert await _scalar(mariadb, "SELECT commit_token FROM vault_team_log_copy ORDER BY seq DESC LIMIT 1") is not None
