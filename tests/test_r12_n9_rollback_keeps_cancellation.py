"""R12-N9 (review 12 of d70aba5): the rollback P1-6 added must not hide a
cancelled request.

On shutdown uvicorn cancels the running requests. The connection under a
cancelled request is often half closed, so ``rollback()`` itself fails with
``OperationalError``. That error replaced the ``CancelledError``: the task
looked like a request that failed, not one that was cancelled, and shutdown
waited until SIGKILL. A connection whose rollback failed must not go back
to the pool either.
"""

from __future__ import annotations

import asyncio

import pymysql
import pytest

from server.app.database import Database


class _Conn:
    def __init__(self, rollback_error: BaseException | None):
        self.calls: list[str] = []
        self.rollback_error = rollback_error

    async def begin(self):
        self.calls.append("begin")

    async def commit(self):
        self.calls.append("commit")

    async def rollback(self):
        self.calls.append("rollback")
        if self.rollback_error is not None:
            raise self.rollback_error

    def close(self):
        self.calls.append("close")


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    async def acquire(self):
        return self.conn

    def release(self, conn):
        conn.calls.append("release")


def _db(conn) -> Database:
    db = Database(config=None)
    db._pool = _Pool(conn)
    db._seen_whole.add(conn)  # served before (server/app/whole.py)
    return db


def _lost() -> pymysql.err.OperationalError:
    return pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")


def test_a_cancelled_request_stays_cancelled_when_the_rollback_fails():
    conn = _Conn(_lost())
    db = _db(conn)

    async def cancelled():
        async with db.transaction():
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled())
    assert conn.calls == ["begin", "rollback", "close", "release"]


def test_ctrl_c_stays_ctrl_c_when_the_rollback_fails():
    conn = _Conn(_lost())
    db = _db(conn)

    async def interrupted():
        async with db.transaction():
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        asyncio.run(interrupted())
    assert "close" in conn.calls


def test_a_rollback_cancelled_after_an_ordinary_error_is_a_cancellation():
    conn = _Conn(asyncio.CancelledError())
    db = _db(conn)

    async def failed_then_cancelled():
        async with db.transaction():
            raise ValueError("bad row")

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(failed_then_cancelled())
    assert conn.calls == ["begin", "rollback", "close", "release"]


def test_an_ordinary_error_stays_itself_when_the_rollback_fails():
    conn = _Conn(_lost())
    db = _db(conn)

    async def failed():
        async with db.transaction():
            raise ValueError("bad row")

    with pytest.raises(ValueError, match="bad row"):
        asyncio.run(failed())
    assert conn.calls == ["begin", "rollback", "close", "release"]


def test_a_clean_rollback_keeps_the_connection():
    conn = _Conn(None)
    db = _db(conn)

    async def cancelled():
        async with db.transaction():
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled())
    assert conn.calls == ["begin", "rollback", "release"]
