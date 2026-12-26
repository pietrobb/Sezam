"""The server's own second copy of the team log (R13 log-repair, D5 item 4).

``vault_team_log_copy`` gets every record in the transaction that stores it in
``team_log``. When the log alone was lost (an operator deleted its rows, or
poured that one table back) and what is left is a true beginning of the copy,
the server puts the missing records back by itself: before the request that
would have read the short log, under the push lock, in a transaction of its
own (a refusal of that request must not undo it), and through the users table
as any put-back.

It is a repair, not a protection: a server that lies holds the copy as well.
The copy only gives records back. No request is refused because of it, and a
copy that is not this database's is made again from the stored log.

The copy's last record also names the newest push (``commit_log``) this
database had. A database without that push went back as a whole and only the
copy did not (a dump from before this table poured over it): the lost records
then name keys and accounts the database lost too, so its own state stays, as
after any restore, and the devices bring back what they hold.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from typing import Optional

import pymysql

from .errors import ApiError

logger = logging.getLogger(__name__)

TABLE = "vault_team_log_copy"
# No such table, or not in the engine: dropped by hand; the next start makes it again.
NO_TABLE = frozenset({1146, 1932})


async def _last(cur, table: str, column: str = "seq") -> int:
    await cur.execute(f"SELECT MAX({column}) FROM {table}")
    row = await cur.fetchone()
    return -1 if row is None or row[0] is None else int(row[0])


async def _hash(cur, table: str, seq: int) -> Optional[str]:
    await cur.execute(f"SELECT hash FROM {table} WHERE seq = %s", (seq,))
    row = await cur.fetchone()
    return row[0] if row else None


async def _reaches_further(cur) -> bool:
    """The copy ends with a record the log does not hold. The copy is read
    first: a record stored in between is then no loss (reads take no lock)."""
    last = await _last(cur, TABLE)
    copied = await _hash(cur, TABLE, last)
    return copied != (await _hash(cur, "team_log", last))


@contextlib.contextmanager
def _table_may_be_gone():
    try:
        yield
    except pymysql.err.MySQLError as exc:
        if exc.args[0] not in NO_TABLE:
            raise
        logger.error("The server's copy of the team log is gone until the next start: %s", exc)


async def follow(cur) -> None:
    """The copy takes over what the log has and it lacks; the copy of another
    log is made again. In the transaction, and under the lock, of whoever
    stored the records."""
    from . import team_log
    with _table_may_be_gone():
        if await _reaches_further(cur):
            logger.error("The server's copy of the team log does not match the stored log: made again from it")
            await cur.execute(f"DELETE FROM {TABLE}")
        for row in await team_log._rows_after(cur, await _last(cur, TABLE)):
            await cur.execute(f"INSERT INTO {TABLE} (seq, hash, body, sig) VALUES (%s, %s, %s, %s)",
                              (row["seq"], row["hash"], row["body"], row["sig"]))
        await cur.execute("SELECT token FROM commit_log WHERE last_seq = %s",
                          (await _last(cur, "commit_log", "last_seq"),))
        newest = await cur.fetchone()
        if newest is not None:
            await saw_push(cur, await _last(cur, TABLE), newest[0])


async def saw_push(cur, head_seq: int, commit_token: str) -> None:
    """The push ``commit_token`` is in this database (its own transaction)."""
    with _table_may_be_gone():
        await cur.execute(f"UPDATE {TABLE} SET commit_token = %s WHERE seq = %s", (commit_token, head_seq))


async def _is_this_team_s(cur, founder: str, state) -> bool:
    """The team of the copied log is the one on this server: its founder has an
    account here or, the founder gone before a reseed (R13 i10), the admin it
    ends with has one, on the keys the log names."""
    from . import team_log
    if await team_log._user_row(cur, founder, lock=False) is not None:
        return True
    for user_id, member in state.members.items():
        if team_log.core.is_admin(state, user_id):
            row = await team_log._user_row(cur, user_id, lock=False)
            return row is not None and row[0] == "active" and team_log._keys_match(
                row, {"signing_pk": member.signing_pk, "encryption_pk": member.encryption_pk})
    return False


async def _put_back(cur) -> None:
    """The copy's records after the end of the stored log, if they continue it."""
    from . import team_log
    before = await team_log.load_state(cur)
    await cur.execute(f"SELECT seq, body, sig, commit_token FROM {TABLE} WHERE seq > %s ORDER BY seq",
                      (-1 if before is None else before.head_seq,))
    rows = await cur.fetchall()
    if not rows:
        return  # the stored log went on without the copy
    await cur.execute("SELECT 1 FROM commit_log WHERE token = %s", (rows[-1][3],))
    if await cur.fetchone() is None:
        logger.error("This database went back to before its copy of the team log: it keeps the log it has")
        return
    records = [{"body": body, "sig": sig} for _, body, sig, _ in rows]
    try:
        after, steps = await asyncio.to_thread(team_log._replay_batch, before or team_log.TeamState(), records)
    except team_log.TeamLogError as exc:
        logger.error("The server's copy of the team log does not continue the stored one: %s", exc)
        return
    if before is None and not await _is_this_team_s(cur, json.loads(records[0]["body"])["author"], after):
        logger.error("Neither the founder nor the admin of the copied team log has an account here: "
                     "its team is not brought back")
        return  # emptied for a new team
    now_ms = int(time.time() * 1000)
    for record, step in zip(records, steps):
        body = json.loads(record["body"])
        await cur.execute(
            "INSERT INTO team_log (seq, prev, hash, body, sig, author, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (step["seq"], body["prev"], step["hash"], record["body"], record["sig"], body["author"], now_ms),
        )
        member = after.members.get(body["data"].get("user_id"))
        # Let in again since: no removal for the member's share links, whoever did it.
        await team_log._apply_to_users(
            cur, body, {**step, "readded": step["readded"] or (member is not None and member.active)})
    logger.error("The team log had lost %d record(s): put back from the server's own copy", len(records))


async def repair(db) -> None:
    """The log whole again if the copy can make it so; then the copy follows it."""
    from .database import run_transaction

    async def _apply(conn):
        async with conn.cursor() as cur:
            await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")
            await cur.fetchone()
            if await _reaches_further(cur):
                try:
                    await _put_back(cur)
                except ApiError:
                    return  # the stored log is unreadable, load_state says so: the copy stays
            await follow(cur)

    await run_transaction(db, _apply)


async def repaired(db) -> None:
    """Before a request: ``repair``, if the log ends before the copy does.
    What goes wrong here is logged; the request goes on with the stored log."""
    try:
        async with db.acquire() as conn:
            async with conn.cursor() as cur:
                if not await _reaches_further(cur):
                    return
        from .routers.sync import _push_gate
        async with _push_gate():
            await repair(db)
    except pymysql.err.MySQLError as exc:
        logger.error("The team log was not compared with the server's copy: %s", exc)
