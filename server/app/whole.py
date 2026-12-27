"""The database is whole, or the server does not serve.

A database that lost a table, or part of one, is not repaired: what the other
tables say would no longer fit it. The server refuses instead and tells its
operator to restore the whole backup. It looks at its start and again on every
new connection, before anything is served over it (MariaDB was restarted, or
somebody restored something meanwhile); ``Database`` does both.

What is compared (``check``), on one snapshot:

* the tables and columns of this program are there (``Database``),
* the last push of ``commit_counter`` is the last one of ``commit_log``, and
  something of it is in ``vault_objects``,
* ``team_log`` reaches the end recorded in ``commit_counter`` (``log_seq``,
  ``log_hash``), has no gap and replays,
* every account that ever sent anything is in ``users`` and in ``sync_state``.

The recorded end moves with the log, in the same transaction and under the lock
every push takes, in one place (``log_grew``); every push is made on it
(``commit``). A log changed by hand under a running server is therefore found
at the next push, not taken for the new truth.

This is also the place for a state in which the server knows its database is
whole and still may not take writes: "waiting for a new start" after a restore
(step 4 of the plan) belongs into ``commit`` and ``log_grew``, as a column of
``server_instance``.
"""

from __future__ import annotations

from typing import Optional

from fastapi import HTTPException

from .errors import ApiError

# What a client is told. The operator reads the reason and the way out in the log.
PUBLIC_TEXT = (
    "This server does not serve now: its database is not whole or not of this version. "
    "Its operator finds the reason and what to do in the server's log. "
    "Nothing is lost on this device."
)

_RESTORE = """Restore the whole backup, all tables at once (docs/TECHNICKA_DOKUMENTACIA.md, 16.7):
  docker stop sezam-api
  docker exec sezam-db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -e "DROP DATABASE IF EXISTS sezam; CREATE DATABASE sezam"'
  gunzip -c BACKUP.sql.gz | docker exec -i sezam-db sh -c 'mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"'
  docker start sezam-api"""

RESTORE = ("The database lost data. No table is repaired or restored alone: the others would not fit it.\n"
           + _RESTORE)
NEWER = ("Nothing was changed. Start the newer Sezam again, or go back to the backup made before its upgrade.\n"
         + _RESTORE)
SHAPE = ("Either it lost a table: restore the backup. Or a Sezam from before the first public release (November 2026) "
         "made it: this one has no upgrade from there, that one still runs on it.\n" + _RESTORE)
STOPPED = ("Nothing is lost: a step that stopped half-way is run again from its beginning. Remove the cause; "
           "the server tries again by itself every few minutes, or at once with 'docker restart sezam-api'.")
REPLACED = "The server starts again by itself in a few minutes, or at once with 'docker restart sezam-api'."


class NotWhole(HTTPException):
    """The server must not serve this database: ``reason``, and what to do."""

    def __init__(self, reason: str, way_out: str = RESTORE):
        super().__init__(status_code=503, detail=PUBLIC_TEXT)
        self.reason, self.way_out = reason, way_out

    def __str__(self) -> str:
        return self.reason


def _end(state) -> tuple[int, str]:
    return (-1, "") if state is None or state.head_seq < 0 else (state.head_seq, state.head_hash)


async def move_end(cur, old: tuple[int, str], new: tuple[int, str]) -> bool:
    await cur.execute(
        "UPDATE commit_counter SET log_seq = %s, log_hash = %s WHERE id = 1 AND log_seq = %s AND log_hash = %s",
        (*new, *old))
    return cur.rowcount == 1


async def log_grew(cur, before, after) -> None:
    """``team_log`` went from ``before`` to ``after`` in this transaction, whose
    first lock is the ``commit_counter`` row: record its new end."""
    if not await move_end(cur, _end(before), _end(after)):
        raise NotWhole(f"the team log ended at record {_end(before)[0]}, not where the server had left it")


async def commit(cur, next_seq: int, log) -> None:
    """A push took the numbers up to ``next_seq``; it was judged by ``log``."""
    await cur.execute(
        "UPDATE commit_counter SET next_seq = %s WHERE id = 1 AND log_seq = %s AND log_hash = %s",
        (next_seq, *_end(log)))
    if cur.rowcount != 1:
        raise NotWhole(f"the team log ends at record {_end(log)[0]}, not where the server had left it")


async def _one(cur, sql: str, args: tuple = ()):
    await cur.execute(sql, args)
    row = await cur.fetchone()
    return row[0] if row else None


async def _ids(cur, sql: str) -> set:
    await cur.execute(sql)
    return {row[0] for row in await cur.fetchall()}


async def check(cur) -> Optional[tuple]:
    """Raises NotWhole unless log, commits and accounts belong together. In one
    transaction, so that a push meanwhile is seen whole or not at all.

    Returns (recorded end, end of the log) when the log goes on after the
    recorded end: nothing is lost then. An older Sezam that knows no recorded
    end wrote it (before the upgrade, or put back for a while)."""
    from . import team_log

    await cur.execute("SELECT next_seq, gc_floor_seq, log_seq, log_hash FROM commit_counter WHERE id = 1")
    row = await cur.fetchone()
    if row is None:
        raise NotWhole("commit_counter has lost its row")
    last, floor, recorded = int(row[0]) - 1, int(row[1]), (int(row[2]), row[3])

    listed = await _one(cur, "SELECT MAX(last_seq) FROM commit_log") or 0
    if listed != last:
        raise NotWhole(f"the last push was number {last}, the list of pushes (commit_log) ends at {listed}")
    if last > floor:  # what the cleanup deleted is up to the floor
        first = await _one(cur, "SELECT first_seq FROM commit_log WHERE last_seq = %s", (last,))
        if (await _one(cur, "SELECT MAX(commit_seq) FROM vault_objects") or 0) < first:
            raise NotWhole(f"nothing of the last push (number {last}) is in vault_objects")

    records = await _one(cur, "SELECT COUNT(*) FROM team_log")
    at_the_end = await _one(cur, "SELECT hash FROM team_log WHERE seq = %s", (recorded[0],))
    if recorded[0] >= 0 and at_the_end != recorded[1]:
        raise NotWhole(f"the team log (team_log) has {records} record(s) and lacks number {recorded[0]}, "
                       "the last one the server had stored")
    try:
        end = _end(await team_log.load_state(cur))
    except ApiError as exc:
        raise NotWhole(f"the team log (team_log) is damaged at record {exc.detail['seq']}") from exc
    if records != end[0] + 1:
        raise NotWhole(f"the team log (team_log) has {records} record(s) and ends with number {end[0]}: some are gone")

    accounts = await _ids(cur, "SELECT id FROM users")
    senders = await _ids(cur, "SELECT user_id FROM sync_state")
    owners = await _ids(cur, "SELECT DISTINCT owner_id FROM vault_objects")
    if lost := (senders | owners) - accounts:
        raise NotWhole(f"{len(lost)} account(s) that sent something are not in users")
    if records and not accounts:
        raise NotWhole("there is a team log and users has no account")
    if lost := owners - senders:
        raise NotWhole(f"{len(lost)} account(s) that sent something are not in sync_state")
    return (recorded, end) if end != recorded else None
