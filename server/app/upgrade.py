"""The numbered steps that bring an older database up to this program.

``server_instance.schema_version`` is FIRST and one more for each a database has had.
At its start (``Database.create_schema``) the server compares that with its own
number: equal, it goes on; lower, it takes a backup and runs the missing steps
in order; higher, a newer Sezam already ran on it and this one refuses.

MariaDB commits every CREATE, ALTER and DROP by itself, so a step is not one
transaction. It is safe to repeat instead: every statement of a step may run
twice (IF [NOT] EXISTS, or an UPDATE with the same result), and the number is
written only after its last one. A server killed in the middle of a step runs
the whole step again at its next start.

To change the tables: change ``database.SCHEMA_SQL`` (a new column goes last)
and append one step here that does the same to the database before it. A new
database runs the steps too, right after its tables are made, where they change
nothing. tests/test_s1_upgrade_mariadb.py holds the shape of both together.

Before the first release nobody has a database to keep: a package that changes
the tables raises ``FIRST`` and writes no step. A database with a lower number,
or without one, was made by a trial version. It is refused and left as it is.
"""

from __future__ import annotations

import re
import subprocess
from typing import Optional

import pymysql

from . import whole
from .config import ServerConfig

STEPS: tuple[tuple[str, ...], ...] = ()
FIRST = 3  # the number of the tables before the first of STEPS
SCHEMA_VERSION = FIRST + len(STEPS)

# What MariaDB, a file or a program run for the backup fails with.
FAILURES = (pymysql.err.MySQLError, OSError, RuntimeError, subprocess.SubprocessError)


async def version_of(cur, tables: dict[str, dict]) -> Optional[int]:
    """The number of the database; None when it was never finished:
    ``server_instance`` gets its row after everything else of a new database.
    NotWhole when a trial version made it."""
    if "server_instance" not in tables:
        return None
    numbered = "schema_version" in tables["server_instance"]
    await cur.execute(
        f"SELECT {'schema_version' if numbered else 'id'} FROM server_instance WHERE id = 1")
    row = await cur.fetchone()
    if row is None:
        return None
    if not numbered or int(row[0]) < FIRST:
        raise whole.NotWhole(whole.TRIAL, whole.START_NEW)
    return int(row[0])


def new_tables(version: int) -> set[str]:
    """The tables a database of this version does not have yet."""
    missing = "\n".join(sum(STEPS[version - FIRST:], ()))
    return set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", missing))


async def run_steps(cur, version: int) -> None:
    """Every step after ``version``, each with its number behind it."""
    for number, step in enumerate(STEPS[version - FIRST:], version + 1):
        for statement in step:
            await cur.execute(statement)
        await cur.execute("UPDATE server_instance SET schema_version = %s WHERE id = 1", (number,))


async def backup_before_upgrade(config: ServerConfig, version: int) -> None:
    """Before the first of the steps to run, while no worker serves. Raises one
    of FAILURES when no good backup came out of it: no step runs then, and each
    worker asks again every few minutes. After a crash in the middle of a step
    it is called again with the same ``version``, and the backup from before
    the first try stays the one."""
    from . import backup

    await backup.before_upgrade(config, version)
