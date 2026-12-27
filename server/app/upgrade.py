"""The numbered steps that bring an older database up to this program.

``server_instance.schema_version`` says how many of them a database has had.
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
"""

from __future__ import annotations

import logging
import re
import subprocess
from typing import Optional

import pymysql

from .config import ServerConfig

logger = logging.getLogger(__name__)

STEPS: tuple[tuple[str, ...], ...] = (
    # 1: from every database without a number (the public release of November
    # 2026 up to 9a7b17a). A step keeps the text of its tables as they were
    # then, whatever SCHEMA_SQL says later.
    (
        """CREATE TABLE IF NOT EXISTS key_vouchers (
    id              VARCHAR(26) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    signing_pk      BINARY(32) NOT NULL,
    entries         LONGTEXT NOT NULL,
    signature       BINARY(64) NOT NULL,
    created_at      BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_kv_user_key (user_id, signing_pk),
    UNIQUE KEY uq_kv_list (user_id, signing_pk, signature)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci""",
        """CREATE TABLE IF NOT EXISTS ai_anchors (
    anchor_key      CHAR(64) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    epoch           BIGINT NOT NULL,
    mac             CHAR(64) NOT NULL,
    updated_at      BIGINT NOT NULL,
    INDEX idx_ai_anchors_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci""",
        "ALTER TABLE server_instance ADD COLUMN IF NOT EXISTS schema_version INTEGER NOT NULL DEFAULT 0",
        # The end of the team log (app/whole.py). Nothing recorded yet: the
        # start takes the log the database has.
        "ALTER TABLE commit_counter ADD COLUMN IF NOT EXISTS log_seq BIGINT NOT NULL DEFAULT -1, "
        "ADD COLUMN IF NOT EXISTS log_hash VARCHAR(64) NOT NULL DEFAULT ''",
        # The second copy of the log 9a7b17a kept to repair a lost one.
        "DROP TABLE IF EXISTS vault_team_log_copy",
    ),
)

SCHEMA_VERSION = len(STEPS)

# What MariaDB, a file or a program run for the backup fails with.
FAILURES = (pymysql.err.MySQLError, OSError, RuntimeError, subprocess.SubprocessError)


async def version_of(cur, tables: dict[str, dict]) -> Optional[int]:
    """How many steps the database has had; None when it was never finished:
    ``server_instance`` gets its row after everything else of a new database."""
    if "server_instance" not in tables:
        return None
    numbered = "schema_version" in tables["server_instance"]
    await cur.execute(
        f"SELECT {'schema_version' if numbered else 'id'} FROM server_instance WHERE id = 1")
    row = await cur.fetchone()
    if row is None:
        return None
    return int(row[0]) if numbered else 0


def new_tables(version: int) -> set[str]:
    """The tables a database of this version does not have yet."""
    return set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", "\n".join(sum(STEPS[version:], ()))))


async def run_steps(cur, version: int) -> None:
    """Every step after ``version``, each with its number behind it."""
    for number, step in enumerate(STEPS[version:], version + 1):
        for statement in step:
            await cur.execute(statement)
        await cur.execute("UPDATE server_instance SET schema_version = %s WHERE id = 1", (number,))


async def backup_before_upgrade(config: ServerConfig, version: int) -> None:
    """The one place where the server backs its database up before it changes it.

    Package s2 fills this with its command (``python -m app.backup``). It is
    called before the first of the steps to run, while no worker serves, and
    must raise one of FAILURES when no good backup came out of it: no step runs
    then, and each worker asks again every few minutes. After a crash in the
    middle of a step it is called again with the same ``version``: the backup
    made before the first try is the good one and has to stay."""
    logger.warning(
        "Upgrading the database from version %d to %d. This Sezam makes no backup of its own yet: "
        "the only one is the backup you made", version, SCHEMA_VERSION)
