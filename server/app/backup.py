"""The server backs its database up by itself, and restores it with one command.

    docker compose run --rm sezam-api python -m server.app.backup restore

(also ``list``, and ``now`` for one more backup). Every worker runs ``keep``:
once there is somebody in the database, a backup every day, and one minute after
the team or somebody's password or keys changed. An upgrade makes one before its
first step, a restore before it replaces anything. The rest is one directory
(SEZAM_BACKUP_DIR), outside the database's volume; there is no list of backups
but the files in it.

A backup is the whole database as one transaction saw it, checked as at a start
(app/whole.py), written under another name, read back and only then named
``sezam-<UTC time>.sql.gz``. It is ordinary SQL: into an empty database,
``gunzip -c FILE | mariadb sezam`` restores it too. Its first line says what it
is, its last one holds the checksum.

What is kept (``_kept``) and when an old one makes room (``_make_room``) is
below. When there is no room even so, no backup is made and those there are
stay: the server goes on, says so in its log, and ``GET /health`` shows how old
the last one is.
"""

from __future__ import annotations

import argparse
import asyncio
import calendar
import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import zlib
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Callable, Iterator, Optional

import aiomysql
from pymysql.converters import escape_item

from . import database, team_changes, upgrade
from .config import ServerConfig
from .whole import NotWhole

logger = logging.getLogger(__name__)

LOCK = "sezam_backup"  # one backup, or one restore, at a time (a named lock of MariaDB)
DAY_S = 86_400
LOOK_EVERY_S = 15
JOIN_S = 60  # further changes of the team go into the same backup
RETRY_S = 600
NOTE_WAIT_S = 2  # so long a password change waits for the disk
KEEP_ALL_S, KEEP_DAILY, KEEP_ALWAYS = 2 * DAY_S, 30, 3
# Left free on the disk, which is mostly the database's too: this much, or a
# twentieth of a small one.
RESERVE_BYTES = 2**30
INSERT_BYTES = 1_000_000

_NAME = re.compile(r"sezam-(\d{8}T\d{6})Z(-before-upgrade|-before-restore)?\.sql\.gz")
_FIRST, _LAST = b"-- sezam backup 1 ", b"-- end, sha256 "
SETTINGS = (b"SET NAMES utf8mb4;\n", b"SET FOREIGN_KEY_CHECKS = 0;\n",
            b"SET SESSION sql_mode = 'STRICT_ALL_TABLES';\n")


class BackupError(RuntimeError):
    """No good backup came out, or none can be restored: why, for the operator."""


# -- The files ----------------------------------------------------------------

@dataclass(frozen=True)
class Backup:
    path: Path
    made: float  # UTC, from its name
    label: str  # "", "-before-upgrade" or "-before-restore"

    @property
    def from_the_future(self) -> bool:
        """The clock was wrong when it was made, or it is wrong now."""
        return self.made > time.time() + 60

    @cached_property
    def head(self) -> Optional[dict]:
        """What its first line says; None when it is none of ours."""
        try:
            with gzip.open(self.path, "rb") as source:
                line = source.readline(100_000)
            return json.loads(line[len(_FIRST):]) if line.startswith(_FIRST) else None
        except (OSError, EOFError, zlib.error, ValueError):
            return None


def _stamp(made: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(made))


def when(made: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(made))


def backups(directory) -> list[Backup]:
    """Oldest first."""
    found = []
    for path in Path(directory).glob("sezam-*.sql.gz"):
        if name := _NAME.fullmatch(path.name):
            made = calendar.timegm(time.strptime(name[1], "%Y%m%dT%H%M%S"))
            found.append(Backup(path, made, name[2] or ""))
    return sorted(found, key=lambda b: (b.made, b.path.name))


def newest(directory) -> Optional[Backup]:
    """The last good backup. One from the future, taken for the last one, would
    stop the daily ones until then."""
    return next((b for b in reversed(backups(directory))
                 if not b.label and not b.from_the_future and b.head), None)


def age_hours(last: Optional[Backup]) -> Optional[int]:
    return None if last is None else max(0, int(time.time() - last.made)) // 3600


def statements(path: Path) -> Iterator[bytes]:
    """The lines of SQL in a backup, one statement each. BackupError at its end
    when anything in it is not as it was written, or its end is missing."""
    seen = hashlib.sha256()
    try:
        with gzip.open(path, "rb") as source:
            for line in source:
                if line.startswith(_LAST):
                    if line != _LAST + seen.hexdigest().encode() + b"\n" or source.read(1):
                        break
                    return
                seen.update(line)
                if not line.startswith(b"--"):
                    yield line
    except (OSError, EOFError, zlib.error) as exc:
        raise BackupError(f"{path.name} is damaged: {exc}") from exc
    raise BackupError(f"{path.name} is damaged: it is not complete, or not as it was written")


def verify(path: Path) -> None:
    for _ in statements(path):
        pass


def _kept(found: list[Backup]) -> set[Backup]:
    """All of the last two days, the last one of each of 30 days, never fewer
    than 3; those made before an upgrade or a restore for 30 days, and the last
    of them. Counted from the newest one, not from the clock. Those from the
    future all stay and count for nothing: either they are the only ones made
    while the clock was wrong, or it is wrong now and they are all there is."""
    future = {b for b in found if b.from_the_future}
    plain = [b for b in found if not b.label and b not in future]
    labelled = [b for b in found if b.label and b not in future]
    if not plain:
        return set(found)
    of_day: dict[str, Backup] = {}
    for b in reversed(plain):
        of_day.setdefault(_stamp(b.made)[:8], b)
    return ({b for b in plain if plain[-1].made - b.made <= KEEP_ALL_S}
            | set(list(of_day.values())[:KEEP_DAILY]) | set(plain[-KEEP_ALWAYS:])
            | {b for b in labelled if plain[-1].made - b.made <= KEEP_DAILY * DAY_S} | set(labelled[-1:]) | future)


def _free(directory: Path, part: int = 1) -> int:
    """What a backup may still take on this disk and leave the reserve (or a part of it)."""
    disk = shutil.disk_usage(directory)
    return disk.free - min(RESERVE_BYTES, disk.total // 20) // part


def _make_room(directory: Path, needed: int, hold: Optional[Backup]) -> None:
    """Older backups go, the oldest first, but never the last three, the last one
    made before an upgrade or a restore, nor ``hold``; and none when it would
    not be enough. Those from the future do not take the place of the last ones."""
    found = backups(directory)
    held = [hold]
    for some in (found, [b for b in found if not b.from_the_future]):
        held += [b for b in some if not b.label][-KEEP_ALWAYS:] + [b for b in some if b.label][-1:]
    may_go = [b for b in found if b not in held]
    if _free(directory) + sum(b.path.stat().st_size for b in may_go) < needed:
        raise BackupError(f"the disk of {directory.absolute()} is full: a backup may need {needed // 2**20 + 1} MB, "
                          "and some space is always left for the database. Free some there")
    for b in may_go:
        if _free(directory) >= needed:
            return
        logger.warning("The disk is almost full: deleting the old backup %s", b.path.name)
        b.path.unlink()


# -- Taking one ---------------------------------------------------------------

async def connect(config: ServerConfig) -> aiomysql.Connection:
    """Not from the pool: a named lock and a long snapshot belong to nobody else."""
    return await aiomysql.connect(
        host=config.db_host, port=config.db_port, user=config.db_user, password=config.db_password,
        db=config.db_name, charset="utf8mb4", autocommit=True, connect_timeout=10)


@asynccontextmanager
async def alone(config: ServerConfig, wait_s: int = 0):
    """A connection that holds LOCK, or None when somebody else does."""
    conn = await connect(config)
    try:
        async with conn.cursor() as cur:
            await cur.execute("SELECT GET_LOCK(%s, %s)", (LOCK, wait_s))
            got = (await cur.fetchone())[0] == 1
        yield conn if got else None
    finally:
        conn.close()  # lets go of the lock


async def _identity(cur) -> dict:
    await cur.execute("SELECT instance_id FROM server_instance WHERE id = 1")
    instance = bytes((await cur.fetchone())[0]).hex()
    await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1")
    if (row := await cur.fetchone()) is None:
        raise NotWhole("commit_counter has lost its row")
    return {"instance": instance, "next_seq": row[0]}


async def _describe(cur) -> dict:
    """What the first line of a backup says. NotWhole when it would be none."""
    version = await upgrade.version_of(cur, (await database.all_tables(cur))[0])
    if version is not None and version < upgrade.SCHEMA_VERSION:
        # This program's check does not know the older tables; after a restore
        # the upgrade does, before anything is served.
        return {"version": version, "whole": "not checked", "team": None, **await _identity(cur)}
    await database.look(cur)
    return {"version": version, "whole": "yes", "team": await team_changes.fingerprint(cur), **await _identity(cur)}


def _insert(name: str, rows: list[str]) -> bytes:
    return f"INSERT INTO `{name}` VALUES {','.join(rows)};\n".encode("utf-8", "surrogateescape")


async def _pour(name: str, rows, put: Callable[[bytes], None]) -> None:
    """Row by row, never the whole table. A large row is a statement of its own:
    then it is no longer than the one that stored it, and MariaDB takes it again
    (max_allowed_packet)."""
    pending, size = [], 0
    while (row := await rows.fetchone()) is not None:
        values = "(" + ",".join(
            ("_binary" if isinstance(value, bytes) else "") + escape_item(value, "utf8mb4") for value in row) + ")"
        if pending and size + len(values) > INSERT_BYTES:
            put(_insert(name, pending))
            pending, size = [], 0
        pending.append(values)
        size += len(values)
    if pending:
        put(_insert(name, pending))


async def _dump(conn, cur, put: Callable[[bytes], None]) -> None:
    """The database as SQL, one statement a line."""
    for line in SETTINGS:
        put(line)
    for name in await database.table_names(cur):
        await cur.execute(f"SHOW CREATE TABLE `{name}`")
        created = (await cur.fetchone())[1]
        put(" ".join(created.split("\n")).encode() + b";\n")
        rows = await conn.cursor(aiomysql.SSCursor)
        await rows.execute(f"SELECT * FROM `{name}`")
        await _pour(name, rows, put)
        # Only after the last row: with the connection gone, closing it earlier
        # hides why (aiomysql raises AttributeError).
        await rows.close()


async def write(conn, directory: Path, label: str = "", hold: Optional[Backup] = None) -> Path:
    """One backup of what ``conn``, which holds LOCK, sees now. ``hold``: the
    one that is being restored, however old."""
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        for left in directory.glob(".sezam-*"):  # of a backup that was killed
            left.unlink()
        handle, name = tempfile.mkstemp(dir=directory, prefix=".sezam-")  # nobody else may read it
        os.close(handle)
    except OSError as exc:
        raise BackupError(f"cannot write to {directory.absolute()} ({exc}). Mount a directory there that "
                          "the server may write to, as compose.yaml does, or set SEZAM_BACKUP_DIR") from exc
    part = Path(name)
    try:
        async with conn.cursor() as cur:
            await cur.execute("SELECT SUM(DATA_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()")
            _make_room(directory, int((await cur.fetchone())[0] or 0), hold)
            await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            await cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
            made = time.time()
            try:
                head = await _describe(cur)
            except NotWhole as exc:
                if label != "-before-restore":
                    raise  # it would push the good ones out
                head = {"version": None, "whole": f"no: {exc}", "team": None, "instance": None, "next_seq": None}
            seen = hashlib.sha256()
            with open(part, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=3) as target:
                def put(line: bytes) -> None:
                    if _free(directory, part=2) < 0:
                        raise BackupError(f"the disk of {directory.absolute()} filled up while the backup was written")
                    target.write(line)
                    seen.update(line)

                put(_FIRST + json.dumps({"made": _stamp(made), **head}).encode() + b"\n")
                await _dump(conn, cur, put)
                target.write(_LAST + seen.hexdigest().encode() + b"\n")
                target.close()
                raw.flush()
                os.fsync(raw.fileno())
        await conn.rollback()
        verify(part)
        while (final := directory / f"sezam-{_stamp(made)}{label}.sql.gz").exists():
            made += 1
        part.rename(final)
        _sync_directory(directory)
    except OSError as exc:
        raise BackupError(f"cannot write to {directory.absolute()}: {exc}") from exc
    finally:
        part.unlink(missing_ok=True)
    found = backups(directory)
    for b in set(found) - _kept(found):
        if b != hold and b.path != final:  # whatever the rule says
            try:
                b.path.unlink()
            except OSError as exc:  # somebody protected it, say; the new one is good all the same
                logger.warning("The old backup %s stays: %s", b.path.name, exc)
    logger.info("Backup %s", final.name)
    return final


def _sync_directory(directory: Path) -> None:
    handle = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


async def before_upgrade(config: ServerConfig, version: int) -> None:
    """Once per database and version: after a step that stopped half-way the
    server comes here again, and the good backup is the one from before it."""
    directory = Path(config.backup_dir)
    async with alone(config, wait_s=600) as conn:
        if conn is None:
            raise BackupError("another backup, or a restore, does not end")
        async with conn.cursor() as cur:
            now = {"version": version, **await _identity(cur)}
        for b in backups(directory):
            head = b.head if b.label == "-before-upgrade" else None
            if head and now.items() <= head.items():
                return
        await write(conn, directory, "-before-upgrade")


# -- By itself ----------------------------------------------------------------

async def _take(config: ServerConfig, last: Optional[Backup]) -> None:
    async with alone(config) as conn:
        # Another worker is at it, or was: this one looks again.
        if conn is not None and newest(config.backup_dir) == last:
            await write(conn, Path(config.backup_dir))


async def _note(config: ServerConfig, wait_s: int = 0) -> bool:
    async with alone(config, wait_s) as conn:
        if conn is None:
            return False
        directory = Path(config.backup_dir)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        # First: a database that is older than the file gets the newer passwords
        # back, before the file takes what it holds for the last state.
        await team_changes.put_back(conn, team_changes.entries(directory))
        await team_changes.write_new(conn, directory)
        return True


async def _elsewhere(work) -> object:
    """In a thread with a loop of its own: requests go on meanwhile."""
    return await asyncio.to_thread(asyncio.run, work)


class Keeper:
    """What one worker remembers between two looks; all of it may be forgotten."""

    def __init__(self, db: "database.Database", config: ServerConfig):
        self.db, self.config = db, config
        self.noted: Optional[str] = None  # the team as the readable file knows it
        self.changed_at: Optional[float] = None  # when the team first differed from the last backup

    async def note(self) -> None:
        """Somebody changed his password: into the file before he is told so, if
        the disk lets it. The change does not depend on it: after NOTE_WAIT_S,
        or without room on the disk, the next look writes it."""
        self.noted = None  # the next look goes over the file again

        async def write() -> None:
            try:
                await _elsewhere(_note(self.config, NOTE_WAIT_S))
            except (NotWhole, *upgrade.FAILURES) as exc:
                logger.error("%s does not know the new password yet: %s", team_changes.FILE, exc)

        await asyncio.wait([asyncio.create_task(write())], timeout=NOTE_WAIT_S)

    async def look(self) -> None:
        async with self.db.transaction() as conn:
            async with conn.cursor() as cur:
                team = await team_changes.fingerprint(cur)
        if team is None:
            return  # a new, empty database: taken for the last good one, it would push those out
        # In a thread: a network disk that hangs must not hold the requests up.
        last = self.db.last_backup = await asyncio.to_thread(newest, self.config.backup_dir)
        if team != self.noted and await _elsewhere(_note(self.config)):
            self.noted = team
        if last is None or last.head["team"] == team:
            self.changed_at = None
        elif self.changed_at is None:
            self.changed_at = time.monotonic()
        if (last is None or time.time() - last.made >= DAY_S
                or (self.changed_at is not None and time.monotonic() - self.changed_at >= JOIN_S)):
            await _elsewhere(_take(self.config, last))


async def keep(db: "database.Database", config: ServerConfig) -> None:
    """The background task of every worker."""
    keeper = db.keeper = Keeper(db, config)
    pause = LOOK_EVERY_S
    while True:
        await asyncio.sleep(pause)
        if db.refusal is not None:
            return  # and the worker ends in a few minutes
        pause = LOOK_EVERY_S
        try:
            await keeper.look()
        except NotWhole as exc:  # found by the backup, not over the pool
            if db.refusal is None:
                db.refuse(exc)
        except upgrade.FAILURES as exc:
            hours = age_hours(db.last_backup)
            logger.critical("NO BACKUP: %s. %s. The server tries again in %d minutes", exc,
                            "There is none at all" if hours is None else f"The last good one is {hours} hours old",
                            RETRY_S // 60)
            pause = RETRY_S


# -- The operator's command ---------------------------------------------------

def table(directory) -> list[str]:
    lines = []
    for number, b in enumerate(reversed(backups(directory)), 1):
        head = b.head or {"whole": "no: it cannot be read"}
        marks = [head["whole"]] if head["whole"] != "yes" else [] if head["team"] else ["EMPTY: no account in it"]
        if b.from_the_future:
            marks.append("made while the clock was wrong, or it is wrong now")
        note = b.label.replace("-", " ") + "".join(f" [{mark}]" for mark in marks)
        lines.append(f"{number:3}  {when(b.made)}  {b.path.stat().st_size // 1024 + 1:9} kB  {b.path.name}{note}")
    return lines


async def _now(config: ServerConfig) -> Path:
    async with alone(config, wait_s=600) as conn:
        if conn is None:
            raise BackupError("another backup, or a restore, does not end")
        return await write(conn, Path(config.backup_dir))


def main(argv: Optional[list[str]] = None) -> int:
    from . import restore

    parser = argparse.ArgumentParser(prog="python -m server.app.backup", description="Backups of the Sezam server")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="the backups there are")
    commands.add_parser("now", help="make one more now")
    one = commands.add_parser("restore", help="put a backup in the place of the database")
    one.add_argument("file", nargs="?", help="its name in the list; asked for when it is not given")
    one.add_argument("--yes", action="store_true", help="do not ask")
    one.add_argument("--old-password", action="append", default=[], metavar="NAME",
                     help="NAME gets the password of the backup, not a newer one; may be given for several people")
    args = parser.parse_args(argv)
    config = ServerConfig.from_env()
    try:
        if args.command == "now":
            print(f"Made {asyncio.run(_now(config))}")
        elif args.command == "restore":
            restore.command(config, args.file, args.yes, args.old_password)
        else:
            print("\n".join(table(config.backup_dir)) or f"No backup in {Path(config.backup_dir).absolute()}.")
    except (NotWhole, *upgrade.FAILURES) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
