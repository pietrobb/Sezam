"""Puts a backup in the place of the whole database (``backup.py restore``).

1. The backup is read through: complete, unchanged, whole, not of a newer Sezam
   nor of a trial version.
2. The service stops serving: its connections are ended, and ``Database._look``
   refuses every new one while this command holds RESTORE_LOCK_NAME.
3. The present database becomes one more backup, ``…-before-restore``.
4. The backup is poured into tables beside the present ones (``restoring__…``).
5. One RENAME TABLE takes the present tables away and puts those in their place.
   MariaDB does all of it or nothing, also when it is killed in the middle.
6. The upgrade steps the backup has not had, and the look of every start: who
   changed his password since the backup keeps the newer one, but not who was
   named with --old-password. If that fails, one more RENAME puts the database
   of before back.

Killed before 5, the server goes on with the old database; after it, with the
new one, and its next start finishes 6. What is left over (``restoring__…``,
``replaced__…``) is dropped by the next start or restore.
"""

from __future__ import annotations

import asyncio
import re
import sys
import time
from pathlib import Path
from typing import Callable, Collection

import pymysql

from . import backup, team_changes, upgrade, whole
from .backup import Backup, BackupError
from .config import ServerConfig
from .database import NEW, OLD, RESTORE_LOCK_NAME, SCHEMA_LOCK_NAME, Database, drop_leftovers, table_names
from .whole import NotWhole

# What the operator tells the people. The one place for it: step 4 of the plan
# (docs/ROOT_CAUSE_PLAN.md) puts its "new start" here.
AFTERWARDS = """What to do now:
1. On every device the app says that the server went back: confirm it (desktop: sezam pull --full-resync).
   What only that device still has is saved to a file first.
2. People whose account is newer than the backup: sezam server rejoin on the desktop, or Sync on the phone.
3. The admin repeats what the team changed since the backup. Whoever was removed since then is back in the
   team: remove them first.
More: docs/ZNAME_OBMEDZENIA.md, "Obnova servera po strate dát"."""
ANOTHER_PASSWORD = """If nobody knows the newer password of one of them, or a stranger chose it: restore the same backup
again and add --old-password NAME. Then the one of the backup opens the vault of NAME; all others keep theirs.
A stranger had the vault open: NAME then makes new keys as well (sezam rotate-identity)."""


def choose(directory, wanted: str | None, answer_to: Callable[[str], str]) -> Backup:
    found = backup.backups(directory)
    if not found:
        raise BackupError(f"there is no backup in {Path(directory).absolute()}")
    if wanted is None:
        print("\n".join(backup.table(directory)))
        wanted = answer_to("Which one (number)? ")
    if re.fullmatch(r"\d{1,6}", wanted) and 1 <= int(wanted) <= len(found):
        return found[-int(wanted)]
    for b in found:
        if b.path.name == Path(wanted).name:
            return b
    raise BackupError(f"there is no backup {wanted} in {Path(directory).absolute()}")


def check(b: Backup) -> None:
    """BackupError unless it may take the place of the database; nothing has been
    touched yet."""
    backup.verify(b.path)
    head = b.head
    if head is None:
        raise BackupError(f"{b.path.name} is no backup of this server")
    if head["whole"].startswith("no:"):
        raise BackupError(f"{b.path.name} holds a database that was not whole ({head['whole']}): "
                          "the server would not serve it. Choose another one")
    if head["version"] < upgrade.FIRST:
        raise BackupError(f"{b.path.name}: {whole.TRIAL}. {whole.START_NEW}")
    if head["version"] > upgrade.SCHEMA_VERSION:
        raise BackupError(f"{b.path.name} was made by a newer Sezam (version {head['version']}, this one knows "
                          f"up to {upgrade.SCHEMA_VERSION}). Start the newer Sezam and restore with it")


async def _connections(cur) -> set[int]:
    await cur.execute("SELECT ID FROM information_schema.PROCESSLIST WHERE DB = DATABASE() AND ID <> CONNECTION_ID()")
    return {row[0] for row in await cur.fetchall()}


async def _stop_service(cur) -> None:
    await cur.execute("SELECT GET_LOCK(%s, 0)", (RESTORE_LOCK_NAME,))
    if (await cur.fetchone())[0] != 1:
        raise BackupError("another restore is running")
    # Every later connection sees the lock before it serves anything; those
    # there are now end here, and what they had not committed is undone.
    others = await _connections(cur)
    for number in others:
        try:
            await cur.execute(f"KILL {int(number)}")
        except pymysql.err.MySQLError as exc:
            if exc.args[0] != 1094:  # gone by itself
                raise
    for _ in range(120):
        if not others & await _connections(cur):
            break
        await asyncio.sleep(0.5)
    else:
        raise BackupError("the service does not let go of the database. Stop it ('docker compose stop sezam-api') "
                          "and run this again")
    for name in (SCHEMA_LOCK_NAME, backup.LOCK):
        await cur.execute("SELECT GET_LOCK(%s, 60)", (name,))
        if (await cur.fetchone())[0] != 1:
            raise BackupError("the service still prepares the database; run this again in a minute")


def _beside(line: bytes) -> bytes:
    """A statement of the backup, for the tables beside the present ones."""
    if line in backup.SETTINGS:
        return line
    new = NEW.encode()
    if line.startswith(b"INSERT INTO `"):
        return b"INSERT INTO `" + new + line[len(b"INSERT INTO `"):]
    if line.startswith(b"CREATE TABLE `"):
        line = re.sub(rb"(CREATE TABLE|REFERENCES) `", rb"\1 `" + new, line)
        return re.sub(rb"CONSTRAINT `(\w+_ibfk_\d+)`", rb"CONSTRAINT `" + new + rb"\1`", line)
    raise BackupError("the backup holds a statement that is not one of a backup")


async def _swap(cur, away: str, into: str) -> None:
    """The present tables get the prefix ``away``, those with ``into`` lose it."""
    names = await table_names(cur)
    present = [name for name in names if not name.startswith((NEW, OLD))]
    coming = [name for name in names if name.startswith(into)]
    await cur.execute("RENAME TABLE " + ", ".join(
        [f"`{name}` TO `{away}{name}`" for name in present] + [f"`{name}` TO `{name[len(into):]}`" for name in coming]))


async def _accounts(cur, names: Collection[str]) -> set[str]:
    """Who is called so in the backup, which is not in its place yet."""
    await cur.execute(f"SELECT id, username FROM {NEW}users WHERE encrypted_keypair IS NOT NULL")
    there = {name: user_id for user_id, name in await cur.fetchall()}
    if unknown := [name for name in names if name not in there]:
        raise BackupError(f"the backup has no password of {', '.join(unknown)}. Nothing was changed. "
                          "Write the name as the restore shows it, without what is in the brackets")
    return {there[name] for name in names}


async def restore(config: ServerConfig, b: Backup, say: Callable[[str], None] = print,
                  old_password: Collection[str] = ()) -> None:
    check(b)
    directory = Path(config.backup_dir)
    db = Database(config)
    conn = await backup.connect(config)
    try:
        async with conn.cursor() as cur:
            await _stop_service(cur)
            say("The service does not serve now.")
            await drop_leftovers(cur)
            kept = None
            if await table_names(cur):
                try:
                    kept = await backup.write(conn, directory, "-before-restore", hold=b)
                except pymysql.err.MySQLError as exc:
                    raise BackupError(
                        f"the present database cannot be read, so it cannot be kept ({exc}). Nothing was changed. "
                        "Give MariaDB an empty volume (docs/TECHNICKA_DOKUMENTACIA.md, 16.7) and run this again") from exc
                say(f"The present database is kept as {kept.name}.")
                if Backup(kept, 0, "").head["whole"] == "yes":
                    try:  # a password changed a moment ago is in it, and nowhere else
                        await team_changes.write_new(conn, directory, settled=())
                    except OSError as exc:
                        say(f"{team_changes.FILE} may lack the last changes: {exc}")

            for line in backup.statements(b.path):
                await conn.query(_beside(line))
            named = await _accounts(cur, old_password)
            # Step 4 of the plan: "waiting for a new start" is written into
            # restoring__server_instance here. The server then never sees this
            # database without it.
            if kept is not None and (was := Backup(kept, 0, "").head)["next_seq"] is not None:
                await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1")
                if (await cur.fetchone())[0] != was["next_seq"]:
                    raise BackupError("something still writes to the database (an older Sezam?). Nothing was changed. "
                                      "Stop it ('docker compose stop sezam-api') and run this again")
            await _swap(cur, OLD, NEW)
            try:
                newer = await db.prepare(conn, cur, backed_up=True, keep=named)
                if named:  # their last line from now on, or the next start gives them the newer one
                    await team_changes.write_new(conn, directory, settled=named)
            except (NotWhole, *upgrade.FAILURES) as exc:
                await _swap(cur, NEW, OLD)
                await drop_leftovers(cur)
                raise BackupError(f"this backup cannot be served: {exc}. The database of before is back") from exc
            await drop_leftovers(cur)
            say(f"Restored: the database of {backup.when(b.made)}.")

            missing = await team_changes.lost(cur, team_changes.entries(directory), b.made)
            try:
                team_changes.append(
                    directory, [f"{backup.when(time.time())} the database was restored from {b.path.name}\n"])
            except OSError as exc:  # a full disk, say; the database is restored all the same
                say(f"{team_changes.FILE} does not say so: {exc}")
    finally:
        conn.close()
    if newer:
        say("\nThese people changed their password after that backup. The newer one opens their vault, the one "
            "of the backup does not:")
        for person in newer:
            say(f"  {person}")
        say(ANOTHER_PASSWORD)
    if named:
        say(f"\nThe password of the backup opens the vault again of: {', '.join(old_password)}. Whoever else knows it "
            "can open it too: change it.")
    if missing:
        say("\nThe team changed since that backup. The server does not know this any more:")
        for sentence in missing:
            say(f"  {sentence}")
    say(f"\n{AFTERWARDS}\n\n{whole.REPLACED}")


def command(config: ServerConfig, wanted: str | None, yes: bool, old_password: Collection[str] = ()) -> None:
    def answer_to(question: str) -> str:
        if not sys.stdin.isatty():
            raise BackupError("name the backup and add --yes (nobody is there to be asked)")
        return input(question).strip()

    b = choose(config.backup_dir, wanted, answer_to)
    print(f"The whole database will be the one of {backup.when(b.made)} ({b.path.name}). Everything newer goes: the present one "
          "is kept as one more backup.")
    if not yes and answer_to("Type yes to go on: ") != "yes":
        print("Nothing was changed.")
        return
    try:
        asyncio.run(restore(config, b, old_password=old_password))
    except pymysql.err.MySQLError as exc:
        raise BackupError(f"MariaDB does not answer as it should ({exc}). The database is the one of before or the "
                          "restored one, never a mix of both. Run this again when MariaDB runs") from exc
