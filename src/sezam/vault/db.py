"""SQLite database management for local vault.

WAL mode, atomic writes (write to tmp → rename for backups).
"""

from __future__ import annotations

import itertools
import json
import os
import sqlite3
import threading
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from . import oplock, queued_base
from .inuse import InUseLock, VaultInUse
from .schema import (
    KEY_STORE_SQL,
    SCHEMA_SQL,
    SCHEMA_VERSION,
    UPGRADABLE_FROM,
    row_payload_hash,
)


class VaultSchemaRefused(RuntimeError):
    """The vault was written by a newer Sezam (review 526419e N3) or an older one
    (R11 part 3: one schema, nothing upgrades)."""


class VaultUnfinished(VaultSchemaRefused):
    """'sezam init' stopped before the vault was finished (review 13 of
    06c2adf, recommendation 3): before, it was refused as an older Sezam's
    and init answered "Vault already exists"."""

    def __init__(self) -> None:
        super().__init__(
            "This vault was never finished: creating it was interrupted. It holds no "
            "data; create the vault again ('sezam init' or the setup wizard), which "
            "sets this file aside."
        )


def _unfinished(conn: sqlite3.Connection) -> bool:
    """Vault.create writes root_node_id last; without it and with no entry and
    no folder but the root, creating the vault stopped half way."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "vault_meta" in tables and conn.execute(
        "SELECT 1 FROM vault_meta WHERE key = 'root_node_id'"
    ).fetchone():
        return False
    if "entries" in tables and conn.execute("SELECT 1 FROM entries LIMIT 1").fetchone():
        return False
    return "nodes" not in tables or conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] <= 1


def unfinished_vault(path: str | Path) -> bool:
    """True for a sezam.db an interrupted vault creation left behind."""
    path = Path(path)
    if not path.exists():
        return False
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    try:
        return _unfinished(conn)
    except sqlite3.DatabaseError:
        return False  # not a vault this decides on; nothing is set aside
    finally:
        conn.close()


def set_aside_unfinished(path: str | Path) -> Optional[Path]:
    """Rename an unfinished sezam.db (and its -wal/-shm) aside, never delete
    it; the name it got, or None when there was none."""
    path = Path(path)
    if not unfinished_vault(path):
        return None
    import time

    aside = path.with_name(f"{path.name}.unfinished-{time.strftime('%Y%m%dT%H%M%S')}")
    for suffix in ("-wal", "-shm"):
        part = Path(f"{path}{suffix}")
        if part.exists():
            part.replace(Path(f"{aside}{suffix}"))
    path.replace(aside)
    return aside


class VaultChangedElsewhere(RuntimeError):
    """Another process changed the vault's keys or account after this one opened it."""


class IdentityChangedElsewhere(VaultChangedElsewhere):
    """Another process bound the vault to another account id or keypair."""


# What a process loads at unlock and keeps in memory: the KEK, the keypair and
# its wrap, the account id, the key epoch and the server. A change of any of
# them gives the vault a new generation (docs/DESIGN_TEAM_LOG.md §8, H10).
GENERATION_META = "vault_generation"
GENERATION_KEYS = frozenset({
    "kek_dek_id", "argon2_salt", "argon2_params", "encrypted_keypair",
    "signing_pk", "encryption_pk", "user_id", "key_epoch", "server_url",
})

# INV-6 (docs/ROOT_CAUSE_PLAN.md, R15-P5): a push in one process read the
# outbox, sent it and cleared what it sent while another process queued rows
# and rewrote vault_meta keys (only four outbox kinds checked the lock). Every
# write to these tables is now made by a thread holding the vault lock:
# VaultDB takes it for each write statement and transaction, and TEMP
# triggers refuse one made around VaultDB (its raw connection).
# R1 (plan WP2): key_store too. Review C8: each table's triggers are made when
# it exists - one missing table (a copy not upgraded yet) left all without.
_ORDERED_TABLES = ("outbox", "vault_meta", "key_store")
# The AI kill switch (ai_access.disable) writes these without waiting for a
# sync: stopping an agent must not wait for the network (VaultDB.brake).
BRAKE_KEYS = frozenset({
    "ai_access_enabled", "ai_access_epoch", "ai_access_mac", "ai_access_audit_pending",
})
# SQLite write-lock wait of an ordinary statement, and of the kill switch's
# rows. R11-P0-5: the 'off' itself is the marker file next to the vault
# (ai_access.mark_off), so the rows wait no longer than other statements (60 s
# here kept 'sezam ai off' silent for a minute behind another program's
# transaction) and follow later when they cannot be written now.
BUSY_TIMEOUT_MS = 5000
BRAKE_BUSY_TIMEOUT_MS = 5000


def _busy_ms(ms: int) -> int:
    return int(oplock.capped(ms / 1000) * 1000)


def _order_triggers_sql(tables: Iterable[str] = _ORDERED_TABLES) -> str:
    triggers = []
    for table in tables:
        for op, keys in (("INSERT", ("NEW",)), ("UPDATE", ("OLD", "NEW")), ("DELETE", ("OLD",))):
            allowed = " AND ".join(
                f"sezam_write_ordered({row + '.key' if table == 'vault_meta' else 'NULL'})"
                for row in keys
            )
            triggers.append(
                f"CREATE TEMP TRIGGER IF NOT EXISTS inv6_{table}_{op.lower()} "
                f"BEFORE {op} ON main.{table} WHEN NOT ({allowed}) BEGIN "
                f"SELECT RAISE(ABORT, 'INV-6: {table} written without the vault lock'); END;"
            )
    return "\n".join(triggers)


def _statements(script: str) -> list[str]:
    """The statements of a DDL script, each complete (triggers included)."""
    out, current = [], ""
    for line in script.splitlines(keepends=True):
        current += line
        if sqlite3.complete_statement(current):
            if current.strip():
                out.append(current.strip())
            current = ""
    return out


def check_vault_schema(value: Optional[str]) -> None:
    """Refuse a vault of a schema other than this version's.

    A newer one: opening it anyway would read tables it misunderstands and
    write rows a newer Sezam then misreads. An older one (without the key:
    1): R11 part 3, nothing upgrades it; it is made again.
    """
    try:
        version = int(value) if value else 1
    except ValueError:
        version = None
    if version is None or version > SCHEMA_VERSION:
        raise VaultSchemaRefused(
            f"This vault has schema version {value}, this Sezam knows up to "
            f"{SCHEMA_VERSION}. Update Sezam to open it; nothing was changed."
        )
    if version < SCHEMA_VERSION and version != UPGRADABLE_FROM:
        raise VaultSchemaRefused(
            f"This vault was made by an older Sezam (schema version {version}; this "
            f"Sezam opens only {SCHEMA_VERSION}). Create the vault again; nothing was changed."
        )


class VaultDB:
    """SQLite database wrapper for sezam.db."""

    def __init__(self, path: str | Path, *, hold_in_use: bool = True):
        self.path = Path(path)
        self._conn: Optional[sqlite3.Connection] = None
        # Shared "in use" lock while open, so a snapshot restore cannot
        # replace the file under this process (lockout review M7).
        self._in_use = InUseLock(self.path) if hold_in_use else None
        self._savepoints = itertools.count(1)
        # The connection is shared across threads (check_same_thread=False).
        # Closing it while another thread is inside a statement crashes the
        # process (access violation), and lock() may come from any thread
        # (idle lock, 'sezam lock', ai_off) while e.g. the remote policy
        # poller writes. Statements and close() therefore take turns.
        self._guard = threading.RLock()
        self._txn_held = False  # the guard is held once more for an open transaction
        # Generations this connection may see: the one it pinned and the ones
        # it wrote itself (a rolled-back write leaves the pinned one stored).
        self._generations: set[Optional[str]] = set()
        self._txn_lock = None  # the vault lock held for the open transaction
        self._txn_owner: Optional[int] = None  # the thread whose transaction holds it
        self._local = threading.local()  # .brake: depth of brake() in this thread

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Database not open")
        return self._conn

    def open(self) -> None:
        """Open database connection with WAL mode."""
        if self._in_use is not None:
            self._in_use.acquire(exclusive=False, timeout=10.0)
        try:
            self._restrict_permissions()
            self._conn = sqlite3.connect(
                str(self.path),
                # Autocommit: every statement commits on its own. Multi-statement
                # writes must use begin()/commit() or transaction().
                isolation_level=None,
                check_same_thread=False,  # Vault unlocked in worker thread, used in main
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.create_function(
                "sezam_payload_hash", 2, row_payload_hash, deterministic=True
            )
            self._conn.create_function("sezam_write_ordered", 1, self._write_ordered)
            # Review C4: the one door to a kept key's wrap and binding, open
            # only in this connection, in the thread of a re-wrap (key_store_rewrap).
            self._conn.create_function("sezam_key_store_rewrap", 0, self._rewrapping_keys)
            if self._check_schema() == UPGRADABLE_FROM:
                self._upgrade_3_to_4()
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._restrict_permissions()
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute(f"PRAGMA busy_timeout={_busy_ms(BUSY_TIMEOUT_MS)}")
            self._guard_writes()
            self.pin_generation()
        except BaseException:
            self.close()
            raise

    def _restrict_permissions(self) -> None:
        """Owner-only vault directory and database files (POSIX).

        Review d615826: the vault directory and sezam.db were created with the
        umask (usually world-readable), so any local user could copy the
        wrapped keys for offline password guessing. A new sezam.db is created
        0600 before SQLite opens it (its -wal/-shm take the same mode), and an
        existing vault of this user is tightened on open.
        """
        if os.name == "nt":
            return  # the user profile's ACL applies
        directory = self.path.parent
        if directory.stat().st_uid == os.getuid():
            directory.chmod(0o700)
        if not self.path.exists():
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        for path in (self.path, Path(f"{self.path}-wal"), Path(f"{self.path}-shm")):
            try:
                info = path.stat()
            except FileNotFoundError:
                continue
            if info.st_uid == os.getuid() and info.st_mode & 0o077:
                path.chmod(0o600)

    def _check_schema(self) -> Optional[int]:
        """Before anything is written (review 526419e N3); a new file has no
        table. The version, when the vault has one."""
        try:
            row = self._conn.execute(
                "SELECT value FROM vault_meta WHERE key = 'schema_version'"
            ).fetchone()
        except sqlite3.OperationalError:
            return None
        if row is None and _unfinished(self._conn):
            raise VaultUnfinished()
        check_vault_schema(row[0] if row else None)
        return int(row[0]) if row else 1

    def _upgrade_3_to_4(self) -> None:
        """The one upgrade (schema.py, R1): add key_store and its triggers.

        Review C9: under the exclusive in-use lock, so no Sezam process that
        opened the vault as version 3 (a background sync) goes on pruning
        the mirror after it. DDL only, in one transaction; the keys are kept
        at the next unlock (key_store.backfill_if_due), which needs the KEK."""
        exclusive = None
        if self._in_use is not None:
            self._in_use.release()
            exclusive = InUseLock(self.path)
            try:
                exclusive.acquire(exclusive=True, timeout=10.0)
            except VaultInUse as exc:
                raise VaultSchemaRefused(
                    "This vault must be upgraded for this Sezam version, and another Sezam program "
                    "has it open. Close it and try again; nothing was changed."
                ) from exc
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            done = False
            try:
                if self._conn.execute(
                    "SELECT value FROM vault_meta WHERE key = 'schema_version'"
                ).fetchone()[0] == str(UPGRADABLE_FROM):
                    for statement in _statements(KEY_STORE_SQL):
                        self._conn.execute(statement)
                    self._conn.execute(
                        "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('schema_version', ?)",
                        (str(SCHEMA_VERSION),),
                    )
                    self._conn.execute(
                        "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('key_store_backfill_due', '1')"
                    )
                done = True
            finally:
                self._conn.execute("COMMIT" if done else "ROLLBACK")
        finally:
            if exclusive is not None:
                exclusive.release()
                self._in_use.acquire(exclusive=False, timeout=10.0)

    def _rewrapping_keys(self) -> bool:
        return getattr(self._local, "rewrap", 0) > 0

    @contextmanager
    def key_store_rewrap(self) -> Iterator[None]:
        """Review C4: in this thread, a kept key's wrap, KEK and binding may be
        written (key_store.rewrap, key_store._bind_once); nowhere else."""
        depth = getattr(self._local, "rewrap", 0)
        self._local.rewrap = depth + 1
        try:
            yield
        finally:
            self._local.rewrap = depth

    def close(self) -> None:
        """Close database connection."""
        with self._guard:
            if self._conn:
                self._conn.close()
                self._conn = None
            self._settle_transaction()
            if self._in_use is not None:
                self._in_use.release()

    def create_schema(self) -> None:
        """Create all tables and indexes."""
        self.conn.executescript(SCHEMA_SQL)
        self._guard_writes()
        self.set_meta("schema_version", str(SCHEMA_VERSION))

    def _guard_writes(self) -> None:
        """INV-6: the outbox and vault_meta refuse a write without the vault
        lock (this connection only; TEMP)."""
        tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        present = [table for table in _ORDERED_TABLES if table in tables]
        if present:
            self._conn.executescript(_order_triggers_sql(present))
        if set(queued_base.NEEDED_TABLES) <= tables:  # web-p7 review 7 B2
            self._conn.executescript(queued_base.TRIGGERS_SQL)

    def _write_ordered(self, key: Optional[str]) -> bool:
        return oplock.held_here(self.path) or (key in BRAKE_KEYS and self._braking())

    def _braking(self) -> bool:
        return getattr(self._local, "brake", 0) > 0

    @contextmanager
    def brake(self) -> Iterator[None]:
        """The AI kill switch writes BRAKE_KEYS in this thread without the
        vault lock, so 'sezam ai off' never waits for a sync; nothing else.

        It waits for SQLite's write lock up to BRAKE_BUSY_TIMEOUT_MS (less
        inside oplock.patience). The guard is held throughout, so no other
        thread's statement runs with its wait."""
        with self._guard:
            depth = getattr(self._local, "brake", 0)
            self._local.brake = depth + 1
            if depth == 0:
                self._conn.execute(f"PRAGMA busy_timeout={_busy_ms(BRAKE_BUSY_TIMEOUT_MS)}")
            try:
                yield
            finally:
                self._local.brake = depth
                if depth == 0 and self._conn is not None:
                    self._conn.execute(f"PRAGMA busy_timeout={_busy_ms(BUSY_TIMEOUT_MS)}")

    def in_own_transaction(self) -> bool:
        """This thread has a transaction open (it keeps the write lock to its end)."""
        return self._txn_owner == threading.get_ident()

    def _ordered(self, sql: str):
        """INV-6: the vault lock for a statement that writes, taken before
        the statement guard (the order every holder takes them in)."""
        if self._txn_owner == threading.get_ident() or self._braking():
            return nullcontext()  # this thread's transaction holds it (or the brake)
        if sql.lstrip()[:6].upper() in ("SELECT", "PRAGMA"):
            return nullcontext()
        return oplock.exclusive(self.path, implicit=True)

    def exists(self) -> bool:
        """Check if database file exists."""
        return self.path.exists()

    # -- vault_meta helpers --

    def get_meta(self, key: str) -> Optional[str]:
        row = self.fetchone("SELECT value FROM vault_meta WHERE key = ?", (key,))
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        if key not in GENERATION_KEYS:
            self._write_meta(key, value)
            return
        with self.transaction():
            if self.get_meta(key) == value:
                return
            self.require_generation()
            self._write_meta(key, value)
            from ..models import new_ulid

            generation = new_ulid()
            self._write_meta(GENERATION_META, generation)
            self._generations.add(generation)

    def _write_meta(self, key: str, value: str) -> None:
        self.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?, ?)",
            (key, value),
        )

    def _stored_generation(self) -> Optional[str]:
        try:
            return self.get_meta(GENERATION_META)
        except sqlite3.OperationalError:  # a new file before create_schema
            return None

    def pin_generation(self) -> None:
        """Take the vault's current generation as the one this process loaded."""
        self._generations = {self._stored_generation()}

    def require_generation(self) -> None:
        """Review a159e97 H10: the GUI or 'mcp-serve' stayed unlocked while
        another process changed the password, the keypair, the account id, the
        key epoch or the server. What it then wrote or synced used the state
        it had loaded: DEKs under a dead KEK, audit under a dead id, pushes to
        the old server. A process whose generation is no longer the vault's
        writes none of that."""
        if self._stored_generation() not in self._generations:
            raise VaultChangedElsewhere(
                "Another Sezam program changed this vault's password, keys, account "
                "or server; lock the vault and unlock it again."
            )

    def get_meta_json(self, key: str) -> Any:
        raw = self.get_meta(key)
        return json.loads(raw) if raw else None

    def set_meta_json(self, key: str, value: Any) -> None:
        self.set_meta(key, json.dumps(value, separators=(",", ":")))

    # -- Generic query helpers --

    def _check_held(self) -> None:
        # A marker cleared while this process slept: stop writing (review 526419e S1).
        if self._in_use is not None:
            self._in_use.ensure_held()

    @contextmanager
    def _patient(self) -> Iterator[None]:
        """Review 12 of d70aba5: inside oplock.patience (an agent's call) a
        statement waits for SQLite's write lock no longer than this thread's
        patience; the connection's own wait is set back after it (the brake
        sets its own). Called with the guard held."""
        wait = _busy_ms(BUSY_TIMEOUT_MS)
        if wait >= BUSY_TIMEOUT_MS or self._braking() or self._conn is None:
            yield
            return
        self._conn.execute(f"PRAGMA busy_timeout={wait}")
        try:
            yield
        finally:
            if self._conn is not None:
                self._conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._ordered(sql), self._guard:
            self._check_held()
            try:
                with self._patient():
                    return self.conn.execute(sql, params)
            finally:
                self._settle_transaction()

    def executemany(self, sql: str, params_list: list[tuple]) -> sqlite3.Cursor:
        with self._ordered(sql), self._guard:
            self._check_held()
            try:
                with self._patient():
                    return self.conn.executemany(sql, params_list)
            finally:
                self._settle_transaction()

    def _settle_transaction(self) -> None:
        """Review 1141a20 M-AI3: an open transaction (BEGIN, begin(), a
        savepoint) belongs to the thread that opened it. It keeps the guard
        until COMMIT/ROLLBACK, so no other thread's statement runs inside it
        and is committed or undone with it. Called with the guard held.

        INV-6: it keeps the vault lock too (the statement that opened it
        holds it already, unless it is the kill switch's)."""
        open_now = self._conn is not None and self._conn.in_transaction
        if open_now and not self._txn_held:
            self._guard.acquire()
            self._txn_held = True
            if not self._braking():
                lock = oplock.exclusive(self.path, implicit=True)
                lock.__enter__()
                self._txn_lock, self._txn_owner = lock, threading.get_ident()
        elif not open_now and self._txn_held:
            self._txn_held = False
            lock, self._txn_lock, self._txn_owner = self._txn_lock, None, None
            try:
                if lock is not None:
                    lock.__exit__(None, None, None)
            finally:
                self._guard.release()

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        with self._guard:
            return self.conn.execute(sql, params).fetchone()

    def fetchall(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._guard:
            return self.conn.execute(sql, params).fetchall()

    def begin(self) -> None:
        self.execute("BEGIN")

    def commit(self) -> None:
        self.execute("COMMIT")

    def rollback(self) -> None:
        self.execute("ROLLBACK")

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator[None]:
        """All-or-nothing block; nests inside an outer BEGIN via SAVEPOINT.

        ``immediate``: a block that reads and then writes takes the write
        lock first (BEGIN IMMEDIATE, waiting up to busy_timeout). Otherwise
        a commit of another connection between its read and its write
        fails the write at once, which busy_timeout does not retry.

        Review 1141a20 M-AI3: the block holds the statement guard to its end.
        The connection is shared, so another thread's statements ran inside
        this transaction (or nested a savepoint into it) and were undone with
        it."""
        with self._ordered("SAVEPOINT"), self._guard:
            with self._transaction(immediate):
                yield

    @contextmanager
    def _transaction(self, immediate: bool) -> Iterator[None]:
        if immediate and not self.conn.in_transaction:
            self.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.execute("ROLLBACK")
                raise
            self.execute("COMMIT")
            return
        name = f"sp_{next(self._savepoints)}"
        self.execute(f"SAVEPOINT {name}")
        try:
            yield
        except BaseException:
            self.execute(f"ROLLBACK TO {name}")
            self.execute(f"RELEASE {name}")
            raise
        self.execute(f"RELEASE {name}")

    # -- Backup (atomic write: copy to tmp → rename) --

    def backup(self, dest_path: str | Path) -> None:
        """Create an atomic backup of the database."""
        from ..securefile import private_temp_path, publish
        from .ai_access import off_in_copy

        dest = Path(dest_path)
        tmp = private_temp_path(dest)
        try:
            backup_conn = sqlite3.connect(str(tmp))
            try:
                with self._guard:
                    self.conn.backup(backup_conn)
                off_in_copy(backup_conn)
                # R11-P1-7: one self-contained file; read later, no -wal/-shm.
                backup_conn.execute("PRAGMA journal_mode=DELETE")
            finally:
                backup_conn.close()
            publish(tmp, dest)
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise

    def integrity_check(self) -> bool:
        """Run SQLite integrity check."""
        result = self.fetchone("PRAGMA integrity_check")
        return result[0] == "ok"
