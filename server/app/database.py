"""MariaDB database management — async via aiomysql.

Content-blind blob store (spec 4.2).
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import secrets
import weakref
import aiomysql
import pymysql
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Awaitable, Callable, Collection, Optional, TypeVar

from .config import ServerConfig
from .models.schemas import normalize_username
from . import upgrade, whole
from .whole import NotWhole

logger = logging.getLogger(__name__)

T = TypeVar("T")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id              VARCHAR(26) PRIMARY KEY,
    username        VARCHAR(255) UNIQUE NOT NULL,
    signing_pk      BLOB NOT NULL,
    encryption_pk   BLOB NOT NULL,
    key_fingerprint VARCHAR(64) NOT NULL,
    status          VARCHAR(10) NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending', 'active', 'revoked')),
    is_admin        TINYINT(1) NOT NULL DEFAULT 0,
    encrypted_keypair BLOB,
    argon2_salt     BLOB,
    auth_salt       BLOB,
    verify_salt     BLOB,
    auth_proof_hash VARCHAR(255),
    argon2_params   VARCHAR(255),
    token_epoch     INTEGER NOT NULL DEFAULT 0,
    recovery_locked TINYINT(1) NOT NULL DEFAULT 0,
    recovery_attempts INTEGER NOT NULL DEFAULT 0,
    recovery_attempts_hour INTEGER NOT NULL DEFAULT 0,
    last_recovery_attempt BIGINT,
    key_reset_until BIGINT NULL,
    key_reset_by    VARCHAR(26) NULL,
    recovery_trusted_nets TEXT NULL,
    recovery_unlock_hash VARCHAR(64) NULL,
    recovery_unlock_until BIGINT NULL,
    renamed_from    VARCHAR(255) NULL,
    created_at      BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS user_key_archives (
    id              VARCHAR(26) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    signing_pk      BINARY(32) NOT NULL,
    encryption_pk   BINARY(32) NOT NULL,
    key_fingerprint VARCHAR(64) NOT NULL,
    archived_at     BIGINT NOT NULL,
    successor_signing_pk BINARY(32) NULL,
    rotation_signature BINARY(64) NULL,
    authorization_signature BINARY(64) NULL,
    retired_seq     BIGINT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_uka_user_time (user_id, archived_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS user_key_material_archive (
    id                VARCHAR(26) PRIMARY KEY,
    user_id           VARCHAR(26) NOT NULL,
    key_epoch         INTEGER NOT NULL,
    encrypted_keypair BLOB NOT NULL,
    argon2_salt       BINARY(16),
    argon2_params     TEXT,
    auth_salt         BINARY(16),
    archived_at       BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_ukma_user_time (user_id, archived_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Goal #443: the object versions a retired identity key still vouches for,
-- each list signed by the key that was the account's current one (clients
-- count only the lists of today's key, src/sezam/key_vouchers.py).
CREATE TABLE IF NOT EXISTS key_vouchers (
    id              VARCHAR(26) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    signing_pk      BINARY(32) NOT NULL,
    entries         LONGTEXT NOT NULL,
    signature       BINARY(64) NOT NULL,
    created_at      BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_kv_user_key (user_id, signing_pk),
    UNIQUE KEY uq_kv_list (user_id, signing_pk, signature)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS vault_objects (
    id              VARCHAR(26) PRIMARY KEY,
    object_type     VARCHAR(20) NOT NULL,
    payload         LONGBLOB NOT NULL,
    owner_id        VARCHAR(26) NOT NULL,
    write_policy    VARCHAR(16) NOT NULL DEFAULT 'owner_only',
    access_level    VARCHAR(5),
    dek_scope       VARCHAR(8) NULL,
    target_user_id  VARCHAR(26),
    FOREIGN KEY (owner_id) REFERENCES users(id),
    FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE,
    parent_ref      VARCHAR(26),
    version         INTEGER NOT NULL DEFAULT 1,
    commit_seq      BIGINT,
    is_deleted      TINYINT(1) NOT NULL DEFAULT 0,
    payload_hash    VARCHAR(64) NOT NULL,
    client_signature BLOB,
    signature_user_id VARCHAR(26),
    FOREIGN KEY (signature_user_id) REFERENCES users(id),
    modified_at     BIGINT NOT NULL,
    INDEX idx_vo_type (object_type),
    INDEX idx_vo_owner (owner_id),
    INDEX idx_vo_target (target_user_id),
    INDEX idx_vo_parent (parent_ref),
    INDEX idx_vo_modified (modified_at),
    INDEX idx_vo_commit_seq (commit_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS shared_links (
    id              VARCHAR(43) PRIMARY KEY,
    encrypted_blob  LONGBLOB NOT NULL,
    created_by      VARCHAR(26) NOT NULL,
    FOREIGN KEY (created_by) REFERENCES users(id),
    created_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL,
    max_views       INTEGER NOT NULL DEFAULT 1,
    view_count      INTEGER NOT NULL DEFAULT 0,
    pin_hash        VARCHAR(255),
    pin_attempts    INTEGER NOT NULL DEFAULT 0,
    is_locked       TINYINT(1) NOT NULL DEFAULT 0,
    notify_on_view  TINYINT(1) NOT NULL DEFAULT 1,
    INDEX idx_shares_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS share_views (
    id              VARCHAR(26) PRIMARY KEY,
    share_id        VARCHAR(43) NOT NULL,
    viewed_at       BIGINT NOT NULL,
    viewer_ip_hmac  VARCHAR(64),
    user_agent_hmac VARCHAR(64),
    owner_id        VARCHAR(26),
    notification_pending TINYINT(1) NOT NULL DEFAULT 0,
    FOREIGN KEY (share_id) REFERENCES shared_links(id) ON DELETE CASCADE,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_share_notifications (owner_id, notification_pending)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS share_pin_rate_limits (
    ip_hmac           VARCHAR(64) PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    failure_count     INTEGER NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS server_audit (
    id              VARCHAR(26) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id),
    action          VARCHAR(50) NOT NULL,
    timestamp       BIGINT NOT NULL,
    request_hash    VARCHAR(64),
    commit_seq_range TEXT,
    client_signature BLOB NOT NULL,
    client_ip       VARCHAR(45),
    INDEX idx_sa_time (timestamp),
    INDEX idx_sa_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS provisioning_tokens (
    token_hash      VARCHAR(64) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id),
    created_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL,
    is_used         TINYINT(1) NOT NULL DEFAULT 0,
    INDEX idx_prov_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS invitation_tokens (
    token_hash      VARCHAR(64) PRIMARY KEY,
    created_by      VARCHAR(26) NOT NULL,
    FOREIGN KEY (created_by) REFERENCES users(id),
    created_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL,
    is_used         TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS spent_challenges (
    challenge_hash  VARCHAR(64) PRIMARY KEY,
    used_at         BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS auth_challenge_limits (
    user_id         VARCHAR(26) PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    issue_count     INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS org_recovery_rate_limits (
    ip_hmac           VARCHAR(64) PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    attempt_count     INTEGER NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS recovery_name_limits (
    name_hmac               VARCHAR(64) PRIMARY KEY,
    recovery_attempts       INTEGER NOT NULL DEFAULT 0,
    recovery_attempts_hour  INTEGER NOT NULL DEFAULT 0,
    last_recovery_attempt   BIGINT NULL,
    recovery_locked         TINYINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- A locked name verifies one proof per window from each network (auth.py).
CREATE TABLE IF NOT EXISTS recovery_probe_slots (
    slot_key VARCHAR(64) PRIMARY KEY,
    probe_at BIGINT NOT NULL,
    INDEX idx_probe_at (probe_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- ... and at most recovery_locked_probes_per_window from all networks
-- together (capability run 85), keyed by the name's limit id.
CREATE TABLE IF NOT EXISTS recovery_name_rations (
    limit_id          VARCHAR(64) PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    checked_count     INTEGER NOT NULL DEFAULT 0,
    INDEX idx_window_started_at (window_started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS recovery_ip_limits (
    ip_hmac           VARCHAR(64) PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    failure_count     INTEGER NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_hash      VARCHAR(64) PRIMARY KEY,
    revoked_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS write_acl (
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    node_id         VARCHAR(26) NOT NULL,
    granted_at      BIGINT NOT NULL,
    PRIMARY KEY (user_id, node_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- One row, locked by every push. log_seq, log_hash: the last record of
-- team_log, moved with it (app/whole.py). gc_floor_seq: up to here a server
-- before step 4.1 cleared deleted items away. Nothing moves it any more, nor
-- the clock it went by (gc_clock_*). All of it goes with step 4.7.
CREATE TABLE IF NOT EXISTS commit_counter (
    id              INTEGER PRIMARY KEY DEFAULT 1,
    next_seq        BIGINT NOT NULL DEFAULT 1,
    gc_floor_seq    BIGINT NOT NULL DEFAULT 0,
    gc_clock_ms     BIGINT NOT NULL DEFAULT 0,
    gc_clock_wall_ms BIGINT NOT NULL DEFAULT 0,
    log_seq         BIGINT NOT NULL DEFAULT -1,
    log_hash        VARCHAR(64) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- A random token per push transaction (stateful test SM7). A server restored
-- from a backup hands out the same commit_seq again, under a new token: a
-- device whose checkpoint names the old token knows the server went back
-- even when other devices have since pushed the head past its checkpoint.
-- They stay (one per push), also below gc_floor_seq: a device anchored there
-- must still be told apart from one the server lost commits for.
CREATE TABLE IF NOT EXISTS commit_log (
    last_seq        BIGINT PRIMARY KEY,
    first_seq       BIGINT NOT NULL,
    token           CHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Folders and entries a server before step 4.1 cleared away 90 days after
-- they were deleted: their last version and payload hash stay, so the same (id, version) never names other content. A write
-- to a collected id builds on this row (docs/SYNC_SINGLE_SOURCE.md point 1).
CREATE TABLE IF NOT EXISTS collected_objects (
    id              VARCHAR(26) PRIMARY KEY,
    version         INTEGER NOT NULL,
    payload_hash    VARCHAR(64) NOT NULL,
    commit_seq      BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS sync_state (
    user_id         VARCHAR(26) PRIMARY KEY,
    FOREIGN KEY (user_id) REFERENCES users(id),
    last_push_seq   BIGINT NOT NULL DEFAULT 0,
    last_pull_seq   BIGINT NOT NULL DEFAULT 0,
    last_activity   BIGINT NOT NULL DEFAULT 0,
    key_epoch       INTEGER NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Remote AI kill switch: the owner's latest signed {enabled, epoch}. The
-- server only relays it, brokers verify it against their local key.
-- (No semicolons in comments: SCHEMA_SQL is split on them.)
CREATE TABLE IF NOT EXISTS ai_policies (
    user_id         VARCHAR(26) PRIMARY KEY,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    enabled         TINYINT(1) NOT NULL,
    epoch           BIGINT NOT NULL,
    signature       BINARY(64) NOT NULL,
    updated_at      BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Review c78fd19 R13-11: the highest 'off' epoch a vault's broker saw, so a
-- saved 'on' written back into the vault file does not count after a
-- restart. Opaque here: anchor_key and mac are keyed by the vault's KEK.
CREATE TABLE IF NOT EXISTS ai_anchors (
    anchor_key      CHAR(64) PRIMARY KEY,
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    epoch           BIGINT NOT NULL,
    mac             CHAR(64) NOT NULL,
    updated_at      BIGINT NOT NULL,
    INDEX idx_ai_anchors_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Parts of an all-or-nothing push too big for one request (review d150605
-- #3). The push that names the batch applies them and deletes them.
CREATE TABLE IF NOT EXISTS sync_staged_objects (
    user_id         VARCHAR(26) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    batch_id        VARCHAR(26) NOT NULL,
    idx             INTEGER NOT NULL,
    object_json     LONGTEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    created_at      BIGINT NOT NULL,
    PRIMARY KEY (user_id, batch_id, idx)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- One staged push or stage request per account at a time, across workers
-- (review 7c10379 H7). A claim older than its TTL is taken over.
CREATE TABLE IF NOT EXISTS sync_push_claims (
    user_id         VARCHAR(26) PRIMARY KEY,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    claim_id        CHAR(32) NOT NULL,
    claimed_at      BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- One staged push held in memory server-wide at a time (review a159e97).
CREATE TABLE IF NOT EXISTS sync_staged_gate (
    id              INTEGER PRIMARY KEY,
    claim_id        CHAR(32) NOT NULL,
    claimed_at      BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Accounts waiting for the staged gate, served in order of arrival (review
-- 1141a20 R9-F). A waiter refreshes seen_at while it polls, and one that
-- stopped (its worker died) is dropped.
CREATE TABLE IF NOT EXISTS sync_staged_queue (
    user_id         VARCHAR(26) PRIMARY KEY,
    claim_id        CHAR(32) NOT NULL,
    queued_at       BIGINT NOT NULL,
    seen_at         BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

CREATE TABLE IF NOT EXISTS org_recovery_blobs (
    id              INTEGER PRIMARY KEY DEFAULT 1,
    wrapped_kek     LONGBLOB NOT NULL,
    recovery_signing_pk BINARY(32) NOT NULL,
    threshold       INTEGER NOT NULL DEFAULT 3,
    total_shares    INTEGER NOT NULL DEFAULT 5,
    created_by      VARCHAR(26) NOT NULL,
    created_at      BIGINT NOT NULL,
    key_epoch       BIGINT NULL,
    log_seq         BIGINT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- What this database is. instance_id: a random id, the JWT key is derived
-- from it (review 7c10379). schema_version: app/upgrade.py.
CREATE TABLE IF NOT EXISTS server_instance (
    id              INTEGER PRIMARY KEY DEFAULT 1,
    instance_id     BINARY(32) NOT NULL,
    schema_version  INTEGER NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;

-- Signed team log (docs/DESIGN_TEAM_LOG.md): appended only onto the head.
CREATE TABLE IF NOT EXISTS team_log (
    seq             BIGINT PRIMARY KEY,
    prev            CHAR(64) NOT NULL,
    hash            CHAR(64) NOT NULL UNIQUE,
    body            TEXT NOT NULL,
    sig             CHAR(128) NOT NULL,
    author          VARCHAR(26) NOT NULL,
    created_at      BIGINT NOT NULL,
    INDEX idx_team_log_author (author)
) ENGINE=InnoDB DEFAULT CHARSET=ascii;
"""

SCHEMA_COLLATION = "utf8mb4_uca1400_ai_ci"


_SIZED = ("char", "varchar", "binary", "varbinary")


def _schema_shape(sql: str) -> dict[str, tuple[dict[str, tuple], frozenset[str]]]:
    """Each table's columns, as (DATA_TYPE, CHARACTER_MAXIMUM_LENGTH,
    IS_NULLABLE) the way information_schema reports them, and named indexes,
    as SCHEMA_SQL declares them."""
    shape = {}
    for statement in sql.split(";"):
        found = re.search(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*)\)", statement, re.S)
        if not found:
            continue
        columns, indexes, primary = {}, set(), set()
        for line in found.group(2).splitlines():
            line = line.strip().rstrip(",")
            words = line.split()
            if not words or words[0].startswith(("FOREIGN", "CHECK")):
                continue
            if words[0] == "PRIMARY":
                primary.update(n.strip() for n in re.search(r"\((.*)\)", line).group(1).split(","))
            elif words[0] == "INDEX":
                indexes.add(words[1])
            elif words[0] == "UNIQUE":
                indexes.add(words[2])
            else:
                kind, size = re.match(r"([A-Za-z]+)(?:\((\d+)\))?", words[1]).groups()
                kind = {"integer": "int"}.get(kind.lower(), kind.lower())
                columns[words[0]] = [
                    kind, int(size) if kind in _SIZED else None,
                    "NOT NULL" not in line and "PRIMARY KEY" not in line,
                ]
        for name in primary:
            columns[name][2] = False
        shape[found.group(1)] = ({c: tuple(v) for c, v in columns.items()}, frozenset(indexes))
    return shape


SCHEMA_SHAPE = _schema_shape(SCHEMA_SQL)


def _column_text(column: tuple) -> str:
    kind, size, nullable = column
    return f"{kind}{f'({size})' if size else ''}{'' if nullable else ' NOT NULL'}"


async def all_tables(cur) -> tuple[dict[str, dict[str, tuple]], set[str]]:
    """The columns of every table there is, and the collations its text has."""
    await cur.execute(
        "SELECT TABLE_NAME, COLUMN_NAME, COLLATION_NAME, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, "
        "IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()"
    )
    tables: dict[str, dict[str, tuple]] = {}
    collations = set()
    for table, column, collation, kind, size, nullable in await cur.fetchall():
        kind = kind.lower()
        tables.setdefault(table, {})[column] = (
            kind, int(size) if kind in _SIZED and size is not None else None, nullable == "YES",
        )
        if collation and collation.startswith("utf8mb4"):
            collations.add(collation)
    return tables, collations


async def _lacking(cur) -> list[str]:
    """What the database lacks of SCHEMA_SQL."""
    tables, collations = await all_tables(cur)
    await cur.execute(
        "SELECT TABLE_NAME, INDEX_NAME FROM information_schema.STATISTICS "
        "WHERE TABLE_SCHEMA = DATABASE()"
    )
    indexes = {(table, index) for table, index in await cur.fetchall()}
    lacking = [f"collation {c}" for c in sorted(collations - {SCHEMA_COLLATION})]
    for table, (wanted_columns, wanted_indexes) in SCHEMA_SHAPE.items():
        if table not in tables:
            lacking.append(f"table {table}")
            continue
        for column, wanted in sorted(wanted_columns.items()):
            have = tables[table].get(column)
            if have is None:
                lacking.append(f"{table}.{column}")
            elif have != wanted:
                lacking.append(f"{table}.{column} as {_column_text(wanted)}, not {_column_text(have)}")
        lacking += [f"index {table}.{i}" for i in sorted(wanted_indexes) if (table, i) not in indexes]
    return lacking


async def look(cur) -> tuple[bytes, int, Optional[tuple]]:
    """Id and version of a whole database, in this transaction, and what
    whole.check found after the recorded end. NotWhole when it is not whole."""
    if lacking := await _lacking(cur):
        raise NotWhole(f"the database lacks {', '.join(lacking)}")
    await cur.execute("SELECT instance_id, schema_version FROM server_instance WHERE id = 1")
    row = await cur.fetchone()
    if row is None:
        raise NotWhole("server_instance has lost its row")
    return bytes(row[0]), row[1], await whole.check(cur)


async def table_names(cur) -> list[str]:
    """Without the views somebody made for himself: no backup holds them."""
    await cur.execute("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'")
    return sorted(row[0] for row in await cur.fetchall())


async def drop_leftovers(cur) -> None:
    """The tables of a restore that did not end. Under SCHEMA_LOCK_NAME, which
    a running one holds too."""
    if left := [name for name in await table_names(cur) if name.startswith((NEW, OLD))]:
        await cur.execute("SET FOREIGN_KEY_CHECKS = 0")
        await cur.execute("DROP TABLE IF EXISTS " + ", ".join(f"`{name}`" for name in left))
        await cur.execute("SET FOREIGN_KEY_CHECKS = 1")


async def _create_tables(cur, tables: dict[str, dict]) -> None:
    """The tables of a new database, or the rest of them: a server killed
    while it made them left some, all empty (review 13 of 06c2adf, rec. 3).
    Rows in one of them mean that ``server_instance`` was lost, not that it was
    never written."""
    for table in sorted(tables.keys() & SCHEMA_SHAPE.keys()):
        await cur.execute(f"SELECT 1 FROM {table} LIMIT 1")
        if await cur.fetchone():
            raise NotWhole(f"server_instance has lost its row, while {table} has data")
    await cur.execute("SHOW COLLATION LIKE %s", (SCHEMA_COLLATION,))
    if not await cur.fetchall():
        raise NotWhole(f"the database server has no {SCHEMA_COLLATION} collation",
                       "A Sezam database needs MariaDB 10.10 or later (compose.yaml has 11.8).")
    for statement in SCHEMA_SQL.split(";"):
        if statement.strip():
            await cur.execute(statement.strip())


async def _username_taken(cur, username: str, user_id: str) -> bool:
    await cur.execute(
        "SELECT COUNT(*) FROM users WHERE username = %s AND id <> %s",
        (username, user_id),
    )
    row = await cur.fetchone()
    return bool(row and row[0])


async def trim_stored_usernames(cur) -> None:
    """Lockout review N3: requests normalize the username (schemas.
    normalize_username: trimmed, NFC), so an account stored as " alice",
    "alice\\u00a0" or an NFD "Šimon" before that would no longer be reachable.
    Rename it to the normalized name. The filter runs here, not as a SQL
    REGEXP: MariaDB's [[:space:]] misses NBSP and the other Unicode spaces.

    Review 688edcb N3: if another account already holds the normalized name
    (every login reaches that one), the older account gets "<name>-2" (-3, ...)
    instead of staying under a name no request can reach any more; the log
    says which name its user now logs in with.

    Review e4cd15a (low): its devices still held the old name, and their
    logins reached the other account. The account records it in
    renamed_from; /auth/verify signs a login under that name in when the
    renamed account's key signed it and answers the current name, which
    the devices store."""
    await cur.execute("SELECT id, username FROM users")
    for user_id, username in await cur.fetchall():
        normalized = normalize_username(username)
        if not normalized or normalized == username:
            continue
        target = normalized
        suffix = 1
        while await _username_taken(cur, target, user_id):
            suffix += 1
            target = f"{normalized}-{suffix}"
        if target != normalized:
            logger.warning(
                "Account %s renamed to %r: its normalized name %r belongs to "
                "another account; its user now logs in as %r",
                user_id, target, normalized, target,
            )
            await cur.execute(
                "UPDATE users SET username = %s, renamed_from = %s WHERE id = %s",
                (target, normalized, user_id),
            )
            continue
        await cur.execute("UPDATE users SET username = %s WHERE id = %s", (target, user_id))


SCHEMA_LOCK_NAME = "sezam_schema_migration"
# No database selected, unknown column, no such table: dropped under a running server.
SHAPE_ERRORS = frozenset({1046, 1054, 1146})
MAINTENANCE_LOCK_NAME = "sezam_periodic_maintenance"
RESTORE_LOCK_NAME = "sezam_restore"
FILE_WAIT_S = 10  # for a disk that hangs, at the start
# Tables of a restore on their way in and out (app/restore.py).
NEW, OLD = "restoring__", "replaced__"


class Database:
    """Async MariaDB connection pool."""

    def __init__(self, config: ServerConfig):
        self._config = config
        self._pool: Optional[aiomysql.Pool] = None
        self._maintenance_conn: Optional[aiomysql.Connection] = None
        self.instance_id: Optional[bytes] = None  # set by create_schema
        # Why this worker serves nothing any more, until it is started again.
        self.refusal: Optional[NotWhole] = None
        self.last_backup = None  # the last good one the background task saw (app/backup.py)
        self.keeper = None  # that task, once it runs
        # Connections over which the database was found whole.
        self._seen_whole: weakref.WeakSet[aiomysql.Connection] = weakref.WeakSet()

    async def connect(self) -> None:
        self._pool = await aiomysql.create_pool(
            host=self._config.db_host,
            port=self._config.db_port,
            user=self._config.db_user,
            password=self._config.db_password,
            db=self._config.db_name,
            charset="utf8mb4",
            autocommit=True,
            # Out-of-range or too-long values must fail, never be truncated,
            # whatever sql_mode the server was configured with.
            init_command="SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES')",
            minsize=2,
            maxsize=10,
        )

    async def close(self) -> None:
        self._drop_maintenance_conn()
        if self._pool:
            self._pool.close()
            await self._pool.wait_closed()

    async def create_schema(self) -> None:
        """At the start: the tables of a new database, or the upgrade of an
        older one (app/upgrade.py), and the look whether it is whole. Raises
        NotWhole, logged, and refuses from then on, when it must not be served."""
        try:
            async with self._connection() as conn:
                async with conn.cursor() as cur:
                    # Every worker calls this; one works, the others wait for it
                    # (a dead one lets go of the lock with its connection).
                    await cur.execute("SELECT GET_LOCK(%s, 60)", (SCHEMA_LOCK_NAME,))
                    while (await cur.fetchone() or [0])[0] != 1:
                        logger.info("Waiting for the worker that prepares the database")
                        await cur.execute("SELECT GET_LOCK(%s, 60)", (SCHEMA_LOCK_NAME,))
                    try:
                        await self.prepare(conn, cur)
                    finally:
                        await cur.execute("SELECT RELEASE_LOCK(%s)", (SCHEMA_LOCK_NAME,))
        except NotWhole as exc:
            self.refuse(exc)
            raise

    async def prepare(self, conn, cur, backed_up: bool = False, keep: Collection[str] = ()) -> list[str]:
        """Under SCHEMA_LOCK_NAME. ``backed_up``: it was just read from a backup.
        Returns who got back a newer password than the one in it; the accounts
        ``keep`` keep that one."""
        await self._bring_up_to_date(conn, cur, backed_up)
        moved = await self._look(conn)
        if moved is not None:
            await whole.move_end(cur, *moved)
        await trim_stored_usernames(cur)
        return await self._newer_logins(conn, keep)

    async def _newer_logins(self, conn, keep: Collection[str]) -> list[str]:
        """Somebody may have put the database back, with the command or without
        it (an image of the disk). The server also starts when the file cannot
        be read, or its disk hangs: then the background task does this later."""
        from . import team_changes

        try:
            lines = await asyncio.wait_for(
                asyncio.to_thread(team_changes.entries, self._config.backup_dir), FILE_WAIT_S)
            return await team_changes.put_back(conn, [line for line in lines if line[1].get("account") not in keep])
        except (OSError, pymysql.err.MySQLError) as exc:
            logger.error("Whether %s knows a newer password could not be seen yet: %s", team_changes.FILE, exc)
            return []

    async def _bring_up_to_date(self, conn, cur, backed_up: bool) -> None:
        tables, _ = await all_tables(cur)
        version = await upgrade.version_of(cur, tables)
        if version is not None and version > upgrade.SCHEMA_VERSION:
            raise NotWhole(f"a newer Sezam made this database (version {version}, this one knows up to "
                           f"{upgrade.SCHEMA_VERSION})", whole.NEWER)
        if not backed_up:  # a restore still needs them; a database that is refused stays as it is
            await drop_leftovers(cur)
        if version == upgrade.SCHEMA_VERSION:
            return
        if version is None:
            await _create_tables(cur, tables)
        elif lost := sorted(SCHEMA_SHAPE.keys() - tables.keys() - upgrade.new_tables(version)):
            raise NotWhole(f"the database lacks table {', '.join(lost)}")
        try:
            if version is not None and not backed_up:
                await upgrade.backup_before_upgrade(self._config, version)
            await upgrade.run_steps(cur, version or upgrade.FIRST)
        except upgrade.FAILURES as exc:
            raise NotWhole(f"the upgrade from version {version or upgrade.FIRST} stopped: {exc}", whole.STOPPED) from exc
        if version is None:
            if await _lacking(cur):
                raise NotWhole("another version of Sezam began this database and never finished it; it holds nothing",
                               whole.START_NEW)
            # Last, together: with this row the database is a finished one.
            await conn.begin()
            await cur.execute("INSERT IGNORE INTO commit_counter (id, next_seq, gc_floor_seq) VALUES (1, 1, 0)")
            await cur.execute(
                "INSERT INTO server_instance (id, instance_id, schema_version) VALUES (1, %s, %s)",
                (secrets.token_bytes(32), upgrade.SCHEMA_VERSION))
            await conn.commit()

    async def _look(self, conn) -> Optional[tuple]:
        """Is the database behind this connection whole, and the one this worker
        started on? Before anything is served over it (app/whole.py)."""
        await conn.begin()
        try:
            async with conn.cursor() as cur:
                # The lock goes with the command that restores (app/restore.py).
                await cur.execute("SELECT IS_USED_LOCK(%s) <> CONNECTION_ID()", (RESTORE_LOCK_NAME,))
                if (await cur.fetchone())[0]:
                    raise NotWhole("a backup is being restored", whole.REPLACED)
                *found, moved = await look(cur)
                if self.instance_id is not None and found != [self.instance_id, upgrade.SCHEMA_VERSION]:
                    raise NotWhole("the database was replaced by another one while the server ran", whole.REPLACED)
        finally:
            await conn.rollback()
        self.instance_id = found[0]
        self._seen_whole.add(conn)
        return moved

    def require_whole(self) -> None:
        if self.refusal is not None:
            raise NotWhole(self.refusal.reason, self.refusal.way_out)

    def refuse(self, why: NotWhole) -> None:
        self.refusal = why
        logger.critical("SEZAM DOES NOT SERVE: %s.\n%s", why.reason, why.way_out)

    async def hold_maintenance_lock(self) -> bool:
        """Return True while this worker is the single maintenance runner.

        The MariaDB named lock lives as long as the dedicated connection that
        took it, so if the leading worker dies another one takes over on its
        next attempt.
        """
        assert self._pool is not None, "Database not connected"
        if self._maintenance_conn is not None:
            try:
                async with self._maintenance_conn.cursor() as cur:
                    await cur.execute(
                        "SELECT IS_USED_LOCK(%s) = CONNECTION_ID()",
                        (MAINTENANCE_LOCK_NAME,),
                    )
                    row = await cur.fetchone()
                if row and row[0] == 1:
                    return True
            except Exception:
                logger.warning("Maintenance lock connection lost; reacquiring", exc_info=True)
            self._drop_maintenance_conn()
        conn = await self._pool.acquire()
        try:
            async with conn.cursor() as cur:
                await cur.execute("SELECT GET_LOCK(%s, 0)", (MAINTENANCE_LOCK_NAME,))
                row = await cur.fetchone()
        except Exception:
            self._pool.release(conn)
            raise
        if row and row[0] == 1:
            self._maintenance_conn = conn
            return True
        self._pool.release(conn)
        return False

    def _drop_maintenance_conn(self) -> None:
        conn, self._maintenance_conn = self._maintenance_conn, None
        if conn is not None and self._pool is not None:
            conn.close()  # closing the session releases the named lock
            self._pool.release(conn)

    def pool_exhausted(self) -> bool:
        """Every connection of the pool is in use (busy, or wedged)."""
        pool = self._pool
        return pool is not None and pool.freesize == 0 and pool.size >= pool.maxsize

    async def ping_outside_pool(self, timeout: float) -> None:
        """SELECT 1 over a connection of its own: does the database answer?"""
        conn = await aiomysql.connect(
            host=self._config.db_host,
            port=self._config.db_port,
            user=self._config.db_user,
            password=self._config.db_password,
            db=self._config.db_name,
            connect_timeout=timeout,
        )
        try:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
                await cur.fetchone()
        finally:
            conn.close()

    @asynccontextmanager
    async def _connection(self) -> AsyncGenerator[aiomysql.Connection, None]:
        assert self._pool is not None, "Database not connected"
        conn = await self._pool.acquire()
        try:
            yield conn
        finally:
            self._pool.release(conn)

    @asynccontextmanager
    async def acquire(self) -> AsyncGenerator[aiomysql.Connection, None]:
        """A connection to a whole database; NotWhole (503) when it is not."""
        self.require_whole()
        async with self._connection() as conn:
            if conn not in self._seen_whole:  # new: MariaDB may have come back with other data
                try:
                    await self._look(conn)
                except NotWhole as exc:
                    self.refuse(exc)
                    raise
            try:
                yield conn
            except pymysql.err.MySQLError as exc:
                if exc.args and exc.args[0] in SHAPE_ERRORS:
                    self._seen_whole.discard(conn)  # look again before the next use
                raise

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[aiomysql.Connection, None]:
        """Acquire connection with explicit transaction (BEGIN/COMMIT/ROLLBACK)."""
        async with self.acquire() as conn:
            await conn.begin()
            try:
                yield conn
                await conn.commit()
            except BaseException as exc:
                if isinstance(exc, NotWhole):
                    self.refuse(exc)
                # A connection whose rollback failed never goes back to the
                # pool. The rollback's connection error never hides the first
                # error (a cancellation or Ctrl-C, which shutdown waits for);
                # a cancellation of the rollback itself goes on as one.
                rolled_back = False
                try:
                    await conn.rollback()
                    rolled_back = True
                except (pymysql.err.MySQLError, OSError, asyncio.TimeoutError, RuntimeError):
                    pass  # the first error is raised below
                finally:
                    if not rolled_back:
                        conn.close()
                raise


# InnoDB rolled the whole transaction back; running it again is safe.
# 1020 (record changed since last read): MariaDB 11.6+ with the default
# innodb_snapshot_isolation=ON, when a locking read meets a row another
# transaction committed after this one's snapshot (review 8595ec1: compose
# runs 11.8, CI ran 10.11 which never raises it).
RETRYABLE_LOCK_ERRORS = frozenset({1213, 1205, 1020})  # deadlock, lock wait timeout, snapshot
TRANSACTION_ATTEMPTS = 4


async def run_transaction(db, body: Callable[[aiomysql.Connection], Awaitable[T]]) -> T:
    """Run ``body(conn)`` in one transaction, retrying it from scratch when
    InnoDB aborts it with a deadlock or a lock wait timeout.

    ``body`` must keep all of its state local, because a retry starts over.
    """
    for attempt in range(1, TRANSACTION_ATTEMPTS + 1):
        try:
            async with db.transaction() as conn:
                return await body(conn)
        except pymysql.err.OperationalError as exc:
            code = exc.args[0] if exc.args else None
            if code not in RETRYABLE_LOCK_ERRORS or attempt == TRANSACTION_ATTEMPTS:
                raise
            logger.info("Transaction aborted by InnoDB (%s); retry %d", code, attempt)
            await asyncio.sleep(random.uniform(0.005, 0.02) * attempt)
    raise AssertionError("unreachable")
