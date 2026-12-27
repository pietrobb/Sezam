"""Review c02cc47 R17-N10 on a real MariaDB: a voucher list is kept once.

UNIQUE (user_id, signing_pk, signature) keeps a list sent again from being
stored twice. A database from before the key is not migrated (review 12).
"""

from __future__ import annotations

import os
import time

import pytest
from fastapi import HTTPException
from ulid import ULID

from tests.test_review2_server_mariadb import _add_user, mariadb  # noqa: F401


async def _insert(cur, user_id: str, signing_pk: bytes, signature: bytes, ignore: bool = False) -> str:
    row_id = str(ULID())
    await cur.execute(
        f"INSERT {'IGNORE ' if ignore else ''}INTO key_vouchers "
        "(id, user_id, signing_pk, entries, signature, created_at) VALUES (%s, %s, %s, %s, %s, %s)",
        (row_id, user_id, signing_pk, "[]", signature, int(time.time() * 1000)),
    )
    time.sleep(0.002)  # the next ULID sorts after this one
    return row_id


async def _rows(cur) -> list[tuple]:
    await cur.execute("SELECT id, signature FROM key_vouchers ORDER BY id")
    return list(await cur.fetchall())


async def _unique_key_columns(cur) -> int:
    await cur.execute(
        "SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
        "AND TABLE_NAME = 'key_vouchers' AND INDEX_NAME = 'uq_kv_list' AND NON_UNIQUE = 0"
    )
    return (await cur.fetchone())[0]


@pytest.mark.asyncio
async def test_a_list_sent_again_is_stored_once(mariadb):  # noqa: F811
    user_id, sk = await _add_user(mariadb, "alice")
    key, sig, other_sig = bytes(sk.verify_key), os.urandom(64), os.urandom(64)
    async with mariadb.acquire() as conn:
        async with conn.cursor() as cur:
            assert await _unique_key_columns(cur) == 3  # one row per column of the key
            first = await _insert(cur, user_id, key, sig)
            await _insert(cur, user_id, key, sig, ignore=True)
            assert cur.rowcount == 0
            other = await _insert(cur, user_id, key, other_sig)
            await conn.commit()
            assert await _rows(cur) == [(first, sig), (other, other_sig)]


@pytest.mark.asyncio
async def test_a_database_without_the_unique_key_is_refused_unaltered(mariadb):  # noqa: F811
    """Review 12 of d70aba5, part 3: no numbered step adds the key; every
    public release had it."""
    async with mariadb.acquire() as conn:
        async with conn.cursor() as cur:
            await cur.execute("ALTER TABLE key_vouchers DROP INDEX uq_kv_list")
    with pytest.raises(HTTPException) as refused:
        await mariadb.create_schema()
    assert "index key_vouchers.uq_kv_list" in refused.value.reason
    async with mariadb._connection() as conn:  # acquire() refuses from now on
        async with conn.cursor() as cur:
            assert await _unique_key_columns(cur) == 0
