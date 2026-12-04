"""R18-L2 (review f474fc4): /api/meta tells when a name got an account.

For a name without an account /api/meta answers salts derived from the name
(HMAC(server_secret, name)) and KDF params of accounts in use, so one answer
says nothing. Asked before and after the account uploads its key material,
the answer changes to the client's own random salts: comparing the two says
that the name registered in between.

Closing it is a protocol change on every client (the first key upload takes
the salts /api/meta announced for the name; an existing desktop vault would
first re-key under them), so it waits on the operator's decision. Until
then this pins the leak; docs/TECHNICKA_DOKUMENTACIA.md 15.5 states it.
"""

# ruff: noqa: F811  (pytest fixtures as parameters)
from __future__ import annotations

import pytest

from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user,
    app_client,
    mock_db,
)


async def _meta(app_client, name: str) -> dict:
    resp = await app_client.get("/api/meta", params={"username": name})
    assert resp.status_code == 200
    body = resp.json()
    return {k: body[k] for k in ("argon2_salt", "auth_salt", "argon2_params")}


@pytest.mark.xfail(strict=True, reason="R18-L2: salts are the client's own; waits on the operator's decision")
@pytest.mark.asyncio
async def test_meta_answers_alike_before_and_after_a_name_registers(app_client, mock_db):
    before = await _meta(app_client, "admin")
    _create_admin_user(mock_db._storage)
    assert await _meta(app_client, "admin") == before
