"""R17-S6.3 (INV-1, docs/ROOT_CAUSE_PLAN.md S6): without a team log the
cached ``users.is_admin`` answered "who is the admin" for any number of
accounts. Only the bootstrap (one account, no log) may rest on the cache; with
a second account and no log nobody is the admin until a genesis founds the log.
"""

from __future__ import annotations

import pytest

from server.app import authority, team_log
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user, _create_jwt, _create_regular_user, _push_object, app_client, mock_db,
)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, Team, _append, _auth


async def _admin_here(db, user_id: str) -> bool:
    async with db.acquire() as conn:
        async with conn.cursor() as cur:
            return await authority.team_admin(cur, user_id)


@pytest.mark.asyncio
async def test_the_lone_account_without_a_log_is_the_admin(app_client, mock_db):  # noqa: F811
    _create_admin_user(mock_db._storage, ADMIN, "admin")
    assert await _admin_here(mock_db, ADMIN)
    resp = await app_client.get("/api/users", headers=_auth(_create_jwt(ADMIN, "admin", True)))
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_a_second_account_without_a_log_leaves_no_admin(app_client, mock_db):  # noqa: F811
    _create_admin_user(mock_db._storage, ADMIN, "admin")
    _create_regular_user(mock_db._storage, BOB, "bob")
    assert not await _admin_here(mock_db, ADMIN)
    admin = _auth(_create_jwt(ADMIN, "admin", True))
    for resp in (
        await app_client.delete(f"/api/users/{BOB}", headers=admin),
        await app_client.post("/api/users/invite", headers=admin),
        await app_client.patch(f"/api/users/{BOB}/reactivate", headers=admin),
    ):
        assert resp.status_code == 403, resp.text


@pytest.mark.asyncio
async def test_the_cached_admin_without_a_log_is_told_its_admin_objects_wait(app_client, mock_db):  # noqa: F811
    """Stateful run (TeamLogMachine p509 on 67f20b5): a new device of the admin
    pushed folder keys while the server had lost the log; refused like a
    member's, the client raised the bare refusal. The reason now says the log
    is missing (team_log_required); a member's refusal stays as it was."""
    admin_sk, _ = _create_admin_user(mock_db._storage, ADMIN, "admin")
    bob_sk, _ = _create_regular_user(mock_db._storage, BOB, "bob")
    for user_id, name, sk, cached in ((ADMIN, "admin", admin_sk, True), (BOB, "bob", bob_sk, False)):
        resp = await _push_object(
            app_client, _create_jwt(user_id, name, cached), sk, f"DEK{name.upper():0<23}"[:26],
            "dek", FOLDER, 1, b"folder dek",
        )
        [conflict] = resp.json()["conflicts"]
        assert conflict["error"] == "invalid personal DEK metadata"
        assert conflict["code"] == ("team_log_required" if cached else None)


@pytest.mark.asyncio
async def test_the_cached_admin_still_founds_the_log_and_is_the_admin_then(app_client, mock_db):  # noqa: F811
    """'sezam team-log init' over the accounts an older server made: the
    member list, then a genesis naming them at once."""
    team = Team(mock_db)
    assert (await app_client.get("/api/users", headers=_auth(team.token[ADMIN]))).status_code == 200
    assert (await app_client.get("/api/users", headers=_auth(team.token[BOB]))).status_code == 403
    records = []
    for record in (
        lambda: team.genesis(), lambda: team.add(BOB), lambda: team.add(CAROL),
        lambda: team.record("folder.key", ADMIN, {"folder": FOLDER, "gen": 0, "dek_id": K1, "prev_dek_id": None}),
        lambda: team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": BOB, "level": "write"}),
    ):
        records.append(record())
        team.accept(records[-1])
    assert len(records) > team_log.MAX_RECORDS_FROM_MEMBER
    resp = await _append(app_client, team, ADMIN, *records)
    assert resp.status_code == 200, resp.text
    assert await _admin_here(mock_db, ADMIN)
    assert not await _admin_here(mock_db, BOB)
