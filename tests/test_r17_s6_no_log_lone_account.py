"""R17-S6.3 (INV-1, docs/ROOT_CAUSE_PLAN.md S6): without a team log the
cached ``users.is_admin`` answered "who is the admin" for any number of
accounts. Only the bootstrap (one account, no log) may rest on the cache; with
a second account and no log nobody is the admin until a genesis founds the log.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

from server.app import authority, team_log
from tests.test_review8_member_folder_h8 import _sealed
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user, _create_jwt, _create_regular_user, _push_object, _sign_sync_object, app_client,
    mock_db,
)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, Team, _append, _auth


def _signed(sk, obj_id: str, object_type: str, parent_ref, payload: bytes) -> dict:
    p_hash = hashlib.sha256(payload).hexdigest()
    return {
        "id": obj_id, "object_type": object_type, "payload": base64.b64encode(payload).decode("ascii"),
        "parent_ref": parent_ref, "version": 1, "is_deleted": 0, "payload_hash": p_hash,
        "write_policy": "owner_only",
        "signature": _sign_sync_object(sk, obj_id, object_type, parent_ref, None, 0, 1, p_hash),
    }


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
        # R11-P1-9: the founder is told why (409 team_log_required), not a bare 403.
        assert resp.status_code == 409 and resp.json()["code"] == "team_log_required", resp.text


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
async def test_a_folder_whose_new_key_is_refused_waits_with_it(app_client, mock_db):  # noqa: F811
    """Stateful run p521 (TeamLogMachine on d2c212c): the founder's device, no
    admin next to a second account while the server had lost the log, pushed
    a new folder below the root it made (and owns). The folder's key was
    refused (a member's key names no folder); the folder and its item, sealed
    with that key, landed without it and no other device could open them."""
    admin_sk, _ = _create_admin_user(mock_db._storage, ADMIN, "admin")
    token = _create_jwt(ADMIN, "admin", True)
    resp = await _push_object(app_client, token, admin_sk, FOLDER, "node", None, 1, b"org root")
    assert resp.json()["conflicts"] == [], resp.text  # the lone account is the admin
    _create_regular_user(mock_db._storage, BOB, "bob")
    child, key, item = "CHILD" + "0" * 21, "CHILDKEY" + "0" * 18, "ITEM" + "0" * 22
    sealed = _sealed(key)
    objects = [  # the folder's name is sealed with its parent's key, its item with its own
        _signed(admin_sk, child, "node", FOLDER, _sealed("ROOTKEY" + "0" * 19)),
        _signed(admin_sk, item, "entry", child, len(sealed).to_bytes(4, "big") + sealed + b"data"),
        _signed(admin_sk, key, "dek", child, b"k" * 72),
    ]
    resp = await app_client.post("/api/sync", json={"objects": objects, "atomic_batch": False},
                                 headers=_auth(token))
    refused = {c["id"]: c for c in resp.json()["conflicts"]}
    assert set(refused) == {child, item, key}, resp.text
    assert refused[child]["code"] == refused[item]["code"] == "team_log_required"
    stored = {o["id"] for o in mock_db._storage["vault_objects"]}
    assert not stored & {child, item, key}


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
