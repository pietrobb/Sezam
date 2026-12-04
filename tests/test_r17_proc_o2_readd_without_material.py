"""Review 10 (c02cc47) section 6, mutant O2 survived: the server refuses a
member.add of a revoked account that has no key material ("onboard it
again"), but no test had such an account, so 'material is None' (the row
exists, its encrypted_keypair is empty) passed for the same rule.

An account revoked with its key material gone (NULL or empty) comes back
only through onboarding; a signed re-add alone would make it a member with
nothing to sign in with.
"""
from __future__ import annotations

import pytest

from tests.test_server_spec import _create_regular_user, app_client, mock_db  # noqa: F401
from tests.test_team_log_server import ADMIN, Team, _append, _founded, _row

DAN = "01JM0000000000000000000009"


@pytest.mark.asyncio
@pytest.mark.parametrize("material", [None, b""])
async def test_a_revoked_account_without_key_material_is_not_re_added(app_client, mock_db, material):  # noqa: F811
    team = Team(mock_db)
    await _founded(app_client, team)
    team.sk[DAN], _ = _create_regular_user(mock_db._storage, DAN, "dan")
    _row(mock_db, DAN).update(status="revoked", encrypted_keypair=material)
    before = len(mock_db._storage["team_log"])

    resp = await _append(app_client, team, ADMIN, team.add(DAN))

    assert resp.status_code == 400 and resp.json()["code"] == "team_log_refused"
    assert "without key material" in resp.json()["detail"]["message"]
    assert len(mock_db._storage["team_log"]) == before
    assert _row(mock_db, DAN)["status"] == "revoked"


@pytest.mark.asyncio
async def test_a_revoked_account_with_its_key_material_is_re_added(app_client, mock_db):  # noqa: F811
    team = Team(mock_db)
    await _founded(app_client, team)
    team.sk[DAN], _ = _create_regular_user(mock_db._storage, DAN, "dan")
    _row(mock_db, DAN)["status"] = "revoked"

    resp = await _append(app_client, team, ADMIN, team.add(DAN))

    assert resp.status_code == 200, resp.json()
    assert _row(mock_db, DAN)["status"] == "active"
