"""R11-P1-9 (review 11 of de4a8891): S6 answered a bare 403.

With a second account and no team log the server takes nobody as the admin
(S6, INV-1). ``require_admin`` stopped the founder (the cached admin) with
403 "Admin required" before ``_require_team_log`` could answer 409
team_log_required, so the web and the phone told the admin nothing about
'sezam team-log init'. The founder now gets the 409 with its code on every
admin route; any other account still 403. The web shows its team-log advice
for that code and puts a lost log back on it; the phone names the way out.
"""

from __future__ import annotations

import pytest

import tests.test_review_web as web
from tests.test_cross_client_password_change import _phone
from tests.test_review_web import _function, _run
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user, _create_jwt, _create_regular_user, app_client, mock_db,
)
from tests.test_team_log_server import ADMIN, BOB, _auth
from tests.test_web_recover_errors import _api_fetch_source


def _admin_routes():
    return [
        ("post", "/api/users/invite"),
        ("patch", f"/api/users/{BOB}/approve"),
        ("delete", f"/api/users/{BOB}"),
        ("patch", f"/api/users/{BOB}/reactivate"),
        ("post", f"/api/users/{BOB}/unlock-recovery"),
        ("post", f"/api/users/{BOB}/allow-key-reset"),
        ("get", "/api/shares"),
    ]


@pytest.mark.asyncio
async def test_the_founder_without_a_log_is_told_to_start_it(app_client, mock_db):  # noqa: F811
    _create_admin_user(mock_db._storage, ADMIN, "admin")
    _create_regular_user(mock_db._storage, BOB, "bob")
    founder = _auth(_create_jwt(ADMIN, "admin", True))
    member = _auth(_create_jwt(BOB, "bob", False))
    for method, path in _admin_routes():
        resp = await getattr(app_client, method)(path, headers=founder)
        assert resp.status_code == 409, (path, resp.text)
        assert resp.json()["code"] == "team_log_required", path
        assert "sezam team-log init" in resp.json()["detail"]
        refused = await getattr(app_client, method)(path, headers=member)
        assert refused.status_code == 403, (path, refused.text)


@pytest.mark.asyncio
async def test_the_lone_account_is_still_the_admin(app_client, mock_db):  # noqa: F811
    _create_admin_user(mock_db._storage, ADMIN, "admin")
    resp = await app_client.get("/api/shares", headers=_auth(_create_jwt(ADMIN, "admin", True)))
    assert resp.status_code == 200, resp.text


WEB_SCRIPT = """
(async () => {
  API_BASE = '';
  t = key => key;
  fetch = async () => ({
    ok: false, status: 409, statusText: 'Conflict', headers: { get: () => null },
    json: async () => ({ detail: 'The organisation has no team log yet', code: 'team_log_required' }),
  });
  try { await apiFetch('/api/users/BOB/approve', { method: 'PATCH' }); }
  catch (err) { return { message: err.message, status: err.status, code: err.code }; }
  return null;
})()
"""


def test_the_web_shows_its_team_log_advice(monkeypatch):
    monkeypatch.setattr(web, "_function", lambda name: _api_fetch_source() if name == "apiFetch" else _function(name))
    result = _run(["apiFetch"], WEB_SCRIPT, state={})
    assert result == {"message": "team.log_required", "status": 409, "code": "team_log_required"}


def test_the_phone_names_the_way_out(tmp_path):
    out = _phone("http://127.0.0.1:9", tmp_path, {}, {}, "test/r11_team_log_required_test.dart")
    assert "All tests passed!" in out, out
