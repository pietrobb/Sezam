"""Review a159e97 H9: a new set of recovery shares whose answer was lost.

The setup is one request since step 3.1. Whatever broke on the way (a reset, a
timeout, a proxy's 5xx, a broken body: capability review run 201), the device
asks the server which recovery it has before it shows any share, and holds the
vault's sync lock meanwhile. Shares are shown only once the server has them.
"""

from __future__ import annotations

import http.client
import json
import threading

import pytest

from sezam import cli
from sezam.vault import oplock, org_recovery_server
from sezam.vault.key_change import NotChanged
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import ServerError
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401

ANSWERS = {
    "reset": lambda: ConnectionResetError("connection reset by peer"),
    "proxy_504": lambda: ServerError(504, "Gateway Timeout"),
    "proxy_502": lambda: ServerError(502, "<html>Bad Gateway</html>"),
    "garbled_200": lambda: json.JSONDecodeError("Expecting value", "<html>", 0),
    "truncated_200": lambda: http.client.IncompleteRead(b"{\"ok\":"),
}


@pytest.fixture
def laptop(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    assert org_recovery_server.setup_and_register(laptop, PASSWORD, 2, 3).registered
    return laptop


def _server_blob(laptop) -> str:
    return org_recovery_server._client(laptop)._request("GET", "/api/org-recovery/blob")["wrapped_kek"]


def _other_process_waits(path) -> bool:
    try:
        with oplock.exclusive(path, timeout=0.2):
            return False
    except oplock.VaultBusy:
        return True


def _answers(monkeypatch, error, *, taken: bool, times: int = 1) -> list[bool]:
    """The setup's request is answered with ``error``, taken by the server or
    not; each time: whether another process had to wait for the vault."""
    real, seen = SyncClient._request, []

    def request(self, method, path, data=None, *args, **kwargs):
        if path != "/api/sync" or not (data or {}).get("org_recovery") or len(seen) == times:
            return real(self, method, path, data, *args, **kwargs)
        busy: list[bool] = []
        probe = threading.Thread(target=lambda: busy.append(_other_process_waits(self._db.path)))
        probe.start()
        probe.join()
        seen.extend(busy)
        if taken:
            real(self, method, path, data, *args, **kwargs)
        raise error

    monkeypatch.setattr(SyncClient, "_request", request)
    return seen


@pytest.mark.parametrize("taken", [True, False])
@pytest.mark.parametrize("answer", sorted(ANSWERS))
def test_an_unclear_answer_ends_in_shares_that_work(laptop, monkeypatch, answer, taken):
    old_pk, old_blob = laptop.db.get_meta("org_recovery_pk"), _server_blob(laptop)
    seen = _answers(monkeypatch, ANSWERS[answer](), taken=taken)
    setup = org_recovery_server.setup_and_register(laptop, PASSWORD, 2, 3, replace=True)
    assert seen == [True]  # the sync lock was held during the registration
    assert setup.registered is True and any(any(share) for _i, share in setup.shares)
    assert laptop.db.get_meta("org_recovery_pk") != old_pk
    assert _server_blob(laptop) == org_recovery_server.held_wrap(laptop)["wrapped_kek"] != old_blob
    laptop.lock()
    org_recovery_server.reset_with_shares(laptop, setup.shares[:2], "after-unclear-answer!")
    laptop.lock()


def test_a_refusal_keeps_the_old_setup(laptop, monkeypatch):
    before = {row["key"]: row["value"] for row in laptop.db.fetchall(
        "SELECT key, value FROM vault_meta WHERE key LIKE 'org_recovery%'")}
    blob = _server_blob(laptop)
    _answers(monkeypatch, ServerError(403, json.dumps({"detail": "refused"})), taken=False)
    with pytest.raises(NotChanged, match="refused"):
        org_recovery_server.setup_and_register(laptop, PASSWORD, 2, 3, replace=True)
    assert {row["key"]: row["value"] for row in laptop.db.fetchall(
        "SELECT key, value FROM vault_meta WHERE key LIKE 'org_recovery%'")} == before
    assert _server_blob(laptop) == blob
    laptop.lock()
