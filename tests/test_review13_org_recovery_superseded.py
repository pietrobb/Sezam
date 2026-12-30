"""Review c78fd19 R13-10: an older setup of printed shares replaced a newer one.

A desktop setup the server had not taken waited and was sent at the next
unlock or push. When the admin had set the shares up again on the web page
meanwhile, that sending replaced the page's newer key and voided its shares.
A setup is one request now and nothing waits (step 3.1); it still names the
recovery it replaces, and the server takes it only while that is the current one.
"""

from __future__ import annotations

import os

import pytest

from sezam import cli
from sezam.vault import org_recovery_server
from sezam.vault.key_change import NotChanged
from sezam.vault.sync_common import ORG_RECOVERY_SUPERSEDED, server_error
from tests.key_changes import page_stores_recovery, print_shares
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401


@pytest.fixture
def laptop(server, tmp_path):  # noqa: F811
    url, _db = server
    vault = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, vault, PASSWORD)
    yield vault
    vault.lock()


def _status(vault) -> dict:
    return org_recovery_server._client(vault)._request("GET", "/api/org-recovery/status", auth=True)


def _page_sets_up(vault) -> str:
    """What the page stores: no expected_signing_pk, the current password."""
    web_pk = os.urandom(32).hex()
    page_stores_recovery(org_recovery_server._client(vault), {
        "wrapped_kek": os.urandom(72).hex(), "recovery_signing_pk": web_pk, "threshold": 2, "total_shares": 3,
        "key_epoch": int(vault.db.get_meta("key_epoch") or "0"),
    }, vault.current_auth_proof(PASSWORD))
    return web_pk


def test_a_setup_made_on_the_page_meanwhile_stands(laptop, server, tmp_path, monkeypatch):  # noqa: F811
    """It lands between the desktop's look at the status and its request."""
    url, _db = server
    first = print_shares(laptop, PASSWORD)
    seen = _status(laptop)
    web_pk = _page_sets_up(laptop)
    with monkeypatch.context() as patched:
        patched.setattr(org_recovery_server, "_status", lambda client: seen)
        with pytest.raises(NotChanged):
            print_shares(laptop, PASSWORD, replace=True)
    assert _status(laptop)["recovery_signing_pk"] == web_pk
    # Nothing waits to be sent: later pushes and unlocks leave it alone too.
    assert _client(laptop, url).push()["conflicts"] == []
    org_recovery_server.register_while_password_known(laptop, PASSWORD)
    assert _status(laptop)["recovery_signing_pk"] == web_pk
    # The shares printed before still open this device.
    secret = type(laptop)(tmp_path / "laptop").open_with_shares(first[:2])
    assert any(secret)


def test_server_compare_and_store(laptop):
    first_pk = (print_shares(laptop, PASSWORD), _status(laptop)["recovery_signing_pk"])[1]
    web_pk = _page_sets_up(laptop)
    client = org_recovery_server._client(laptop)
    waiting = {
        "wrapped_kek": os.urandom(72).hex(), "recovery_signing_pk": os.urandom(32).hex(),
        "threshold": 2, "total_shares": 3, "key_epoch": 0, "expected_signing_pk": first_pk,
    }

    def store(body):
        page_stores_recovery(client, body, laptop.current_auth_proof(PASSWORD))

    with pytest.raises(RuntimeError) as refused:
        store(waiting)  # names first_pk, the server holds web_pk
    assert server_error(refused.value, 409, ORG_RECOVERY_SUPERSEDED)
    with pytest.raises(RuntimeError):
        store({**waiting, "expected_signing_pk": None})  # "none before" is outdated too
    assert _status(laptop)["recovery_signing_pk"] == web_pk

    store({**waiting, "expected_signing_pk": web_pk})  # a deliberate replace
    assert _status(laptop)["recovery_signing_pk"] == waiting["recovery_signing_pk"]
    store(waiting)  # a retry of the stored key
    body = {k: v for k, v in waiting.items() if k != "expected_signing_pk"}
    store({**body, "recovery_signing_pk": os.urandom(32).hex()})  # an older client: as before
