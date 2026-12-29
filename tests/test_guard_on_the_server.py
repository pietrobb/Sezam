"""Two promises the server alone keeps, on an ordinary day.

They were tested only behind a loss of the server's data. These tests need
none, and they stay while the old recovery after a loss is deleted.
"""

from __future__ import annotations

import base64
import os
import time

import pytest

from sezam import cli
from sezam.vault.crud import Vault
from sezam.vault.sync_common import ServerError
from tests.test_guard_held_back import _id_of
from tests.test_guard_server_put_back import server, team  # noqa: F401  (fixtures)
from tests.test_integration_client_server import PASSWORD, _client
from tests.test_review_web import pytestmark  # noqa: F401


@pytest.fixture
def bobs(team):  # noqa: F811
    """Bob's own computer."""
    vault = Vault(team.tmp_path / "bob")
    vault.unlock(PASSWORD)
    yield vault
    vault.lock()


def test_somebody_let_in_again_keeps_his_public_links(team, bobs):  # noqa: F811
    """Anna removes Bob and lets him in again in one step. The link he sent to
    a customer still opens. Removed for good, he has no open links, and they
    stay closed when he is let in again on a later day."""
    bob = _id_of(team, "bob")
    member = next(u for u in team.db._storage["users"] if u["id"] == bob)
    keys = {name: bytes(member[name]).hex() for name in ("signing_pk", "encryption_pk")}
    link = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    cli._server_request(team.url, "POST", "/api/share", {
        "id": link, "encrypted_blob": base64.b64encode(b"sealed").decode(), "max_views": 5,
        "expires_at": int(time.time() * 1000) + 3_600_000}, token=_client(bobs, team.url)._token)

    def opened() -> bytes:
        return base64.b64decode(cli._server_request(team.url, "POST", f"/api/share/{link}", {"pin": None})["encrypted_blob"])

    assert opened() == b"sealed"
    annas = _client(team.anna, team.url)
    annas.pull()
    annas.append_team_log([("member.remove", {"user_id": bob}),
                           ("member.add", {"user_id": bob, "role": "member", **keys})])
    assert opened() == b"sealed"
    annas.append_team_log([("member.remove", {"user_id": bob})])
    with pytest.raises(ServerError) as gone:
        opened()
    assert gone.value.status == 404
    annas.append_team_log([("member.add", {"user_id": bob, "role": "member", **keys})])
    with pytest.raises(ServerError) as gone:  # not only because its owner was out
        opened()
    assert gone.value.status == 404


def test_a_sign_in_older_than_its_account_is_refused(team, bobs):  # noqa: F811
    """A sign-in from before the account was made (it was removed and made
    again under the same id) opens nothing. A new sign-in works."""
    def answers(token: str) -> bool:
        try:
            cli._server_request(team.url, "GET", "/api/sync?since=0", token=token)
        except ServerError as error:
            assert error.status == 401, error
            return False
        return True

    earlier = _client(bobs, team.url)._token
    assert answers(earlier)
    row = next(u for u in team.db._storage["users"] if u["id"] == _id_of(team, "bob"))
    row["created_at"] = int(time.time() * 1000) + 1
    assert not answers(earlier)
    time.sleep(0.01)
    assert answers(_client(bobs, team.url)._token)
