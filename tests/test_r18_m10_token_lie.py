"""R18-M10 (review f474fc4, deep case 8): a lie in VerifyResponse.token does not lock a device out.

The token is the server's own bearer token (server/app/unsigned_fields.py:
"a lie only fails the next request"). After the server lied in it at a
login, the device stayed on 401 token_invalid and never logged in again.
"""

from __future__ import annotations

import pytest

from tests.server_field_lies import tamper
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)


@pytest.mark.parametrize("how", [0, 1, 2])
def test_the_device_logs_in_again_after_a_lie_in_the_token(team, monkeypatch, how):
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    original = bob_client._request

    def lying(method, path, *args, **kwargs):
        reply = original(method, path, *args, **kwargs)
        if reply is not None:
            tamper("VerifyResponse.token", method, path, reply, how)
        return reply

    monkeypatch.setattr(bob_client, "_request", lying)
    bob_client.token = None
    with pytest.raises(RuntimeError):
        bob_client.pull()
    monkeypatch.setattr(bob_client, "_request", original)

    bob_client.pull()
    bob_client.push()
