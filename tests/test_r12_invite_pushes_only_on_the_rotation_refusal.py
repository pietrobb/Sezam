"""R12 TL-g (capability finding 1083): 'sezam invite' sent the device's waiting
key change on ANY 403 from POST /api/users/invite. The invite endpoint also
answers 403 'Admin required' and 403 identity_key_retired; on those the user
must get the server's reason, not a push (and its stale-key failure) as a side
effect. Only the session the server limits to sending the rotation
(key_rotation_required) sends it first.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam.vault import pending_states, sync_common
from sezam.vault.sync_client import ServerError, SyncClient


def _client(refusal: ServerError):
    calls = SimpleNamespace(push=0, requests=0)

    def request(method, path, auth=False):
        calls.requests += 1
        if calls.requests == 1:
            raise refusal
        return {"token": "t"}

    def push():
        calls.push += 1

    client = SimpleNamespace(
        require_trusted_team_log=lambda: None, _token="session", _db=object(),
        team_state=lambda: SimpleNamespace(genesis_hash="g"), _request=request, push=push,
        _refresh_team_log=lambda: None,
    )
    return client, calls


@pytest.mark.parametrize("body", [
    {"detail": "Admin required"},
    {"detail": "This key was retired by an identity rotation.", "code": sync_common.IDENTITY_KEY_RETIRED},
    {"detail": "Scoped JWT not allowed"},
])
def test_another_refusal_is_the_users_answer_not_a_push(body, monkeypatch):
    monkeypatch.setattr(pending_states, "key_change_pending", lambda db: True)
    client, calls = _client(ServerError(403, json.dumps(body)))
    with pytest.raises(ServerError) as raised:
        SyncClient.create_invitation(client)
    assert raised.value.detail == body["detail"]
    assert calls.push == 0 and calls.requests == 1


def test_the_rotation_session_sends_the_waiting_change_first(monkeypatch):
    monkeypatch.setattr(pending_states, "key_change_pending", lambda db: True)
    body = {"detail": "send the identity rotation first", "code": sync_common.KEY_ROTATION_REQUIRED}
    client, calls = _client(ServerError(403, json.dumps(body)))
    assert SyncClient.create_invitation(client) == {"token": "t", "genesis_hash": "g"}
    assert calls.push == 1 and calls.requests == 2
