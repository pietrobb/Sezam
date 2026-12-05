"""R11-P1-2 (review 11 of de4a8891): the server refuses rejoin and a reseed
from cheap checks before it verifies archived identity keys.

identity_archives.checked verifies up to 64 rotation certificates (Ed25519
and the core) and ran on the event loop before the read that refuses a rejoin
for keys the team log does not hold, for any name and without signing in.
The challenge was spent only on success, so one challenge paid for any number
of such runs. Now: the cheap refusals first, the challenge spent before the
archives are checked, and the check in a worker thread.
"""

from __future__ import annotations

import os
import threading

import pytest
from nacl.signing import SigningKey

from server.app import identity_archives
from server.app.auth import generate_bound_challenge
from sezam.vault.reseed import reseed_message
from tests.test_server_spec import app_client, mock_db  # noqa: F401  (fixtures)
from tests.test_team_log_server import BOB, Team, _founded

SECRET = "test-server-secret-key-12345"  # app_client's hmac_server_secret


@pytest.fixture
def checks(monkeypatch):
    """Each call of identity_archives.checked: the thread it ran on."""
    seen: list[int] = []
    real = identity_archives.checked

    def recording(*args):
        seen.append(threading.get_ident())
        return real(*args)

    monkeypatch.setattr(identity_archives, "checked", recording)
    return seen


def _archive(successor: bytes) -> dict:
    """A certificate that does not verify (the signatures are noise)."""
    return {
        "signing_pk": bytes(SigningKey.generate().verify_key).hex(),
        "encryption_pk": os.urandom(32).hex(), "successor_signing_pk": successor.hex(),
        "rotation_signature": os.urandom(64).hex(), "authorization_signature": os.urandom(64).hex(),
    }


def _rejoin_body(sk: SigningKey, user_id: str, encryption_pk: bytes, archives: list, challenge=None) -> dict:
    signing_pk = bytes(sk.verify_key)
    challenge = challenge or generate_bound_challenge(SECRET, "bob")[0]
    message = reseed_message(challenge, user_id, "bob", signing_pk, encryption_pk, 0, rejoin=True)
    return {
        "username": "bob", "user_id": user_id, "signing_pk": signing_pk.hex(),
        "encryption_pk": encryption_pk.hex(), "key_epoch": 0, "challenge": challenge.hex(),
        "signature": sk.sign(message).signature.hex(), "archived_keys": archives,
    }


async def _bob_lost(app_client, mock_db) -> Team:  # noqa: F811
    team = Team(mock_db)
    await _founded(app_client, team)
    mock_db._storage["users"] = [u for u in mock_db._storage["users"] if u["id"] != BOB]  # a restore lost bob
    return team


@pytest.mark.asyncio
async def test_a_rejoin_with_keys_the_log_does_not_hold_checks_no_archive(app_client, mock_db, checks):  # noqa: F811
    await _bob_lost(app_client, mock_db)
    sk = SigningKey.generate()
    archives = [_archive(bytes(sk.verify_key)) for _ in range(64)]
    resp = await app_client.post("/api/auth/rejoin", json=_rejoin_body(sk, BOB, os.urandom(32), archives))
    assert resp.status_code == 401, resp.text
    assert checks == []


@pytest.mark.asyncio
async def test_a_refused_rejoin_spends_its_challenge_before_the_archives(app_client, mock_db, checks):  # noqa: F811
    team = await _bob_lost(app_client, mock_db)
    sk = team.sk[BOB]
    encryption_pk = bytes.fromhex(team.state.members[BOB].encryption_pk)
    challenge, _ = generate_bound_challenge(SECRET, "bob")
    body = _rejoin_body(sk, BOB, encryption_pk, [_archive(bytes(sk.verify_key))], challenge)
    first = await app_client.post("/api/auth/rejoin", json=body)
    assert first.status_code == 400, first.text
    again = await app_client.post("/api/auth/rejoin", json=body)
    assert again.status_code == 401, again.text
    assert len(checks) == 1
    assert checks[0] != threading.get_ident()  # not on the event loop


@pytest.mark.asyncio
async def test_a_refused_reseed_spends_its_challenge_before_the_archives(app_client, mock_db, checks):  # noqa: F811
    sk = SigningKey.generate()
    signing_pk, encryption_pk = bytes(sk.verify_key), os.urandom(32)
    user_id = "01JM0000000000000000000042"
    challenge, _ = generate_bound_challenge(SECRET, "admin")
    message = reseed_message(challenge, user_id, "admin", signing_pk, encryption_pk, 0)
    body = {
        "username": "admin", "user_id": user_id, "signing_pk": signing_pk.hex(),
        "encryption_pk": encryption_pk.hex(), "key_epoch": 0, "challenge": challenge.hex(),
        "signature": sk.sign(message).signature.hex(), "archived_keys": [_archive(signing_pk)],
    }
    first = await app_client.post("/api/bootstrap", json=body)
    assert first.status_code == 400, first.text
    again = await app_client.post("/api/bootstrap", json=body)
    assert again.status_code == 401, again.text
    assert len(checks) == 1
    assert checks[0] != threading.get_ident()
    assert not mock_db._storage["users"]
