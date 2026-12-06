"""Review 12 of d70aba5, part 3 (legacy): "prihlásenie holým podpisom do
2027-05-01".

A login answer signed over the bare challenge bytes, without the signature
context, still logged in until 2027-05-01, and SEZAM_LEGACY_BARE_SIGNATURE_UNTIL
could push that date out at will. Every client signs the context since idea #8;
a bare signature is now just a wrong signature, whatever the date or the
environment says.
"""

from __future__ import annotations

import pytest
from nacl.signing import VerifyKey

from server.app.auth import generate_challenge, verify_challenge_signature
from sezam.crypto.keys import generate_keypair
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_admin_user,
    app_client,
    mock_db,
)

CONTEXT = b"sezam-auth-challenge-signature-v1"


@pytest.mark.parametrize("until", [None, "2999-01-01"])
def test_a_bare_challenge_signature_is_no_login(monkeypatch, until):
    if until is None:
        monkeypatch.delenv("SEZAM_LEGACY_BARE_SIGNATURE_UNTIL", raising=False)
    else:
        monkeypatch.setenv("SEZAM_LEGACY_BARE_SIGNATURE_UNTIL", until)
    sk = generate_keypair().to_nacl_signing_key()
    challenge, _ = generate_challenge()
    assert not verify_challenge_signature(challenge, sk.sign(challenge).signature, bytes(sk.verify_key))
    assert verify_challenge_signature(challenge, sk.sign(CONTEXT + challenge).signature, bytes(sk.verify_key))


async def _login_with(app_client, sk, *, bare: bool):
    challenge = (await app_client.post(
        "/api/auth/challenge", json={"username": "admin"}
    )).json()["challenge"]
    message = bytes.fromhex(challenge)
    if not bare:
        message = CONTEXT + message
    return await app_client.post("/api/auth/verify", json={
        "username": "admin",
        "challenge": challenge,
        "signature": sk.sign(message).signature.hex(),
    })


def test_the_desktop_s_org_recovery_proof_signs_the_login_message(monkeypatch):
    """The desktop signed the org recovery challenge bare: only the grace
    period let a lone admin's recovery through."""
    from types import SimpleNamespace

    from server.app.auth import auth_challenge_message
    from sezam.vault import sync_org_recovery
    from sezam.vault.key_rotation import org_recovery_signing_key

    secret = bytes(range(32))
    challenge, _ = generate_challenge()
    monkeypatch.setattr(sync_org_recovery, "open_recovery_secret", lambda *a: bytearray(secret))
    client = sync_org_recovery.OrgRecoveryMixin()
    client._dek_mgr = SimpleNamespace(_kek=b"k")
    client._db = SimpleNamespace(get_meta=lambda key: None)
    client._request = lambda method, path, body=None: {"challenge": challenge.hex()}
    proof = client._recovery_proof({}, "ADMIN")
    pk = bytes(org_recovery_signing_key(secret, 1).verify_key)
    signature = bytes.fromhex(proof["recovery_signature"])
    assert verify_challenge_signature(challenge, signature, pk)
    VerifyKey(pk).verify(auth_challenge_message(challenge), signature)


@pytest.mark.asyncio
async def test_the_server_answers_a_bare_login_like_a_wrong_key(app_client, mock_db, monkeypatch):
    monkeypatch.setenv("SEZAM_LEGACY_BARE_SIGNATURE_UNTIL", "2999-01-01")
    sk, _ = _create_admin_user(mock_db._storage)
    resp = await _login_with(app_client, sk, bare=True)
    assert resp.status_code == 401, resp.text
    assert "token" not in resp.json()
    assert (await _login_with(app_client, sk, bare=False)).status_code == 200
