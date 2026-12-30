"""R13 reseed-authority: the issue time a token carries and the check that
refuses a token issued before its account's row (unit; the behaviour is in
tests/test_r13_token_from_before_the_account.py)."""

from __future__ import annotations

import pytest


def test_the_check_compares_milliseconds_and_spares_the_rows_own_second():
    """Unit: ``iatm`` decides; a token without it by its second, so an
    onboarding token minted in the row's second is never refused."""
    from server.app.dependencies import issued_before_account

    created = 1_700_000_000_500
    assert issued_before_account({"iatm": created - 1, "iat": 1_700_000_000}, created)
    assert not issued_before_account({"iatm": created, "iat": 1_700_000_000}, created)
    assert not issued_before_account({"iat": 1_700_000_000}, created)  # same second, no iatm
    assert issued_before_account({"iat": 1_699_999_999}, created)
    assert not issued_before_account({"iatm": 1}, None)


@pytest.mark.parametrize("scope", [None, "keypair_upload"])
def test_every_token_carries_its_issue_time_in_milliseconds(scope):
    from nacl.signing import SigningKey

    from server.app.auth import create_jwt, verify_jwt

    key = SigningKey.generate()
    token = create_jwt(key, "01J0USER000000000000000000", "u", False, scope=scope)
    payload = verify_jwt(token, bytes(key.verify_key))
    assert payload["iatm"] // 1000 == payload["iat"]
