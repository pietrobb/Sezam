"""R11-P1-4 (review 11 of de4a8891), phone: voucher lists that do not come lock nothing.

After an identity rotation a 503 on /key-vouchers (alone, or with the team
log down too) threw out of the phone's whole pull. That signer's objects now
wait, this account's own are never a REJECT, and the tree the phone holds
reads (mobile/test/r11_phone_vouchers_down_test.dart).
"""

from __future__ import annotations

from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r11_p1_4_vouchers_down import _rotated

PHONE_TEST = "test/r11_phone_vouchers_down_test.dart"


def test_the_phone_opens_with_the_voucher_lists_down(server, tmp_path):  # noqa: F811
    url, _db = server
    user_id = _rotated(url, tmp_path)
    out = _phone(url, tmp_path, {"username": "admin", "password": PASSWORD, "user_id": user_id}, {}, PHONE_TEST)
    assert "All tests passed!" in out, out
