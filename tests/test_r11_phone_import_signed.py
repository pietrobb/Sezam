"""R11-P1-3 (review 11 of de4a8891), phone: an import of unsent changes takes
only rows this account's key signed, and never the file's write_policy
(mobile/test/r11_phone_import_signed_test.dart).
"""

from __future__ import annotations

from sezam import cli
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401  (fixture)

PHONE_TEST = "test/r11_phone_import_signed_test.dart"


def test_the_phone_imports_only_what_its_key_signed(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Servers")
    laptop.create_node("Other")
    cli._server_connect_flow(url, laptop, PASSWORD)
    laptop.lock()
    out = _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {}, PHONE_TEST)
    assert "All tests passed!" in out, out
