"""R13 small-ends 5: a sign-in the phone refuses leaves it no session.

A server that names another account at the sign-in is refused and the vault
stays closed, but the token was kept: a sync then ran without an account and
ended in a programming error ("Bad state: Vault user identity is required").
The phone as a device of the state machine hits it as soon as its lies include
VerifyResponse.user_id (test_sync_state_machine_phone_device).
"""

from __future__ import annotations

import pytest

import server.app.main as server_main
from sezam import cli
from tests import server_field_lies as field_lies
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(flutter() is None, reason="needs flutter")


@pytest.fixture
def liar(monkeypatch):
    wrapped = field_lies.ReplyLiar(server_main.app)
    monkeypatch.setattr(server_main, "app", wrapped)
    return wrapped


def test_a_sync_after_a_refused_sign_in_is_offline(liar, server, tmp_path):  # noqa: F811
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Fin")
    cli._server_connect_flow(server[0], laptop, PASSWORD)
    phone = PhoneDevice(server[0], tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("sync")["error"] is None
        assert phone.do("lock")["error"] is None
        lied: list[str] = []
        liar.lie = ("VerifyResponse.user_id", 0, lied)
        assert "identity mismatch" in phone.do("unlock", username="admin", password=PASSWORD)["error"] and lied
        assert phone.do("sync")["error"] == "offline"
        liar.lie = None
        assert phone.do("unlock", username="admin", password=PASSWORD)["error"] is None
        answer = phone.do("sync")
        assert answer["error"] is None and folder in [node["id"] for node in answer["view"]["nodes"]], answer
    finally:
        phone.close()
