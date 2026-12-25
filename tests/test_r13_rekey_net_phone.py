"""R13 rekey-net, rule M (leak L3) on the phone: an item sealed with two keys
is not opened there, so that no edit seals its fields with the other key."""

from __future__ import annotations

import os

import pytest

from tests.phone_device import PhoneDevice, flutter
from tests.test_cross_client_password_change import _phone as flutter_test
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_rekey_net import _behind_a_name_in_fin, _pw, _team


@pytest.fixture(autouse=True)
def _needs_flutter():
    if flutter() is None:  # as tests/test_cross_client_password_change.py
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")


def test_the_phones_rule(tmp_path):
    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/team_log_client_test.dart")


def test_a_new_phone_opens_no_item_sealed_with_two_keys(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    secret = t["laptop"].create_entry(t["laptop"].db.get_meta("root_node_id"), "mine", _pw("ADMIN-SECRET"))
    assert _client(t["laptop"], url).push()["conflicts"] == []
    _behind_a_name_in_fin(db, t, secret)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        answer = phone.do("pull")
        assert answer["error"] is None, answer
        entries = answer["view"]["entries"]
        assert [e["value"] for e in entries if e["id"] == t["x"]] == ["v1"]
        assert not [e for e in entries if e["id"] == secret]
    finally:
        phone.close()
