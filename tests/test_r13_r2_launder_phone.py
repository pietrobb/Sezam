"""R13 r2-launder on the phone: a copy is for the readers of its key.

The phone's rules run in mobile/test/team_log_client_test.dart; here the
unmodified app services against a real server. Red on bfc33ec: a new phone
showed the password of an item Carol had put behind a name of her own under
Ops's key, and its edit sealed it for Ops's readers.
"""

from __future__ import annotations

import os

import pytest

from tests.phone_device import PhoneDevice, flutter
from tests.test_cross_client_password_change import _phone as flutter_test
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_r2_launder import (
    _forge_folder,
    _signed_by_a_new_device,
    _split,
    _team,
)
from tests.test_r13_web_rebase_over_a_forged_move import _reads


@pytest.fixture(autouse=True)
def _needs_flutter():
    if flutter() is None:  # as tests/test_cross_client_password_change.py
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")


def _phone(url, tmp_path):
    phone = PhoneDevice(url, tmp_path / "phone")
    assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
    return phone


def _shown(answer, item):
    assert answer["error"] is None, answer
    return [(e["parent"], e["value"]) for e in answer["view"]["entries"] if e["id"] == item]


def test_the_phones_rules(tmp_path):
    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/team_log_client_test.dart")


def test_a_new_phone_opens_no_item_sealed_with_two_keys(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    _split(db, t, t["x"])
    phone = _phone(url, tmp_path)
    try:
        if _shown(phone.do("pull"), t["x"]):
            phone.do("edit_entry", id=t["x"], name="x", value="phone")
            phone.do("push")
            assert _reads(t["bob"], url, t["x"]).startswith("<"), "the phone sealed x for Ops's readers"
            pytest.fail("the phone shows x as an item of Ops")
    finally:
        phone.close()


def test_a_phone_shows_the_item_once_it_is_back_in_fin(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path)
    try:
        assert _shown(phone.do("pull"), t["x"]) == [(t["sub"], "v1")]
        _forge_folder(db, t, t["sub"])
        _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
        assert _shown(phone.do("pull"), t["x"]) == []  # under Fin's key it is no item of Ops
        client = _client(t["laptop"], url)
        client.pull()
        assert client.push()["conflicts"] == []
        assert _shown(phone.do("pull"), t["x"]) == [(t["fin"], "v1")]
        edited = phone.do("edit_entry", id=t["x"], name="x", value="phone")
        assert edited["error"] is None, edited
        assert phone.do("push")["error"] is None
    finally:
        phone.close()
    assert _reads(t["alice"], url, t["x"]) == "phone"
    assert _reads(t["bob"], url, t["x"]).startswith("<")
