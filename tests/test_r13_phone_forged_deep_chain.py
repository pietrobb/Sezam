"""web-p7 review 4 B1 (OPERATOR RULE, real server): the phone's pull judges
every refused copy, however deep the forged chain.

The team and the forged chain of tests/test_r13_desktop_forged_deep_chain.py
(n = 64); the phone is the unmodified app services (tests/phone_device.py).
teamLogRefusedPulls refuses only the topmost fresh refusal per pass; cut off
after 64 passes, Sub's forged copy was never refused and was applied below
O64: x vanished from the admin's phone ('Entry not found'), and a new item
made in Sub was refused by the server and then dropped, in neither the queue
nor the conflicts. Now the pull judges until no fresh refusal is left: Sub
stays in Fin, and the edit and the new item are conflicts that 'Keep my
changes' ends saved under Fin's key (Alice reads them, Bob does not).
"""

from __future__ import annotations

import os

import pytest

from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_forged_deep_chain import _chain_team, _forge_chain, _saved_in_fin
from tests.test_r13_phone_conflict_below_refused_folder import _parent, _value

CHAIN = 64


def test_a_chain_of_64_refused_folders_moves_nothing_and_keep_ends_saved_in_fin(server, tmp_path):  # noqa: F811
    """Red on 8ccb9f3: the pull applied Sub below O64 and x was gone from
    the phone (edit_entry: Entry not found); the new item was dropped."""
    if flutter() is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    url, db = server
    t = _chain_team(url, tmp_path, CHAIN)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("pull")["error"] is None
        _forge_chain(db, t)
        for _ in range(2):
            r = phone.do("pull")
            assert r["error"] is None, r
            assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "v1", r["view"]
            assert all(_parent(r["view"], c) in (t["fin"], t["ops"]) for c in t["chain"])
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        r = phone.do("create_entry", parent=t["sub"], name="y", value="phone-new")
        assert r["error"] is None, r
        [y] = [d for d in r["view"]["dirty"] if d != t["x"]]
        r = phone.do("sync", keep="mine")  # the pushes conflict, the pull names them, Keep
        assert sorted(r["pulled_conflicts"]) == sorted([t["x"], y]), r
        r = phone.do("sync", keep="mine")
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r
        assert _parent(r["view"], t["sub"]) == t["fin"] and _value(r["view"], t["x"]) == "phone-edit"
        assert _value(r["view"], y) == "phone-new"
    finally:
        phone.close()
    _saved_in_fin(db, t, url, t["x"], "phone-edit")
    _saved_in_fin(db, t, url, y, "phone-new")
