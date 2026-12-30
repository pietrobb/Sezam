"""R12-N1 (review 12 of d70aba5), phone: a list from 0 that leaves out held
objects drops nothing and names them.

The phone asks for the server's whole list by itself when a key of its own
does not open (once after each start of the app). The answer is unsigned.
Once, the items and the folder it did not name went from the phone, though the
server still held them. They stay now and are named. What was typed on the
phone and not sent stays as well.
"""

from __future__ import annotations

import os

import pytest

from sezam import cli
from tests.phone_device import PhoneDevice, flutter
from tests.test_dead_own_key_shuts_nothing import SECRETS, _field, _filled, _folder, _key
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_phone_dead_own_key import _damage_on_the_phone
from tests.three_programs import leaving_out

pytestmark = pytest.mark.skipif(
    flutter() is None and os.environ.get("SEZAM_REQUIRE_FLUTTER") != "1", reason="flutter is not installed")


def test_the_phone_keeps_what_a_list_from_0_leaves_out(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _filled(tmp_path / "laptop")
    whole = laptop.create_node("Whole")
    inner = laptop.create_entry(whole, "c", _field("inside"))
    hidden = laptop.create_entry(_folder(laptop, "Servers"), "b", _field("b1"))
    laptop.update_entry(hidden, fields=_field("b2"))
    cli._server_connect_flow(url, laptop, PASSWORD)
    texts = {**SECRETS, "b": "b2", "c": "inside"}

    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        def shown(answer):
            assert answer["error"] is None, answer
            view = answer["view"]
            return {e["name"]: e["value"] for e in view["entries"]}, whole in {n["id"] for n in view["nodes"]}

        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        before = phone.do("sync")
        assert shown(before) == (texts, True) and before["view"]["not_served"] == []
        phone.do("lock")
        _damage_on_the_phone(tmp_path / "phone", _key(laptop, "folder"))

        with leaving_out(db, {hidden, whole, inner}):
            phone.do("unlock", username="admin", password=PASSWORD)
            lied = phone.do("sync")
        assert lied["from_zero"] == before["from_zero"] + 1, (before, lied)
        assert shown(lied) == (texts, True)  # and the damaged key came back with that list
        assert sorted(lied["view"]["not_served"]) == sorted([hidden, whole, inner])

        assert shown(phone.do("sync")) == (texts, True)  # honest again
    finally:
        phone.close()
        laptop.lock()


@pytest.mark.parametrize("its_item", ["is in the list", "is left out too"])
def test_what_was_typed_and_not_sent_stays_when_the_phone_asks_for_the_whole_list(server, tmp_path, its_item):  # noqa: F811
    """No list can name an item that was never sent, and the list may bring the
    copy an edit was made on once more. Both texts stay, and then they go out."""
    url, db = server
    laptop = _filled(tmp_path / "laptop")
    servers = _folder(laptop, "Servers")
    edited, hidden = (laptop.create_entry(servers, name, _field("v1")) for name in ("edited", "hidden"))
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("sync")["error"] is None
        phone.do("lock")
        _damage_on_the_phone(tmp_path / "phone", _key(laptop, "folder"))
        before = phone.do("unlock", username="admin", password=PASSWORD, fault={"down": ["/api/sync"]})
        assert phone.do("edit_entry", id=edited, name="edited", value="typed")["error"] is None
        assert phone.do("create_entry", parent=servers, name="new", value="typed too")["error"] is None
        with leaving_out(db, {hidden} | ({edited} if its_item == "is left out too" else set())):
            pulled = phone.do("pull")
        assert pulled["error"] is None and pulled["from_zero"] == before["from_zero"] + 1, pulled
        texts = {e["name"]: e["value"] for e in pulled["view"]["entries"]}
        assert texts == {**SECRETS, "edited": "typed", "hidden": "v1", "new": "typed too"}
        assert len(pulled["view"]["dirty"]) == 2 and pulled["view"]["not_served"] == [hidden]
        assert phone.do("sync")["error"] is None  # and it goes out
        _client(laptop, url).pull()
        new = next(e["id"] for e in laptop.list_entries(servers) if e["name"] == "new")
        assert [laptop.get_field_value(i, "password") for i in (edited, new)] == ["typed", "typed too"]
    finally:
        phone.close()
        laptop.lock()
