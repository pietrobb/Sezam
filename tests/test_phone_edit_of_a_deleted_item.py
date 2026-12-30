"""The phone's unsent change of an item another device deleted (R13 small-ends 2).

Nothing goes over the delete unasked and nothing typed goes away: the phone
shows both as a conflict, still shows what was typed, and its user keeps it
(the item is back for everybody) or takes the delete. A change both sides made
alike is no question, and a refusal that names a stranger's item stops nothing.
"""

from __future__ import annotations

import pytest

from server.app.routers import sync
from sezam import cli
from sezam.vault.revocation import grant_member, revoke_member
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD, _client, _logged_member, _vault, server,
)

pytestmark = pytest.mark.skipif(flutter() is None, reason="needs flutter")


def _pw(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _held(vault, folder):
    return {entry["name"]: vault.read_entry(entry["id"])["fields"][0]["value"] for entry in vault.list_entries(folder)}


@pytest.fixture
def world(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Fin")
    items = {name: laptop.create_entry(folder, name, _pw("v1")) for name in ("a", "b", "c")}
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("sync")["error"] is None
        yield laptop, _client(laptop, url), folder, items, phone
    finally:
        phone.close()


def _names(answer):
    return {entry["name"] for entry in answer["view"]["entries"]}


def test_the_phones_change_goes_out_and_the_user_keeps_or_drops_it(world):
    laptop, client, folder, items, phone = world
    for name in ("a", "b"):
        assert phone.do("edit_entry", id=items[name], name=name, value="phone")["error"] is None
    assert phone.do("delete_entry", id=items["c"])["error"] is None
    for item in items.values():
        laptop.delete_entry(item)
    laptop.create_entry(folder, "later", _pw("v1"))
    assert client.push()["conflicts"] == []

    # c went on both sides: nothing to ask. a and b wait for the user, shown as typed.
    answer = phone.do("pull")
    assert sorted(answer["view"]["conflicts"]) == sorted(answer["view"]["dirty"]) == sorted([items["a"], items["b"]])
    assert _names(answer) == {"a", "b", "later"}, answer
    answer = phone.do("sync", keep="mine")
    assert sorted(answer["resolved"]) == sorted([items["a"], items["b"]]), answer
    answer = phone.do("sync")
    assert answer["error"] is None and answer["view"]["dirty"] == answer["view"]["conflicts"] == [], answer
    client.pull()
    assert _held(laptop, folder) == {"a": "phone", "b": "phone", "later": "v1"}

    assert phone.do("delete_entry", id=items["b"])["error"] is None  # the user drops this one
    answer = phone.do("sync")
    assert answer["error"] is None and _names(answer) == {"a", "later"}, answer
    client.pull()
    assert _held(laptop, folder) == {"a": "phone", "later": "v1"}
    assert client.push()["conflicts"] == []


def test_a_conflict_the_phone_shows_stays_the_users_choice(world):
    laptop, client, folder, items, phone = world
    a, b = items["a"], items["b"]
    for name in ("a", "b"):
        assert phone.do("edit_entry", id=items[name], name=name, value="phone")["error"] is None
    laptop.delete_entry(a)
    assert client.push()["conflicts"] == []
    assert phone.do("pull")["view"]["conflicts"] == [a]
    # b, edited on the laptop too, is no deleted item: nothing goes over that edit unasked.
    laptop.update_entry(b, fields=_pw("laptop"))
    assert client.push()["conflicts"] == []

    answer = phone.do("push")  # a is not sent (package 3.2); b is refused, and the pull at the end asks about it
    assert [o["id"] for request in answer["pushed"] for o in request] == [b], answer
    assert a in answer["error"] and b in answer["error"] and "Keep my changes" in answer["error"], answer
    assert sorted(answer["view"]["conflicts"]) == sorted([a, b]), answer
    answer = phone.do("sync", keep="server")
    assert sorted(answer["resolved"]) == sorted([a, b]) and _names(answer) == {"b", "c"}, answer
    assert phone.do("sync")["error"] is None
    client.pull()
    assert _held(laptop, folder) == {"b": "laptop", "c": "v1"}


def test_a_change_of_a_removed_members_item_goes_out_too(world, tmp_path):
    """Nobody lies. The admin's phone edits Bob's items offline; Bob deletes them, the admin removes Bob.
    The phone took its own change for Bob's and hid it, so nobody could keep it or drop it."""
    laptop, client, folder, _items, phone = world
    bob_id, bob = _logged_member(client._server_url, tmp_path, laptop, "bob", keep=True)
    his = _client(bob, client._server_url)
    grant_member(laptop, client, bob_id, folder, "write", confirm_fingerprint=lambda _: True)
    his.pull()
    kept, dropped = (bob.create_entry(folder, name, _pw("v1")) for name in ("kept", "dropped"))
    assert his.push()["conflicts"] == []
    assert phone.do("sync")["error"] is None
    for item, name in ((kept, "kept"), (dropped, "dropped")):
        assert phone.do("edit_entry", id=item, name=name, value="phone")["error"] is None
        bob.delete_entry(item)
    assert his.push()["conflicts"] == []
    client.pull()
    revoke_member(laptop, client, bob_id)
    # The phone learns of the removal: what it typed into his items is still shown.
    answer = phone.do("pull")
    assert {"kept", "dropped"} <= _names(answer) and set(answer["view"]["dirty"]) == {kept, dropped}, answer

    answer = phone.do("sync", keep="mine")  # typed under the key the removal replaced; goes out under the new one
    assert {"kept", "dropped"} <= _names(answer), answer
    assert phone.do("delete_entry", id=dropped)["error"] is None
    laptop.create_entry(folder, "later", _pw("v1"))
    assert client.push()["conflicts"] == []
    answer = phone.do("sync")
    assert answer["error"] is None and answer["view"]["dirty"] == [], answer
    assert _names(answer) == {"a", "b", "c", "kept", "later"}
    client.pull()
    assert _held(laptop, folder) == {**dict.fromkeys("abc", "v1"), "kept": "phone", "later": "v1"}


def test_a_refusal_that_names_an_unknown_item_stops_nothing(world, monkeypatch):
    """The answer is unsigned: it names an item this phone does not hold. That is told by its name; a change of
    another item still goes out, and the pull still brings the rest."""
    laptop, client, folder, items, phone = world
    a, unknown = items["a"], "0" * 26
    for name in ("a", "b"):
        assert phone.do("edit_entry", id=items[name], name=name, value="phone")["error"] is None
    laptop.delete_entry(a)
    laptop.create_entry(folder, "later", _pw("v1"))
    assert client.push()["conflicts"] == []
    real = sync.PushObjectResult
    monkeypatch.setattr(sync, "PushObjectResult",
                        lambda **result: real(**{**result, "id": unknown if result["id"] == a else result["id"]}))
    answer = phone.do("push")
    assert f"{unknown}: conflict" in answer["error"] and answer["view"]["dirty"] == [a], answer
    assert "later" in _names(answer)
    monkeypatch.undo()
    phone.do("sync", keep="mine")
    assert phone.do("sync")["error"] is None
    client.pull()
    assert _held(laptop, folder) == {"a": "phone", "b": "phone", "c": "v1", "later": "v1"}
