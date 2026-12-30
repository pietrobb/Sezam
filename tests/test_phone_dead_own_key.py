"""SPEC G4 on the phone (the unmodified app services, tests/phone_device.py):
an own key that opens nowhere on it. The folder is named "does not open",
everything else is read and typed (below a root whose own key is the dead one
too), nothing is written into the closed folder, and it opens as soon as a
pull brings a copy of the key that opens.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3

import pytest

from sezam import cli
from tests.phone_device import PhoneDevice, flutter
from tests.test_dead_own_key_shuts_nothing import (
    LOCKED, SECRETS, _all_read, _field, _filled, _folder, _key, _send_dead,
)
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_key_change_cut_everywhere import NEW, _learns, _syncs

pytestmark = pytest.mark.skipif(
    flutter() is None and os.environ.get("SEZAM_REQUIRE_FLUTTER") != "1", reason="flutter is not installed")


@pytest.fixture
def account(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _filled(tmp_path / "laptop")
    cli._server_connect_flow(url, laptop, PASSWORD)
    _syncs(laptop, url)
    phones = []

    def phone():
        phones.append(PhoneDevice(url, tmp_path / "phone"))
        assert phones[-1].do("connect", username="admin", password=PASSWORD)["error"] is None
        return phones[-1], phones[-1].do("sync")["view"]

    yield url, db, laptop, phone
    for device in phones:
        device.close()


def _damage_on_the_phone(work, key: str) -> None:
    """One bit of the key's row turns over in the locked phone's store."""
    [path] = work.rglob("sezam_vault.db")
    with contextlib.closing(sqlite3.connect(path)) as held, held:
        blob = bytearray(held.execute("SELECT payload FROM vault_objects WHERE id = ?", (key,)).fetchone()[0])
        blob[-1] ^= 1
        assert held.execute("UPDATE vault_objects SET payload = ? WHERE id = ?", (bytes(blob), key)).rowcount == 1
        for (name,) in held.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'key_store'").fetchall():
            held.execute(f"DROP TRIGGER {name}")
        held.execute("DELETE FROM key_store WHERE id = ?", (key,))


def _read(view) -> dict:
    return {e["name"]: e["value"] for e in view["entries"]}


@pytest.mark.parametrize("which", [w for w in LOCKED if w != "audit"])
def test_everything_else_is_read_and_typed_and_the_folder_opens_again(account, which):
    url, db, laptop, connect = account
    old_lab, servers, mine = (_folder(laptop, name) for name in ("Old lab", "Servers", "Mine"))
    closed = {"folder": old_lab, "root": "ROOT", "personal": mine}.get(which)
    _send_dead(db, laptop, url, _key(laptop, which))
    phone, view = connect()

    assert _read(view) == {t: v for t, v in SECRETS.items() if t not in LOCKED[which]}
    assert view["closed"] == ([closed] if closed else [])
    assert set(view["top"]) == {old_lab, servers, mine}  # in the folder bar, all of them

    open_folder = old_lab if which != "folder" else servers
    assert phone.do("create_entry", parent=open_folder, name="meanwhile", value="kept")["error"] is None
    if closed:
        refused = phone.do("create_entry", parent=closed, name="in the dark", value="x")
        assert "does not open on this phone" in refused["error"] and len(refused["view"]["dirty"]) == 1, refused
        refused = phone.do("delete_folder", id=laptop.db.get_meta("root_node_id") if which == "root" else closed)
        assert "does not open on this phone" in refused["error"] and len(refused["view"]["dirty"]) == 1, refused
    sent = phone.do("sync")
    assert sent["error"] is None and sent["view"]["dirty"] == []
    # It asked the server for the key once, not at every sync until it comes.
    asked = sent["from_zero"]
    assert asked >= 1 and phone.do("sync")["from_zero"] == asked

    # The laptop still has the key: its next sync sends a copy that opens.
    _syncs(laptop, url)
    view = phone.do("sync")["view"]
    assert _read(view) == {**SECRETS, "meanwhile": "kept"} and view["closed"] == []
    assert {n["name"] for n in view["nodes"]} == {"Old lab", "Servers", "Mine", "Rack"}
    _client(laptop, url).pull()
    assert _all_read(laptop) == {*SECRETS, "meanwhile"}


@pytest.mark.parametrize("which", ["folder", "root"])
def test_a_new_password_beside_a_key_that_does_not_open(account, which):
    """The phone changes it, names the key and keeps the rest; what the phone
    could not seal again the laptop still has and sends under the new one."""
    url, db, laptop, connect = account
    _send_dead(db, laptop, url, _key(laptop, which))
    phone, _view = connect()
    changed = phone.do("change_password", password=PASSWORD, new_password=NEW)
    assert changed["error"] is None and changed["told"]["unopened"] == 1, changed
    assert _read(changed["view"]) == {t: v for t, v in SECRETS.items() if t not in LOCKED[which]}
    _learns(laptop, url, NEW)
    _syncs(laptop, url)
    view = phone.do("sync")["view"]
    assert _read(view) == SECRETS and view["closed"] == []


@pytest.mark.parametrize("which", ["folder", "root"])
def test_a_key_damaged_on_the_phone_comes_from_the_server(account, tmp_path, which):
    """No delta brings it: the server's copy lies below the checkpoint."""
    _url, _db, laptop, connect = account
    key = _key(laptop, which)
    phone, view = connect()
    assert _read(view) == SECRETS
    phone.do("lock")
    _damage_on_the_phone(tmp_path / "phone", key)
    down = {"down": ["/api/sync"]}  # signed in, but nothing comes yet
    view = phone.do("unlock", username="admin", password=PASSWORD, fault=down)["view"]
    assert _read(view) == {t: v for t, v in SECRETS.items() if t not in LOCKED[which]}
    assert len(view["closed"]) == 1
    failed = phone.do("sync", fault=down)
    assert failed["error"] is not None and len(failed["view"]["closed"]) == 1, failed

    synced = phone.do("sync")
    assert synced["error"] is None and synced["view"]["dirty"] == [], synced
    assert _read(synced["view"]) == SECRETS and synced["view"]["closed"] == [], synced


@pytest.mark.parametrize("which", ["folder", "personal"])
def test_an_item_with_a_key_of_its_own_is_typed_in_a_folder_that_does_not_open(account, which):
    """It opens there, so it is changed and deleted there, under its own key."""
    url, db, laptop, connect = account
    folder = _folder(laptop, {"folder": "Old lab", "personal": "Mine"}[which])
    items = [laptop.create_entry(folder, name, _field("own"), tier=2) for name in ("kept", "dropped")]
    _syncs(laptop, url)
    _send_dead(db, laptop, url, _key(laptop, which))
    phone, view = connect()
    assert view["closed"] == [folder] and {"kept": "own", "dropped": "own"}.items() <= _read(view).items()
    assert phone.do("edit_entry", id=items[0], name="kept", value="typed")["error"] is None
    assert phone.do("delete_entry", id=items[1])["error"] is None
    sent = phone.do("sync")
    assert sent["error"] is None and sent["view"]["dirty"] == []
    _client(laptop, url).pull()
    assert laptop.get_field_value(items[0], "password") == "typed"
    assert items[1] not in {e["id"] for e in laptop.list_entries(folder)}
