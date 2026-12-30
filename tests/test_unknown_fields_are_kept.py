"""An edit keeps what this program has no name for.

Each program writes keys the others do not know: the phone puts an item's
notes into its data beside the fields, the desktop notes a folder's and an
item's AI settings and that a field is a TOTP seed. The desktop built an item
it edited or moved again from the names it knows, so the phone's notes were
gone on every device; the page did the same to the notes, to a field's type
and to a folder's AI setting. The phone, last, dropped with every edit the
item's AI settings, its time of creation and that a field is a TOTP seed.
"""

from __future__ import annotations

import json

import pytest

from sezam import cli
from sezam.crypto.aead import BlobKind, encrypt, parse_envelope
from sezam.models import EntryData, bytes_to_ulid, ulid_to_bytes
from sezam.vault import outbox
from sezam.vault.crud import Vault
from sezam.vault.sealed import open_sealed
from sezam.vault.trash import restore_entry
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

META = {"name": "Router", "created_at": 5, "modified_at": 5, "colour": "red"}
DATA = {"notes": "typed on the phone", "fields": [
    {"key": "password", "value": "old", "sensitive": True, "sort_order": 0, "hint": "of another program"},
    {"key": "code", "value": "JBSWY3DP", "sensitive": True, "sort_order": 1, "field_type": "totp"},
]}


def _row(vault: Vault, object_id: str):
    return vault.db.fetchone("SELECT *, 'entry' AS kind FROM entries WHERE id = ?", (object_id,)) or (
        vault.db.fetchone("SELECT *, 'node' AS kind FROM nodes WHERE id = ?", (object_id,)))


def _key(vault: Vault, blob: bytes) -> tuple[bytes, bytes]:
    raw_id = parse_envelope(bytes(blob)).dek_id
    return raw_id, vault.dek_mgr.unlock_dek(bytes_to_ulid(raw_id))


def _content(vault: Vault, object_id: str, column: str, kind: BlobKind) -> dict:
    row = _row(vault, object_id)
    _, key = _key(vault, row[column])
    return json.loads(open_sealed(row[column], key, object_id, row["version"], kind, deleted=bool(row["is_deleted"]))[0])


def _written_elsewhere(vault: Vault, object_id: str, **columns) -> None:
    """The row's sealed content as another program wrote it."""
    row = _row(vault, object_id)
    table = {"entry": "entries", "node": "nodes"}[row["kind"]]
    with vault.db.transaction():
        outbox.queue_write(vault.db, object_id)
        for column, (kind, content) in columns.items():
            raw_id, key = _key(vault, row[column])
            vault.db.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?", (encrypt(
                json.dumps(content).encode(), key, raw_id, ulid_to_bytes(object_id), row["version"],
                blob_kind=kind), object_id))


@pytest.fixture
def vault(tmp_path):
    v = Vault.create(tmp_path / "vault", PASSWORD)
    v.unlock(PASSWORD)
    yield v
    v.lock()


@pytest.fixture
def item(vault):
    entry = vault.create_entry(vault.create_node("Net"), "Router", [{"key": "password", "value": "x"}])
    _written_elsewhere(vault, entry, encrypted_meta=(BlobKind.ENTRY_META, META),
                       encrypted_data=(BlobKind.ENTRY_DATA, DATA))
    return entry


def _item_kept(vault: Vault, entry: str, **data) -> None:
    meta = _content(vault, entry, "encrypted_meta", BlobKind.ENTRY_META)
    assert meta["colour"] == "red" and meta["created_at"] == 5
    assert _content(vault, entry, "encrypted_data", BlobKind.ENTRY_DATA) == {**DATA, **data}


def test_an_edit_on_the_desktop_keeps_the_notes_of_the_phone(vault, item):
    vault.update_entry(item, name="Router 2")
    _item_kept(vault, item)
    # What the item window sends: the value typed, and only the names it knows.
    typed = [{"key": f["key"], "value": f["value"], "sensitive": True, "sort_order": i}
             for i, f in enumerate(DATA["fields"])]
    typed[0]["value"] = "new"
    vault.update_entry(item, fields=typed)
    _item_kept(vault, item, fields=[{**DATA["fields"][0], "value": "new"}, DATA["fields"][1]])


def test_a_move_on_the_desktop_keeps_the_notes_of_the_phone(vault, item):
    vault.move_entry(item, vault.create_node("Elsewhere"))
    _item_kept(vault, item)


def test_a_removed_field_takes_what_belonged_to_it_along(vault, item):
    vault.update_entry(item, fields=[{"key": "user", "value": "admin"}, {"key": "code", "value": "JBSWY3DP"}])
    fields = _content(vault, item, "encrypted_data", BlobKind.ENTRY_DATA)["fields"]
    assert [f["key"] for f in fields] == ["user", "code"]
    assert "hint" not in fields[0] and fields[1]["field_type"] == "totp"


def test_what_the_desktop_does_not_know_is_not_read_out(vault, item):
    """The windows, the export and the AI broker choose what to show by the
    names they know; a secret under another name must not slip through."""
    shown = vault.read_entry(item)
    assert "notes" not in shown and "colour" not in shown
    assert all(set(f) <= {"key", "value", "sensitive", "sort_order", "field_type"} for f in shown["fields"])
    assert "typed on the phone" not in repr(EntryData.from_json(json.dumps(DATA).encode()))


@pytest.mark.parametrize("change", ["rename", "move"])
def test_a_folder_changed_on_the_desktop_keeps_what_it_does_not_know(vault, change):
    folder = vault.create_node("Net")
    _written_elsewhere(vault, folder, encrypted_meta=(BlobKind.NODE_META, {"name": "Net", "colour": "blue"}))
    if change == "rename":
        vault.rename_node(folder, "Network")
    else:
        vault.move_node(folder, vault.create_node("Above"))
    assert _content(vault, folder, "encrypted_meta", BlobKind.NODE_META)["colour"] == "blue"


def test_the_page_keeps_what_its_form_does_not_show(server, tmp_path):  # noqa: F811
    """An edit and a delete of an item, and a new name of a folder, on the page."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Net", ai_read_secret=False)
    edited, deleted = (laptop.create_entry(folder, name, [{"key": "password", "value": "x"}])
                       for name in ("Router", "Switch"))
    for entry in (edited, deleted):
        _written_elsewhere(laptop, entry, encrypted_meta=(BlobKind.ENTRY_META, META),
                           encrypted_data=(BlobKind.ENTRY_DATA, DATA))
    cli._server_connect_flow(url, laptop, PASSWORD)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        fields = [{**f, "value": "new"} if f["key"] == "password" else f for f in DATA["fields"]]
        assert tab.do("save_object", mode="entry", id=edited, name="Router", fields=fields)["error"] is None
        assert tab.do("save_object", mode="folder", id=folder, name="Network")["error"] is None
        assert tab.do("delete_entry", id=deleted)["error"] is None
    finally:
        tab.kill()

    _client(laptop, url).pull()
    assert laptop.read_entry(edited)["fields"][0]["value"] == "new"
    _item_kept(laptop, edited, fields=[{**DATA["fields"][0], "value": "new"}, DATA["fields"][1]])
    assert laptop.read_node(folder)["name"] == "Network" and laptop.read_node(folder)["ai_read_secret"] is False
    other = _vault(tmp_path / "other", "admin")  # it never had the item: all it knows is what the delete carries
    cli._server_connect_flow(url, other, PASSWORD)
    _client(other, url).pull()
    restore_entry(other, deleted)
    _item_kept(other, deleted)
    other.lock()
    restore_entry(laptop, deleted)
    _item_kept(laptop, deleted)
    laptop.lock()


@pytest.mark.skipif(flutter() is None, reason="flutter is not installed")
def test_an_edit_on_the_phone_keeps_what_the_desktop_wrote(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    entry = laptop.create_entry(laptop.create_node("Net"), "Router", [{"key": "password", "value": "x"}])
    _written_elsewhere(laptop, entry, encrypted_meta=(BlobKind.ENTRY_META, {**META, "tier": 1, "allowed_actions": ["ssh"]}),
                       encrypted_data=(BlobKind.ENTRY_DATA, DATA))
    cli._server_connect_flow(url, laptop, PASSWORD)

    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        fields = [{**DATA["fields"][0], "value": "new"}, DATA["fields"][1]]
        assert phone.do("edit_entry", id=entry, name="Router 2", fields=fields)["error"] is None
        assert phone.do("push")["error"] is None
    finally:
        phone.close()

    _client(laptop, url).pull()
    shown = laptop.read_entry(entry)
    assert (shown["name"], shown["tier"], shown["allowed_actions"]) == ("Router 2", 1, ["ssh"])
    assert shown["modified_at"] > 5
    _item_kept(laptop, entry, fields=fields)
    laptop.lock()
