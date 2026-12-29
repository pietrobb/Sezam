"""Review d150605 #1: an item without its folder.

Device A deleted folder F; device B of the same admin, not yet pulled, added
an entry to F and pushed. The server took the live entry below the deleted
folder (no parent check for an admin). A server that no longer sends F at all
left every new device and every full resync dead on 'FOREIGN KEY constraint
failed', and nobody could see the orphan to delete it.
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)


def _node_id(vault, name: str) -> str:
    return next(n["id"] for n in vault.list_nodes() if n["name"] == name)


def _root_entries(vault) -> dict[str, str]:
    root = vault.db.get_meta("root_node_id")
    return {e["name"]: e["id"] for e in vault.list_entries(root)}


def test_server_refuses_a_live_entry_below_a_deleted_folder(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F")
    laptop.create_entry(folder, "old", [{"key": "password", "value": "x", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)

    laptop.delete_node(folder)
    assert _client(laptop, url).push()["accepted"]

    late = phone.create_entry(
        _node_id(phone, "F"), "late", [{"key": "password", "value": "y", "sensitive": True}]
    )
    result = _client(phone, url).push()
    assert [c["id"] for c in result["conflicts"]] == [late]
    assert "parent folder" in result["conflicts"][0]["error"]
    assert not [o for o in db._storage["vault_objects"] if o["id"] == late]
    laptop.lock()
    phone.lock()


def test_new_device_and_full_resync_reattach_an_orphan(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F")
    laptop.create_entry(folder, "orphan", [{"key": "password", "value": "kept", "sensitive": True}])
    keep = laptop.create_node("Keep")
    laptop.create_entry(keep, "web", [{"key": "password", "value": "w", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)

    # The server has the entry and nothing of its folder, not even a mark.
    db._storage["vault_objects"] = [
        o for o in db._storage["vault_objects"] if o["id"] != folder
    ]

    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    orphan = _root_entries(phone)["orphan"]
    assert phone.get_field_value(orphan, "password") == "kept"

    assert _client(laptop, url).full_resync(confirmed=True)["full_resync"]
    orphan = _root_entries(laptop)["orphan"]
    assert laptop.get_field_value(orphan, "password") == "kept"
    assert [n["name"] for n in laptop.list_nodes()] == ["Keep"]
    laptop.lock()
    phone.lock()


def test_an_item_shown_below_the_root_goes_home_when_its_folder_comes(server, tmp_path):  # noqa: F811
    """The server keeps the folder back once and sends it later. The item was
    moved on the phone alone: left below the root, the two devices would show
    it in different places for good."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F")
    laptop.create_entry(folder, "orphan", [{"key": "password", "value": "kept", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    objects = db._storage["vault_objects"]
    kept_back = next(o for o in objects if o["id"] == folder)
    objects.remove(kept_back)
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    assert "orphan" in _root_entries(phone)

    objects.append(kept_back)
    laptop.rename_node(folder, "F2")
    assert not _client(laptop, url).push()["conflicts"]
    _client(phone, url).pull()
    assert "orphan" not in _root_entries(phone)
    assert [e["name"] for e in phone.list_entries(folder)] == ["orphan"]
    laptop.lock()
    phone.lock()
