"""Review 11 part 5.6 (R11-P2-6m, desktop E5): search shows a moved
folder's items under their new path.

move_entry and rename_node update the in-memory FTS index; move_node did
not, so until the next unlock every item below a moved folder was found
under the folder's old path (and opened from there in the GUI's search)."""

from __future__ import annotations

from sezam.crypto.kdf import Argon2Params
from sezam.vault.crud import Vault

FAST = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def test_items_below_a_moved_folder_are_found_under_the_new_path(tmp_path):
    vault = Vault.create(str(tmp_path / "vault"), "correct-horse-battery-staple!", FAST)
    old = vault.create_node("Old")
    new = vault.create_node("New")
    folder = vault.create_node("Servers", parent_id=old)
    deep = vault.create_node("Deep", parent_id=folder)
    vault.create_entry(folder, "hetzner", [{"key": "password", "value": "x", "sensitive": True}])
    vault.create_entry(deep, "backup", [{"key": "password", "value": "y", "sensitive": True}])

    vault.move_node(folder, new)

    paths = {r["name"]: r["path"] for r in vault.search("hetzner") + vault.search("backup")}
    assert set(paths) == {"hetzner", "backup"}
    assert all("New" in path and "Old" not in path for path in paths.values()), paths
    vault.lock()
