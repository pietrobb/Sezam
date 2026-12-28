"""Stateful test finding SM64: a DEK whose folder is gone goes out as it is held.

The laptop deleted a folder; the server collected the folder's tombstone, and
the laptop's full resync kept the folder's DEK unbound (the server still names
the folder as its parent_ref, SM59). A key change sends every DEK of the
account; built with no parent_ref, that one made the server refuse the whole
atomic batch. The DEK goes out under the folder it remembers.
"""

from __future__ import annotations

from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_tombstone_gc_orphans_r5k1 import _gc

NEW_PASSWORD = "pw-2-Sezam!-landed"


def test_a_key_change_sends_a_detached_dek_under_its_folder(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "old", [{"key": "k", "value": "v"}])
    laptop_client.push()
    dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    laptop.delete_node(folder)
    laptop_client.push()

    _gc(db)
    assert laptop_client.full_resync(confirmed=True)["full_resync"]
    assert laptop.db.fetchone("SELECT node_id FROM deks WHERE id = ?", (dek,))["node_id"] is None

    change_keys(laptop, PASSWORD, NEW_PASSWORD)
    server_dek = next(o for o in db._storage["vault_objects"] if o["id"] == dek)
    assert server_dek["parent_ref"] == folder
    laptop.lock()
    phone.lock()
