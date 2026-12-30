"""Stateful test finding SM64: the key of a folder that is not here goes out under that folder.

The laptop deleted folder F. The phone, not yet synchronised, had made a folder
below F with an item in it. The server refused both and took the new folder's
key. So the laptop holds a key without its folder, and remembers the folder's
name for it. A password change sends every key of the account; this one goes
out under the folder it remembers. Sent under none, it made the server of that
time refuse the whole change; today's would lose the name of the folder.

The end of the story (SM59): the phone's unsent work brings F back at its next
sync, the key is bound to its folder again, and the typed text opens on both.
"""

from __future__ import annotations

import pytest

from sezam.vault.sync_client import KeyEpochStale
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices

NEW_PASSWORD = "pw-2-Sezam!-landed"


def _folder_of_key(vault, dek: str):
    return vault.db.fetchone("SELECT node_id FROM deks WHERE id = ?", (dek,))["node_id"]


def test_a_key_change_sends_a_detached_dek_under_its_folder(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    folder = phone.create_node("Sub", parent_id=_folder(phone))
    entry = phone.create_entry(folder, "typed", [{"key": "k", "value": "v"}])
    dek = phone.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    laptop.delete_node(_folder(laptop))
    assert not _client(laptop, url).push()["conflicts"]
    assert {c["id"] for c in _client(phone, url).push()["conflicts"]} == {folder, entry}
    _client(laptop, url).pull()
    assert _folder_of_key(laptop, dek) is None

    change_keys(laptop, PASSWORD, NEW_PASSWORD)
    server_dek = next(o for o in db._storage["vault_objects"] if o["id"] == dek)
    assert server_dek["parent_ref"] == folder

    with pytest.raises(KeyEpochStale):
        _client(phone, url).pull()
    _client(phone, url).adopt_rotated_key_material(phone, NEW_PASSWORD)
    phone_client = _client(phone, url)
    phone_client.pull()
    assert not phone_client.push()["conflicts"]
    _client(laptop, url).pull()
    assert _folder_of_key(laptop, dek) == folder
    for device in (laptop, phone):
        assert device.get_field_value(entry, "k") == "v"
        device.lock()
