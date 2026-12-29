"""Review 12 of d70aba5 (web): the import took the file's unsigned base_*.

A copy in the file of unsent changes is signed; its base_version and
base_payload_hash are not. The import queued a copy over the server's
current one when the file's base_* named that one, and the push sealed a
copy not above its base again one above it (as the sender still does): a file
whose base_* named the newest server copy put an older signed content of
the item back over it, on every device, with no conflict shown.

Now a copy whose signed version is not above the server's current one is a
conflict, whatever the file's base_* say: the user decides.
"""

from __future__ import annotations

import copy
import json

from sezam import cli
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _server_copy(db, object_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == object_id)


def test_a_forged_base_brings_no_older_content_back(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    entry = laptop.create_entry(folder, "db01", [{"key": "password", "value": "first"}])
    cli._server_connect_flow(url, laptop, PASSWORD)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        backup = copy.deepcopy(db._storage)
        edited = tab.do("save_object", mode="entry", id=entry, fields=[{"key": "password", "value": "old"}])
        assert edited["error"] is None and not edited["view"]["dirty"], edited
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None and len(taken["downloads"]) == 1, taken
        saved = json.loads(taken["downloads"][0])

        # The item is changed on the laptop since: the server's newest copy.
        _client(laptop, url).pull()
        laptop.update_entry(entry, fields=[{"key": "password", "value": "newest"}])
        assert _client(laptop, url).push()["conflicts"] == []
        newest = _server_copy(db, entry)
        assert tab.do("refresh")["error"] is None

        # The file's unsigned base_* now name that copy.
        for obj in saved["objects"]:
            if obj["id"] == entry:
                obj["base_version"] = newest["version"]
                obj["base_payload_hash"] = newest["payload_hash"]
        imported = tab.do("import_unsent", text=json.dumps(saved))
        assert imported["error"] is None or "sync.import_unsent_done" in imported["error"], imported
        assert entry in imported["view"]["conflicts"], imported["view"]
        # R13 i16: queued as every conflict is; Retry names it and sends nothing over the newest copy.
        assert "Sync conflict" in (tab.do("retry")["error"] or "")
        assert _server_copy(db, entry)["payload_hash"] == newest["payload_hash"]
    finally:
        tab.kill()
    _client(laptop, url).pull()
    assert laptop.get_field_value(entry, "password") == "newest"
    laptop.lock()
