"""Review 12 of d70aba5, N4 (web): the import after a password change sent
items under a key the server never got.

The page saved what a restored server lost to a file (R11-P0-1): a folder F
with its own key, sealed under the KEK of that day, and an item f1 in it.
The password was changed on the desktop, then the file imported in a new
session. The current KEK did not open F's key, so the import left the key
out and queued F and f1, sealed under it: the push sent them and every
device showed "encrypted entry".

Now the file carries the KDF salt it was sealed under; a key the current
KEK does not open asks for the password of that day and goes out re-wrapped
under the current KEK. Without it, nothing sealed under that key is queued.
"""

from __future__ import annotations

import copy
import json

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    NEW_PASSWORD,
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _saved_file(url, db, tmp_path) -> tuple[str, str]:
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        backup = copy.deepcopy(db._storage)
        assert tab.do("save_object", mode="folder", name="F", parent="ROOT")["error"] is None
        f = {n["name"]: n["id"] for n in tab.do("refresh")["view"]["nodes"]}["F"]
        saved = tab.do("save_object", mode="entry", name="f1", parent=f, fields=[{"key": "password", "value": "f1"}])
        assert saved["error"] is None, saved
        assert not tab.do("refresh")["view"]["dirty"]
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None and len(taken["downloads"]) == 1, taken
        assert any(o["object_type"] == "dek" and o["parent_ref"] == f
                   for o in json.loads(taken["downloads"][0])["objects"])
        return f, taken["downloads"][0]
    finally:
        tab.kill()


def _change_password_on_the_desktop(laptop, url) -> None:
    proof = laptop.change_password(PASSWORD, NEW_PASSWORD)
    proof[:] = b"\x00" * len(proof)
    laptop.unlock(NEW_PASSWORD)
    _client(laptop, url).push()


def test_the_import_after_a_password_change_sends_items_under_a_key_the_server_gets(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    f, text = _saved_file(url, db, tmp_path)
    _change_password_on_the_desktop(laptop, url)

    tab = WebTab(url, tmp_path / "import.log")
    try:
        assert tab.do("login", username="admin", password=NEW_PASSWORD)["error"] is None
        # The password the file was saved under, asked for its folder key.
        imported = tab.do("import_unsent", text=text, confirm=True, takeover_password=PASSWORD)
        assert imported["error"] is None, imported
        assert tab.do("retry")["error"] is None
        back = tab.do("refresh")
        assert back["error"] is None and not back["view"]["dirty"], back
    finally:
        tab.kill()

    other = WebTab(url, tmp_path / "other.log")
    try:
        fresh = other.do("login", username="admin", password=NEW_PASSWORD)
        assert fresh["error"] is None, fresh
        # An undecryptable entry has no name: look it up by its folder.
        shown = [e for e in fresh["view"]["entries"] if e["parent_ref"] == f]
        assert [(e["undecryptable"], e["password"]) for e in shown] == [(False, "f1")], shown
    finally:
        other.kill()
    _client(laptop, url).pull()
    (entry,) = laptop.list_entries(f)
    assert laptop.get_field_value(entry["id"], "password") == "f1"
    laptop.lock()


def test_without_the_former_password_nothing_goes_out_under_the_key(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    f, text = _saved_file(url, db, tmp_path)
    _change_password_on_the_desktop(laptop, url)

    tab = WebTab(url, tmp_path / "import.log")
    try:
        assert tab.do("login", username="admin", password=NEW_PASSWORD)["error"] is None
        imported = tab.do("import_unsent", text=text)  # the dialog cancelled
        assert imported["error"] is not None and "sync.import_unsent_done" in imported["error"], imported
        assert tab.do("retry")["error"] is None
        assert not tab.do("refresh")["view"]["dirty"]
    finally:
        tab.kill()
    _client(laptop, url).pull()
    assert laptop.list_entries(f) == [] if any(n["id"] == f for n in laptop.list_nodes()) else True
    assert not any(n["id"] == f for n in laptop.list_nodes()), "a folder went out under a key the server lacks"
    laptop.lock()
