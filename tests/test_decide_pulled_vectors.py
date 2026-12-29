"""Package 3.2: tests/vectors/decide_pulled.json, what a pulled copy does to an
unsent change: through the core as the desktop and the page load it, and with
real rows of the desktop."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from sezam.vault import oplock, outbox, pending_states, sync_collect, sync_core
from sezam.vault.sync_client import SyncClient
from sezam.vault.trash import list_history, read_history, restore_entry
from tests.node_support import node_problem
from tests.test_integration_client_server import _client, _vault, server  # noqa: F401
from tests.test_lost_update_base_version_sm1 import _set, _two_devices
from tests.test_review_web import _run_source

PATH = Path(__file__).parent / "vectors" / "decide_pulled.json"
CASES = json.loads(PATH.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_case(case):
    assert sync_core.call("decide_pulled", unsent=case["unsent"], pulled=case["pulled"]) == case["expect"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page's core")
def test_the_page_module_gives_each_case():
    """The core the page loads answers the same; a core mutant must die here too."""
    got = _run_source("", "SezamSyncCore.call('decide_pulled_batch', {items: %s})" % json.dumps(
        [{"unsent": c["unsent"], "pulled": c["pulled"]} for c in CASES]))
    assert got == [c["expect"] for c in CASES]


# The second pass (B2) asks these two; in the pull they are questions. And the
# row's number goes out as it is until the sender gives it (B2 too).
DESKTOP = {5: "conflict", 6: "conflict", "my_own_with_a_number_above_the_rows": "conflict"}


@pytest.fixture(scope="module")
def desk(tmp_path_factory):
    vault = _vault(tmp_path_factory.mktemp("desk") / "vault", "admin")
    yield vault, SyncClient(vault.db, "http://127.0.0.1:9", vault.keypair, "ME")
    vault.lock()


class Folder:
    """A folder's row, its base, its made-from copy and what was sent, as the
    desktop stores them, and a pull that brings ``theirs``."""

    def __init__(self, desk, case):
        (self.vault, self.client), self.case = desk, case
        self.db, self.item, base = self.vault.db, self.vault.create_node("X"), case["unsent"]["base"]
        # A row that hung below the root says nothing of its folder on the server.
        self.folders = {None: None, "root": self.db.get_meta("root_node_id"),
                        **{name: self.vault.create_node(name) for name in "FGH"}}
        if base:
            outbox.drop_write(self.db, self.item)
            self.write(base)
            outbox.queue_write(self.db, self.item)
            if "is_deleted" not in base:
                self.db.execute("DELETE FROM vault_meta WHERE key = 'queued_base_copy:' || ?", (self.item,))
        self.write(case["unsent"])
        theirs = case["pulled"]
        self.db.execute("INSERT INTO object_sent_version (object_id, version, payload_hash) VALUES (?, ?, ?)",
                        (self.item, theirs["version"], self.as_row(theirs)["hash"]))

    def write(self, copy):
        self.db.execute("UPDATE nodes SET version = ?, encrypted_meta = ?, parent_id = ?, is_deleted = ? WHERE id = ?", (
            copy["version"], copy["hash"].encode(), self.folders[copy.get("parent_ref", "root")],
            copy.get("is_deleted", False), self.item))

    def as_row(self, copy):
        return {"version": copy["version"], "hash": hashlib.sha256(copy["hash"].encode()).hexdigest(),
                "parent_ref": self.folders[copy.get("parent_ref", "root")], "is_deleted": copy.get("is_deleted", False)}

    def row(self):
        found = self.db.fetchone("SELECT * FROM nodes WHERE id = ?", (self.item,))
        return {"version": found["version"], "hash": hashlib.sha256(found["encrypted_meta"]).hexdigest(),
                "parent_ref": found["parent_id"], "is_deleted": bool(found["is_deleted"])}

    def pull(self):
        """What is not my own is signed by a colleague, also when its number and
        bytes are those of something I sent."""
        theirs = self.case["pulled"]
        with self.db.transaction():
            self.client._apply_pulled_object({
                "id": self.item, "object_type": "node", "version": theirs["version"],
                "is_deleted": int(theirs["is_deleted"]), "payload": base64.b64encode(theirs["hash"].encode()).decode(),
                "payload_hash": self.as_row(theirs)["hash"], "parent_ref": self.folders[theirs["parent_ref"]],
                "signature_user_id": "ME" if theirs["own_earlier_push"] else "COLLEAGUE"})

    def ends_as(self, expect):
        mine, theirs, base = self.case["unsent"], self.case["pulled"], self.case["unsent"]["base"]
        asked = self.db.fetchone("SELECT 1 FROM sync_conflicts WHERE object_id = ?", (self.item,)) is not None
        assert (asked, outbox.has_write(self.db, self.item)) == (expect == "conflict", expect != "sent")
        assert self.row() == self.as_row(theirs if expect == "sent" else mine)
        if expect != "sent":
            on = theirs if expect == "adopt_as_base" else base
            assert self.client._base(self.item) == ((on["version"], self.as_row(on)["hash"]) if on else None)


@pytest.mark.parametrize("case", [c for c in CASES if c["unsent"]], ids=lambda c: c["name"])
def test_the_desktop_gives_each_case(desk, case):
    folder = Folder(desk, case)
    folder.pull()
    folder.ends_as(DESKTOP.get(case["line"]) or DESKTOP.get(case["name"]) or case["expect"])


def _named(name):
    return next(c for c in CASES if c["name"] == name)


def test_a_row_of_a_waiting_re_key_is_asked_about_as_before(desk):
    """It leaves with the re-key, or the re-key is short of it on every push."""
    folder = Folder(desk, _named("both_deleted_it"))
    with oplock.exclusive(folder.db.path):
        pending_states.set_rekey_batch(folder.db, {"object_ids": [folder.item]})
        folder.pull()
        pending_states.clear_rekey_batch(folder.db)
    folder.ends_as("conflict")


def test_a_made_from_copy_that_is_not_the_base_says_nothing(desk):
    """The base moved to a copy this device did not keep (a push told it so)."""
    case = _named("my_base")
    folder = Folder(desk, {**case, "pulled": {**case["pulled"], "parent_ref": "G"}})
    folder.db.execute("UPDATE vault_meta SET value = json_set(value, '$.version', 2) "
                      "WHERE key = 'queued_base_copy:' || ?", (folder.item,))
    folder.pull()
    folder.ends_as("keep_unsent")


def test_what_i_typed_before_both_deleted_it_is_among_the_older_versions(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone, entry_id = _two_devices(url, tmp_path)
    _set(phone, entry_id, "typed and never sent")
    phone.delete_entry(entry_id)
    laptop.delete_entry(entry_id)
    assert _client(laptop, url).push()["accepted"]

    client = _client(phone, url)
    client.pull()
    assert client.get_pull_conflicts() == [] and not outbox.has_write(phone.db, entry_id)
    restore_entry(phone, entry_id)
    kept = [f["value"] for h in list_history(phone, entry_id) for f in read_history(phone, entry_id, h["id"])]
    assert "typed and never sent" in kept
    laptop.lock()
    phone.lock()


def test_a_deleted_text_that_does_not_open_here_is_asked_about(server, tmp_path, monkeypatch):  # noqa: F811
    """It cannot go to the older versions, so nothing takes its place unasked."""
    url, _db = server
    laptop, phone, entry_id = _two_devices(url, tmp_path)
    _set(phone, entry_id, "typed and never sent")
    phone.delete_entry(entry_id)
    laptop.delete_entry(entry_id)
    assert _client(laptop, url).push()["accepted"]
    held = phone.db.fetchone("SELECT encrypted_data FROM entries WHERE id = ?", (entry_id,))[0]

    client = _client(phone, url)
    monkeypatch.setattr(client, "_keep_replaced_fields", lambda *_a, **_k: False)
    client.pull()
    assert [c["id"] for c in client.get_pull_conflicts()] == [entry_id]
    assert phone.db.fetchone("SELECT encrypted_data FROM entries WHERE id = ?", (entry_id,))[0] == held
    laptop.lock()
    phone.lock()


def test_a_delete_of_a_too_large_item_keeps_it_whole_after_a_lost_reply(server, tmp_path, monkeypatch):  # noqa: F811
    """The delete goes out without the content (sync_collect); the copy that
    comes back is that delete, and the trash here still has everything."""
    url, _db = server
    laptop, phone, entry_id = _two_devices(url, tmp_path)
    _set(laptop, entry_id, "too large to send")
    laptop.delete_entry(entry_id)
    monkeypatch.setattr(sync_collect, "payload_too_large", lambda size: True)
    client = _client(laptop, url)
    real = client._request

    def lose_reply(method, path, *args, **kwargs):
        result = real(method, path, *args, **kwargs)
        if method == "POST" and path == "/api/sync":
            raise RuntimeError("reply lost")
        return result

    monkeypatch.setattr(client, "_request", lose_reply)
    with pytest.raises(RuntimeError, match="reply lost"):
        client.push()
    monkeypatch.setattr(client, "_request", real)
    client.pull()
    assert client.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, entry_id)
    restore_entry(laptop, entry_id)
    assert laptop.get_field_value(entry_id, "password") == "too large to send"
    laptop.lock()
    phone.lock()
