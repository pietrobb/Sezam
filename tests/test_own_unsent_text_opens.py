"""My own unsent text stays readable on this desktop, whatever became of the
key it was typed under (package 3.2, part A; the reading rule of
vault/own_text.py).

Something is typed in a shared folder and waits to be sent. Meanwhile the
folder gets a new key, or this device refuses the server's team log. Every
reader took the folder's key of today: ``list_entries`` left the text out
without a word, the others failed, and it could not be typed on. A pull hid
that by sealing what waits again before anybody looked; the next parts of the
package seal it when it is sent.

What was not typed here stays as shut as before, and so does all of it for an
AI agent.
"""

from __future__ import annotations

import pytest
from nacl.exceptions import CryptoError

from sezam import cli
from sezam.crypto.aead import BlobKind, decrypt, encrypt, encrypt_dek_wrap
from sezam.mcp.approval import ApprovalManager
from sezam.mcp.broker import MCPBroker
from sezam.models import ulid_to_bytes
from sezam.vault import key_store, outbox, queued_base, trash
from sezam.vault.misplaced import header_key
from sezam.vault.team_log_state import TeamLogMismatch
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)

NOT_OPENED = (CryptoError, KeyError, ValueError, TeamLogMismatch)
STATES = ("log_refused", "new_key_not_here", "new_key_here")
FIELD = [{"key": "password", "value": "typed value", "sensitive": True}]


def _own_text(vault, item):
    from sezam.vault.own_text import own_text

    return own_text(vault.dek_mgr, item)


class Typed:
    """Ops holds items and the folders Sub, Box and Quiet, all on the server.
    Then, unsent: x changed, Sub renamed, an item made in Sub, one and Box moved
    there, one taken out of the trash. Nothing is typed in still and Quiet; carried is
    queued, but only sealed again, and carrier as it was."""

    def __init__(self, vault, url, ops):
        self.vault, self.ops = vault, ops
        self.old_key = vault.dek_mgr.get_dek_for_node(ops)[0]
        self.sub, self.box, self.quiet = (
            vault.create_node(name, ops, create_dek=False) for name in ("Sub", "Box", "Quiet"))
        self.x, self.still, self.carried, self.carrier, self.moved, self.restored = (
            vault.create_entry(self.ops, name, [{"key": "password", "value": "v1", "sensitive": True}])
            for name in ("x", "still", "carried", "carrier", "moved", "restored"))
        client = _client(vault, url)
        assert client.push()["conflicts"] == []
        vault.delete_entry(self.restored)
        assert client.push()["conflicts"] == []
        client.pull()
        assert not outbox.queued_ids(vault.db, "entries") | outbox.queued_ids(vault.db, "nodes")
        vault.update_entry(self.x, name="typed x", fields=FIELD, tags=["typed tag"])
        vault.rename_node(self.sub, "typed Sub")
        self.new = vault.create_entry(self.sub, "typed new", FIELD, tier=0)
        vault.move_entry(self.moved, self.sub)
        vault.move_node(self.box, self.sub)
        trash.restore_entry(vault, self.restored)
        row, (dek_id, dek) = self.row(self.carried), vault.dek_mgr.get_dek_for_node(ops)
        meta, data = (encrypt(
            decrypt(row[column], dek, ulid_to_bytes(self.carried), 1), dek, ulid_to_bytes(dek_id),
            ulid_to_bytes(self.carried), 2, kind) for column, kind in (
                ("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA)))
        with vault.db.transaction(immediate=True):
            outbox.queue_write(vault.db, self.carried)
            vault.db.execute("UPDATE entries SET encrypted_meta = ?, encrypted_data = ?, version = 2 WHERE id = ?",
                             (meta, data, self.carried))
            outbox.queue_write(vault.db, self.carrier)
            vault.db.execute(  # queued by a program that kept no made-from copy yet
                "DELETE FROM vault_meta WHERE key = ?", (queued_base.PREFIX + self.carrier,))

    def new_key(self, folder, here):
        """``folder`` and what is in it have a new key, as after somebody's key
        change; nothing in it is sealed again. Not ``here``: its key is still
        on its way to this device."""
        vault, old = self.vault, self.vault.dek_mgr.get_dek_for_node(folder)[0]
        with vault.db.transaction(immediate=True):
            new, _ = vault.dek_mgr.create_dek("folder", folder)
            vault.db.execute("UPDATE nodes SET dek_id = ? WHERE dek_id = ?", (new, old))
            if not here:
                self.forget_kept(new)
                shut = encrypt_dek_wrap(bytes(32), bytes(32), ulid_to_bytes(new), ulid_to_bytes(new))
                vault.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (shut, new))
                vault.db.set_meta_json("foreign_dek_ids", [new])

    def forget_kept(self, dek_id):
        """As if this device had not kept that key yet (the store only grows)."""
        self.vault.db.execute("DROP TRIGGER IF EXISTS key_store_no_delete")
        self.vault.db.execute("DELETE FROM key_store WHERE id = ?", (dek_id,))

    def row(self, item):
        return self.vault.db.fetchone("SELECT * FROM entries WHERE id = ?", (item,))

    def key_of(self, item):
        return header_key(self.row(item)["encrypted_meta"])


def _enter(typed, state):
    vault = typed.vault
    if state == "log_refused":
        vault.db.execute(
            "UPDATE team_log SET hash = ? WHERE seq = (SELECT MAX(seq) FROM team_log)", ("00" * 32,))
    else:
        typed.new_key(typed.ops, here=state == "new_key_here")
    vault.lock()
    vault.unlock(PASSWORD)


@pytest.fixture
def typed(server, tmp_path):  # noqa: F811
    url, _ = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    cli._server_connect_flow(url, admin, PASSWORD)
    _share_with_logged_member(url, admin, _logged_member(url, tmp_path, admin, "bob"), ops, "write")
    yield Typed(admin, url, ops)
    admin.lock()


def _named(rows):
    return {row["name"] for row in rows}


# Every reader of section 3 of the design: what it says of the typed text.
READERS = {
    "read_node": lambda v, t: v.read_node(t.sub)["name"] == "typed Sub",
    "read_node, moved": lambda v, t: v.read_node(t.box)["name"] == "Box",
    "list_nodes": lambda v, t: "typed Sub" in _named(v.list_nodes(t.ops)),
    "path": lambda v, t: v._build_node_path(t.sub).endswith("typed Sub"),
    "read_entry": lambda v, t: v.read_entry(t.x)["fields"][0]["value"] == "typed value",
    "read_entry, new": lambda v, t: v.read_entry(t.new)["fields"][0]["value"] == "typed value",
    "get_field_value": lambda v, t: v.get_field_value(t.x, "password") == "typed value",
    "read_entry_policy": lambda v, t: v.read_entry_policy(t.new)["tier"] == 0,
    "list_entries": lambda v, t: "typed x" in _named(v.list_entries(t.ops)),
    "list_entries, new and moved": lambda v, t: _named(v.list_entries(t.sub)) == {"typed new", "moved"},
    "read_entry, restored": lambda v, t: v.read_entry(t.restored)["name"] == "restored",
    "search": lambda v, t: {"typed x", "typed new"} <= _named(v.search("typed")),
    "deep_search": lambda v, t: {"typed x", "typed new"} <= _named(v.deep_search("typed value")),
    "export": lambda v, t: {"typed x", "typed new"} <= _named(cli._collect_all_entries(v, t.ops)),
}


def _says(reader, typed):
    try:
        return "ok" if reader(typed.vault, typed) else "left out"
    except NOT_OPENED as exc:
        return f"{type(exc).__name__}: {exc}"


@pytest.mark.parametrize("state", STATES)
def test_every_reader_shows_my_unsent_text(typed, state):
    _enter(typed, state)
    assert {name: _says(reader, typed) for name, reader in READERS.items()} == dict.fromkeys(READERS, "ok")


@pytest.mark.parametrize("state", STATES)
def test_what_was_not_typed_here_stays_shut(typed, state):
    """The rule is for my unsent text alone: a confirmed item, and one that is
    queued but says what the server's copy says, open as they did."""
    _enter(typed, state)
    vault = typed.vault
    for item in (typed.still, typed.carried, typed.carrier):
        with pytest.raises(NOT_OPENED):
            vault.read_entry(item)
        assert _own_text(vault, item) is None
    with pytest.raises(NOT_OPENED):
        vault.read_node(typed.quiet)
    assert _named(vault.list_entries(typed.ops)) == {"typed x", "restored"}
    # Quiet is held, so it is listed, without its name (tests/test_what_is_held_is_listed.py).
    assert _named(vault.list_nodes(typed.ops)) == {"typed Sub", f"(folder {typed.quiet[-8:]})"}
    assert _named(vault.search("still")) == set()
    if state != "new_key_here":  # a folder with nothing of mine lists nothing and says that it does not open
        assert vault.list_entries(typed.quiet) == []
        assert "does not open" in vault.why_closed(typed.quiet)


@pytest.mark.parametrize("state", ["new_key_not_here", "new_key_here"])
def test_i_type_on_my_unsent_text(typed, state):
    """Typing again is not refused for a key somebody else has to send: then
    the text stays under the key it lies under. Else it goes under today's."""
    vault, now = typed.vault, "typed again"
    _enter(typed, state)
    vault.update_entry(typed.x, fields=[{"key": "password", "value": now, "sensitive": True}])
    vault.rename_node(typed.sub, now)
    key = typed.old_key if state == "new_key_not_here" else vault.dek_mgr.get_dek_for_node(typed.ops)[0]
    assert typed.key_of(typed.x) == key
    assert vault.read_entry(typed.x)["fields"][0]["value"] == now
    assert vault.read_node(typed.sub)["name"] == now
    before = trash.list_history(vault, typed.x)[0]["id"]
    assert vault.db.fetchone("SELECT dek_id FROM entry_history WHERE id = ?", (before,))["dek_id"] == typed.old_key
    if state == "new_key_here":  # the history opens as ever, by the log
        assert trash.read_history(vault, typed.x, before)[0]["value"] == "typed value"
    # What is not mine to type on is refused as before.
    with pytest.raises(NOT_OPENED):
        vault.update_entry(typed.still, name=now)


def test_an_item_that_leaves_tier_2_waits_under_its_own_key(typed):
    """Its row names that key, so it opens the usual way; once the folder's key
    is here, the item takes that one."""
    vault = typed.vault
    home = vault.create_node("Home")
    item = vault.create_entry(home, "secret", FIELD, tier=2)
    own, folder_key = typed.row(item)["dek_id"], vault.dek_mgr.get_dek_for_node(home)[0]
    typed.new_key(home, here=False)
    vault.dek_mgr._dek_cache.clear()
    vault.update_entry(item, tier=1)
    assert (typed.row(item)["dek_id"], typed.key_of(item)) == (own, own)
    vault.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (folder_key, home))
    vault.update_entry(item, name="known")
    assert (typed.row(item)["dek_id"], typed.key_of(item)) == (None, folder_key)


def test_of_several_kept_keys_of_one_name_each_is_tried(typed):
    vault = typed.vault
    raw = bytes(vault.dek_mgr.unlock_dek(typed.old_key))
    with vault.db.transaction(immediate=True):
        typed.forget_kept(typed.old_key)
        for held in (b"\x42" * 32, raw):
            key_store.keep(vault.dek_mgr, typed.old_key, held, "kek")
    assert len(key_store.kept_keys(vault.dek_mgr, typed.old_key)) == 2
    _enter(typed, "new_key_not_here")
    assert vault.read_entry(typed.x)["name"] == "typed x"


WRITES = {
    "create_node": lambda v, t: v.create_node("n", t.ops),
    "create_entry": lambda v, t: v.create_entry(t.ops, "n", FIELD),
    "update_entry": lambda v, t: v.update_entry(t.still, name="n"),
    "rename_node": lambda v, t: v.rename_node(t.quiet, "n"),
    "move_entry": lambda v, t: v.move_entry(t.still, t.quiet),
    "move_node": lambda v, t: v.move_node(t.quiet, t.sub),
    "restore_entry": lambda v, t: (v.delete_entry(t.still), trash.restore_entry(v, t.still)),
    "restore_node": lambda v, t: (v.delete_node(t.quiet), trash.restore_node(v, t.quiet)),
}


@pytest.mark.parametrize("write", WRITES)
def test_the_key_is_stored_with_the_text(typed, write):
    """In the transaction of the text: whatever becomes of the folder's key,
    the text opens. (A pull keeps every key too, but it can come too late.)"""
    vault = typed.vault
    typed.forget_kept(typed.old_key)
    WRITES[write](vault, typed)
    assert key_store.kept_keys(vault.dek_mgr, typed.old_key)


def test_the_text_and_its_key_are_one_transaction(typed, monkeypatch):
    vault, disk_full = typed.vault, OSError("disk full")
    monkeypatch.setattr(key_store, "keep_opened", lambda *a: (_ for _ in ()).throw(disk_full))
    with pytest.raises(OSError):
        vault.update_entry(typed.still, name="n")
    assert vault.read_entry(typed.still)["name"] == "still"
    assert not outbox.has_write(vault.db, typed.still)


@pytest.mark.parametrize("state", ["log_refused", "new_key_not_here"])
def test_an_agent_sees_nothing_below_a_folder_that_does_not_open(typed, state, monkeypatch):
    """AI access is as closed as before (design section 3; broker.py)."""
    vault = typed.vault
    for item in (typed.x, typed.new):
        vault.update_entry(item, tier=0, ai_read_secret=True, allowed_actions=["ssh_session"])
    broker = MCPBroker(vault, ApprovalManager())
    monkeypatch.setattr(broker, "_await_anchor", lambda: False)  # the server's switch is another matter
    paths = ("Ops/typed x", "Ops/typed Sub/typed new")
    seen = {row["path"] for row in broker.access_overview()}
    assert set(paths) <= seen and broker.vault_read(paths[0], "password")["value"] == "typed value"
    _enter(typed, state)
    assert vault.read_entry(typed.x)["name"] == "typed x"  # the owner reads it
    for item in (typed.x, typed.new):
        assert _refused(lambda: broker._get_effective_tier(vault.read_entry_policy(item)) >= 2)
    assert _refused(lambda: not broker.access_overview())
    assert _refused(lambda: broker.vault_list("Ops") == {"nodes": [], "entries": []})
    assert broker.vault_search("typed") == {"results": []}
    for path in paths:
        assert _refused(lambda: broker.vault_read(path, "password")["status"] == "not_found")


def _refused(hidden):
    """Hidden, or not opened at all (as before)."""
    try:
        return hidden()
    except NOT_OPENED:
        return True


def test_the_blobs_open_whole(typed):
    """The rule gives the opened content itself, for whoever seals it again."""
    mine = _own_text(typed.vault, typed.x)
    assert mine.dek_id == typed.old_key
    assert b"typed x" in mine.text[BlobKind.ENTRY_META] and b"typed value" in mine.text[BlobKind.ENTRY_DATA]
    typed.forget_kept(typed.old_key)
    assert _own_text(typed.vault, typed.x) is None
