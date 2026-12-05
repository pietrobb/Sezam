"""Sync redesign S3 (docs/SYNC_SINGLE_SOURCE.md point 3): the outbox.

What waits for the server is a row in ``outbox`` with a send order, not a flag
on the data row. The data row carries no ``is_dirty``; a local change queues a
write (once per object, keeping its place), the push sends writes in outbox
order and an accepted write leaves the outbox in the same transaction that
moves the row's base.
"""

from __future__ import annotations


from sezam import cli
from sezam.vault import oplock, outbox, pending_states
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)


def _queue(db) -> list[str]:
    return [
        r["object_id"]
        for r in db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write' ORDER BY seq")
    ]


def test_rows_carry_no_dirty_flag(tmp_path):
    vault = _vault(tmp_path / "laptop", "admin")
    for table in ("nodes", "entries"):
        columns = {r["name"] for r in vault.db.fetchall(f"PRAGMA table_info({table})")}
        assert "is_dirty" not in columns
    vault.lock()


def test_a_change_queues_one_write_that_keeps_its_place(tmp_path):
    vault = _vault(tmp_path / "laptop", "admin")
    root = vault.db.get_meta("root_node_id")
    first = vault.create_node("First")
    second = vault.create_node("Second")
    entry = vault.create_entry(first, "db01", [{"key": "password", "value": "v1"}])
    assert _queue(vault.db) == [root, first, second, entry]

    # Edited again before it was sent: still one write, at its first place.
    vault.rename_node(first, "First again")
    vault.update_entry(entry, fields=[{"key": "password", "value": "v2"}])
    assert _queue(vault.db) == [root, first, second, entry]
    vault.lock()


def test_push_sends_in_outbox_order_and_empties_it(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    assert _queue(laptop.db) == []

    folder = laptop.create_node("Servers")
    entry = laptop.create_entry(folder, "db01", [{"key": "password", "value": "v1"}])
    laptop.rename_node(folder, "Servers 2")  # stays before the entry
    client = _client(laptop, url)
    sent: list[list[str]] = []
    real_request = client._request

    def request(method, path, body=None, *args, **kwargs):
        if method == "POST" and path == "/api/sync":
            sent.append([o["id"] for o in body["objects"] if o["id"] in {folder, entry}])
        return real_request(method, path, body, *args, **kwargs)

    client._request = request
    client.push()
    assert [ids for ids in sent if ids] == [[folder, entry]]
    assert _queue(laptop.db) == []
    # Accepted: the pushed copy is the base now.
    row = laptop.db.fetchone("SELECT version FROM nodes WHERE id = ?", (folder,))
    assert client._base(folder)[0] == row["version"]
    laptop.lock()


def test_a_new_envelope_waits_in_the_outbox_until_the_server_takes_it(server, tmp_path):  # noqa: F811
    """Made locally it is queued; a local copy that goes takes its row along."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    folder = laptop.create_node("Ops")
    _client(laptop, url).push()
    laptop.db.execute(
        "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
        "SELECT 'E1', dek_id, ?, ?, 'read', X'00' FROM nodes WHERE id = ?",
        (laptop.db.get_meta("user_id"), laptop.db.get_meta("user_id"), folder),
    )
    assert outbox.is_pending(laptop.db, outbox.ENVELOPE, "E1")
    laptop.db.execute("DELETE FROM access_envelopes WHERE id = 'E1'")
    assert not laptop.db.fetchone("SELECT 1 FROM outbox WHERE object_id = 'E1'")
    laptop.lock()


def test_a_pulled_server_copy_drops_nothing_it_did_not_replace(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    folder = laptop.create_node("Mine")
    other = laptop.create_node("Other")
    _client(laptop, url).push()

    laptop.rename_node(folder, "Mine, unsent")
    _client(laptop, url).pull()
    assert outbox.has_write(laptop.db, folder)
    assert not outbox.has_write(laptop.db, other)
    laptop.lock()


def test_a_key_change_waits_as_an_outbox_row_until_its_push(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    _client(laptop, url).push()

    laptop.change_password(PASSWORD, "another-password!")
    assert outbox.has(laptop.db, outbox.KEY_CHANGE)
    assert pending_states.key_change_pending(laptop.db)
    assert laptop.db.get_meta("pending_key_rotation") is None
    _client(laptop, url).push()
    assert not outbox.has(laptop.db, outbox.KEY_CHANGE)
    assert laptop.db.fetchall("SELECT kind FROM outbox") == []
    laptop.lock()


def test_revocations_and_team_changes_keep_queue_order(tmp_path):
    vault = _vault(tmp_path / "laptop", "admin")
    with oplock.exclusive(vault.db.path):  # INV-6
        pending_states.set_revocation_queue(vault.db, ["carol", "bob", "dave"])
    assert pending_states.revocation_queue(vault.db) == ["carol", "bob", "dave"]
    with oplock.exclusive(vault.db.path):  # INV-6
        pending_states.set_revocation_queue(vault.db, ["bob", "dave"])
    assert pending_states.revocation_queue(vault.db) == ["bob", "dave"]

    from sezam.vault.team_log_local import (
        _set_aside, _set_queued_changes, queued_changes, retry_set_aside,
    )
    _set_queued_changes(vault.db, [["a", {}], ["b", {}]])
    _set_aside(vault.db, [{"change": ["c", {}], "reason": "r"}])
    assert queued_changes(vault.db) == [["a", {}], ["b", {}]]
    assert retry_set_aside(vault.db) == (1, [])
    assert queued_changes(vault.db) == [["a", {}], ["b", {}], ["c", {}]]
    vault.lock()


def test_audit_records_go_parents_first_in_queue_order():
    from sezam.vault import outbox
    rows = [
        {"id": "c", "parent_ids": '["p"]'},  # queued before its parent (lost parent queued again)
        {"id": "x", "parent_ids": "[]"},
        {"id": "p", "parent_ids": '["gone"]'},  # parent the server already holds
    ]
    assert [r["id"] for r in outbox.parents_first(rows)] == ["x", "p", "c"]
