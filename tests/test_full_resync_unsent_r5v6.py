"""A full resync after a 410 and the offline work the device never sent.

Review d150605 #6: --export-dirty wrote ciphertext objects without their keys
that nothing could read or load back. RC1 #528 rule (b) (operator
2026-12-03): the server's state wins, so the offline work is not sent; it is
saved first to an encrypted copy of the vault that opens with the password.
"""

from __future__ import annotations

import sqlite3

from click.testing import CliRunner

from sezam import cli
from sezam.vault.crud import Vault
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _gc_tombstones,
    _vault,
    server,
)


def _offline_work_then_gc(url, db, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    db01 = laptop.create_entry(
        folder, "db01", [{"key": "password", "value": "old", "sensitive": True}]
    )
    gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)

    # Another device deletes something; 90 days later GC collects it.
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone.delete_entry(gone)
    assert _client(phone, url).push()["conflicts"] == []
    phone.lock()
    _gc_tombstones(db)

    # Meanwhile the laptop worked offline.
    laptop.create_entry(folder, "db02", [{"key": "password", "value": "new", "sensitive": True}])
    other = laptop.create_node("Offline")
    laptop.create_entry(other, "vpn", [{"key": "password", "value": "vpn", "sensitive": True}])
    laptop.update_entry(db01, fields=[{"key": "password", "value": "edited", "sensitive": True}])
    return laptop


def _assert_all_there(vault) -> None:
    assert _entry_value(vault, "Servers", "db02", "password") == "new"
    assert _entry_value(vault, "Offline", "vpn", "password") == "vpn"
    assert _entry_value(vault, "Servers", "db01", "password") == "edited"


def test_full_resync_after_410_takes_the_servers_state(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _offline_work_then_gc(url, db, tmp_path)
    client = _client(laptop, url)

    result = client.full_resync(confirmed=True)
    assert result["dirty_exported"] >= 4 and result["saved_to"]
    # Before reading a password: that read is itself audited and goes up.
    assert client.push()["accepted"] == []
    assert _entry_value(laptop, "Servers", "db02", "password") is None
    assert _entry_value(laptop, "Servers", "db01", "password") == "old"
    assert "Offline" not in {n["name"] for n in laptop.list_nodes()}
    laptop.lock()


def test_an_ordinary_pull_of_the_folder_tombstone_keeps_the_offline_entry(server, tmp_path):  # noqa: F811
    """The same without a 410: the pulled tombstone buried the unsent entry."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Shared")
    sub = laptop.create_node("Sub", parent_id=folder)
    laptop.create_entry(sub, "x", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)

    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone.delete_node(folder)
    assert _client(phone, url).push()["conflicts"] == []
    phone.lock()

    laptop.create_entry(sub, "offline", [{"key": "password", "value": "kept", "sensitive": True}])
    client = _client(laptop, url)
    client.pull()
    assert client.push()["conflicts"] == []
    assert client.push()["conflicts"] == []
    laptop.lock()

    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    shared = next(n for n in tablet.list_nodes() if n["name"] == "Shared")
    [restored] = tablet.list_nodes(shared["id"])
    assert restored["name"] == "Sub"
    assert [e["name"] for e in tablet.list_entries(restored["id"])] == ["offline"]
    tablet.lock()


def test_export_dirty_is_an_encrypted_vault_copy_that_opens(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _offline_work_then_gc(url, db, tmp_path)
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()

    result = _client(laptop, url).full_resync(confirmed=True, dirty_export_path=export)
    assert result["dirty_exported"] >= 4
    laptop.lock()

    conn = sqlite3.connect(export)
    assert conn.execute("SELECT count(*) FROM entries").fetchone()[0] >= 3
    conn.close()
    copy = Vault(export.parent)
    copy.unlock(PASSWORD)
    _assert_all_there(copy)
    copy.lock()


def test_cli_full_resync_names_the_saved_copy_and_sends_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop = _offline_work_then_gc(url, db, tmp_path)
    monkeypatch.setattr(cli, "_open_vault", lambda: laptop)
    monkeypatch.setattr(cli, "_unlock_vault", lambda vault: None)
    monkeypatch.setattr(laptop, "lock", lambda: None)

    result = CliRunner().invoke(cli.main, ["pull", "--full-resync"], input=f"y\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert "This device's copy from before the resync was saved to" in result.output
    assert "Push them to the server now?" not in result.output

    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    assert _entry_value(tablet, "Servers", "db02", "password") is None
    assert _entry_value(tablet, "Servers", "db01", "password") == "old"
    tablet.lock()
