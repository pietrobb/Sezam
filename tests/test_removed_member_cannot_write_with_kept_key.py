"""T-KS1 (plan WP2 3.8, D3): a removed member keeps the key material it opened,
and gains no power with it.

R1 changed one thing for a removed member: a full resync or a pull no longer
deletes the folder key its device opened while it was a member (D3: no
automatic purge; it read that folder already). What it does with the key is
decided as before, by the signed log:

* a device opens a kept key only after unlock_dek's authority check (the
  confirmed log lets the account hold it) and the store's own decision asks
  the same log (tests/test_key_store_attacks.py); here the removed account
  is not active on the server any more, so nothing it holds syncs at all;
* a write it seals under the old key, or under a key of its own it binds to
  the folder, is refused by the server (item_refusal: old generation, not a
  member) and shows on no device.
"""

from __future__ import annotations

import sqlite3

import pytest
from sezam.vault import revocation
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_key_store_survives_full_resync import _second_member
from tests.test_web_queued_change_after_rekey_sm70 import _member

FIELD = [{"key": "password", "value": "s3cret", "sensitive": True}]


def _kept(vault, dek_id: str) -> bool:
    conn = sqlite3.connect(f"file:{vault.db.path}?mode=ro", uri=True)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "key_store" in tables, "the removed member's device kept nothing it opened"
        return conn.execute("SELECT 1 FROM key_store WHERE id = ?", (dek_id,)).fetchone() is not None
    finally:
        conn.close()


def _served_live(db, object_id: str) -> bool:
    return any(o["id"] == object_id and not o.get("is_deleted") for o in db._storage["vault_objects"])


def test_a_removed_member_keeps_the_key_it_opened_and_cannot_write_with_it(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    laptop.create_entry(team, "Mail", FIELD)
    cli_connect(url, laptop)
    desk = _client(laptop, url)
    removed = _member(url, tmp_path, laptop, desk)
    stays = _second_member(url, tmp_path, laptop, desk)
    for user in (removed, stays):
        revocation.grant_member(laptop, desk, user, team, "write", confirm_fingerprint=lambda _fp: True)
    desk.push()
    old_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    mine = _client(member, url)
    mine.pull()
    assert _kept(member, old_key)  # by the pull itself: nothing was opened or typed yet
    assert [e["name"] for e in member.list_entries(team)] == ["Mail"]

    # Written while still holding the folder; sent after the removal.
    under_old = member.create_entry(team, "under the old key", FIELD)
    assert member.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"] == old_key

    assert revocation.revoke_member(laptop, desk, removed) == 1
    desk.pull()
    new_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]
    assert new_key != old_key

    try:
        mine.push()
    except RuntimeError:
        pass  # refused as a whole: either way nothing of it is served
    assert not _served_live(db, under_old)

    # A key of its own, bound to the folder here, and an item under it.
    forged_key, _raw = member.dek_mgr.create_dek("folder", team)
    member.db.execute("PRAGMA foreign_keys = OFF")
    member.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (forged_key, team))
    member.db.execute("PRAGMA foreign_keys = ON")
    under_forged = member.create_entry(team, "under a key of its own", FIELD)
    try:
        mine.push()
    except RuntimeError:
        pass
    assert not _served_live(db, under_forged)
    assert not any(o["id"] == forged_key for o in db._storage["vault_objects"] if o["object_type"] == "dek"
                   and o.get("parent_ref") == team)

    # Its account is no longer active on the server: nothing syncs. What its
    # device opened while a member stays (D3); the log it holds decides.
    with pytest.raises(RuntimeError):
        mine.pull()
    assert _kept(member, old_key)

    desk.pull()
    assert sorted(e["name"] for e in laptop.list_entries(team)) == ["Mail"]
    other = Vault(tmp_path / "other-member")
    other.unlock(PASSWORD)
    theirs = _client(other, url)
    theirs.pull()
    assert sorted(e["name"] for e in other.list_entries(team)) == ["Mail"]
    for vault in (laptop, member, other):
        vault.lock()


def cli_connect(url, vault) -> None:
    from sezam import cli

    cli._server_connect_flow(url, vault, PASSWORD)
