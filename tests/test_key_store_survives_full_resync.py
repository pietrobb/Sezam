"""R1 (plan WP2, d11-saq2 / sar2 shape): a full resync never loses a key this device opened.

A member holds a team folder's first key only through the archive the
folder's re-key left (the re-key withdrew the member's envelope to it). The
server then loses that archive and the old key's object (a restore or a
reseed from a copy without them) while it serves the folder under its
current key. The member's full resync pruned the mirror rows the old key
opened through: the item history the member kept under it went with them
('dek_id NOT IN deks'), and nothing on the device could open it again.

The key the member opened is kept in key_store (keep_all_openable at the end
of a pull and first in the full resync), so the history stays and opens.
Everything goes through the public entry points; the new table is read
through sqlite3 only (no import of the new module).
"""

from __future__ import annotations

import sqlite3

from sezam import cli
from sezam.vault import revocation, trash
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member

FIELD = [{"key": "password", "value": "v1", "sensitive": True}]


def _second_member(url, tmp_path, laptop, desk) -> str:
    from tests.test_web_queued_change_after_rekey_sm70 import PARAMS

    invitation = desk.create_invitation()
    vault = Vault.create(tmp_path / "other-member", PASSWORD, PARAMS)
    vault.db.set_meta("username", "m2")
    poll = cli._poll_for_approval
    cli._poll_for_approval = lambda *a, **k: None
    try:
        cli._server_register_and_upload(
            url, vault, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
            genesis_hash=invitation.get("genesis_hash"),
        )
    finally:
        cli._poll_for_approval = poll
    user_id = vault.db.get_meta("user_id")
    vault.lock()
    desk.approve_user(user_id=user_id)
    return user_id


def _kept_ids(vault) -> set[str]:
    conn = sqlite3.connect(f"file:{vault.db.path}?mode=ro", uri=True)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "key_store" in tables, "this device keeps no key it opened"
        return {row[0] for row in conn.execute("SELECT id FROM key_store")}
    finally:
        conn.close()


def test_full_resync_keeps_the_history_under_a_key_held_through_an_archive(server, tmp_path):  # noqa: F811
    _full_resync_keeps_the_key_held_through_an_archive(server, tmp_path, None)


def test_full_resync_keeps_first_what_no_pull_kept(server, tmp_path, monkeypatch):  # noqa: F811
    """Review 1 B2 (C8, in the style of the takeover's KR2 test): a device
    whose pulls kept nothing (an older Sezam pulled them; this one was
    upgraded since and its backfill could not run). The full resync itself
    keeps, first in its transaction, what the device opens before it prunes
    the mirror."""
    _full_resync_keeps_the_key_held_through_an_archive(server, tmp_path, monkeypatch)


def _full_resync_keeps_the_key_held_through_an_archive(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member_id = _member(url, tmp_path, laptop, desk)
    leaving = _second_member(url, tmp_path, laptop, desk)
    for user in (member_id, leaving):
        revocation.grant_member(laptop, desk, user, team, "write", confirm_fingerprint=lambda _fp: True)
    desk.push()
    first_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    if monkeypatch is not None:
        from sezam.vault import key_store

        real = key_store.keep_all_openable, key_store.keep_opened
        monkeypatch.setattr(key_store, "keep_all_openable", lambda _db, _mgr: 0)
        monkeypatch.setattr(key_store, "keep_opened", lambda _mgr, _dek_id: "")
    mine = _client(member, url)
    mine.pull()
    entry = member.create_entry(team, "Mail", FIELD)
    member.update_entry(entry, fields=[{"key": "password", "value": "v2", "sensitive": True}])
    mine.push()
    [(snapshot, history_key)] = [
        (row["id"], row["dek_id"]) for row in member.db.fetchall("SELECT id, dek_id FROM entry_history")]
    assert history_key == first_key

    # The folder is re-keyed: the member's envelope to the first key goes,
    # the first key opens here only through the re-key's archive.
    assert revocation.revoke_member(laptop, desk, leaving) == 1
    desk.pull()
    second_key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]
    assert second_key != first_key
    mine.pull()
    assert trash.read_history(member, entry, snapshot)[0]["value"] == "v1"

    if monkeypatch is not None:
        assert first_key not in _kept_ids(member), "a pull kept the key: the test no longer models the device"
        monkeypatch.setattr(key_store, "keep_all_openable", real[0])
        monkeypatch.setattr(key_store, "keep_opened", real[1])

    # A restore or a reseed from a copy without the archive and the first key.
    db._storage["vault_objects"] = [
        obj for obj in db._storage["vault_objects"]
        if obj["object_type"] != "dek_archive" and obj["id"] != first_key
    ]
    mine.full_resync(confirmed=True)

    assert member.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (first_key,)) is None  # the mirror follows the server
    assert [h["id"] for h in trash.list_history(member, entry)] == [snapshot], "the history went with the key's row"
    assert trash.read_history(member, entry, snapshot)[0]["value"] == "v1"
    assert first_key in _kept_ids(member)
    assert [e["name"] for e in member.list_entries(team)] == ["Mail"]
    # Review C19: the store supplies bytes, never the sealing key; the folder
    # stays on the log's current key.
    assert member.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"] == second_key

    # A device that unlocks again (no key in memory) still opens it.
    member.lock()
    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    assert trash.read_history(member, entry, snapshot)[0]["value"] == "v1"
    for vault in (laptop, member):
        vault.lock()
