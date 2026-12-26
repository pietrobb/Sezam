"""R1 (plan WP2, d11-saq2 device C shape): taking the account keys over loses no key.

A member's two devices hold a team folder's key only through the admin's
envelope to the member's public key. One device rotates the account
identity; the other takes the rotated key material over
(adopt_rotated_key_material). Its new identity no longer opens the envelope
to the old public key (the log names the new one, envelope_valid refuses the
old), and until the admin seals the folder again to the new key the device
could not read the folder it held a minute before: an x1 for as long as the
admin's device stays away.

The key the device opened is kept (end of each pull, and first in the
takeover, review C6: open and keep before any identity replacement), so it
reads on. It may: the log still lets the member hold the key.
"""

from __future__ import annotations

import sqlite3

from sezam import cli
from sezam.vault import revocation
from sezam.vault.crud import Vault
from sezam.vault.sync_client import KeyEpochStale
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member

FIELD = [{"key": "password", "value": "s3cret", "sensitive": True}]


def _readable(vault, folder: str) -> list[str]:
    return sorted(entry["name"] for entry in vault.list_entries(folder))


def _kept(vault, dek_id: str) -> bool:
    conn = sqlite3.connect(f"file:{vault.db.path}?mode=ro", uri=True)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "key_store" in tables, "this device keeps no key it opened"
        return conn.execute("SELECT 1 FROM key_store WHERE id = ?", (dek_id,)).fetchone() is not None
    finally:
        conn.close()


def test_a_takeover_of_rotated_keys_keeps_the_folder_key_the_old_identity_opened(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    laptop.create_entry(team, "Mail", FIELD)
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member_id = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member_id, team, "read", confirm_fingerprint=lambda _fp: True)
    desk.push()
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    mine = _client(member, url)
    mine.pull()
    assert _readable(member, team) == ["Mail"]

    phone = _vault(tmp_path / "phone", "m1")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone_client = _client(phone, url)
    phone_client.pull()
    assert _readable(phone, team) == ["Mail"]

    # The member's first device rotates the account identity.
    mine.prepare_key_change()
    proof = member.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    proof[:] = b"\x00" * len(proof)
    mine = _client(member, url)
    mine.push()
    assert not mine.has_pending_key_change()

    # The phone takes it over; the admin's devices are away.
    try:
        phone_client.pull()
    except KeyEpochStale:
        pass
    phone_client.adopt_rotated_key_material(phone, PASSWORD)
    phone_client = _client(phone, url)
    phone_client.pull()
    assert _readable(phone, team) == ["Mail"], "the folder key the phone held went with its old identity"
    assert _kept(phone, key)

    phone.lock()
    phone = Vault(tmp_path / "phone")
    phone.unlock(PASSWORD)
    assert _readable(phone, team) == ["Mail"]
    for vault in (laptop, member, phone):
        vault.lock()


def test_a_takeover_keeps_first_what_no_pull_kept(server, tmp_path, monkeypatch):  # noqa: F811
    """A device whose pulls kept nothing (an older Sezam pulled them; this one
    was upgraded since) takes rotated keys over: the takeover itself keeps,
    first in its transaction, what the old KEK and identity open."""
    from sezam.vault import key_store

    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    laptop.create_entry(team, "Mail", FIELD)
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member_id = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member_id, team, "read", confirm_fingerprint=lambda _fp: True)
    desk.push()
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (team,))["dek_id"]

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    mine = _client(member, url)
    mine.pull()
    real = key_store.keep_all_openable
    monkeypatch.setattr(key_store, "keep_all_openable", lambda _db, _mgr: 0)
    phone = _vault(tmp_path / "phone", "m1")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone_client = _client(phone, url)
    phone_client.pull()
    assert _readable(phone, team) == ["Mail"] and not _kept(phone, key)
    monkeypatch.setattr(key_store, "keep_all_openable", real)

    mine.prepare_key_change()
    proof = member.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    proof[:] = b"\x00" * len(proof)
    _client(member, url).push()
    try:
        phone_client.pull()
    except KeyEpochStale:
        pass
    phone_client.adopt_rotated_key_material(phone, PASSWORD)
    assert _kept(phone, key), "the takeover did not keep what the identity it replaced opened"
    assert _readable(phone, team) == ["Mail"]
    for vault in (laptop, member, phone):
        vault.lock()
