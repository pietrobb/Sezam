"""R13 deep run d9 (sa93, SecondAdminMachine on 959a2a1): an identity rotation
after the server lost its team log.

The server lost the log; a device of the admin whose copy was shorter put it
back. What only the lost records named was still on the server: a folder key
and the member's envelope on it. The device pulled both, rotated the account's
identity and sealed that envelope again under the new identity. The server
takes no envelope on a key its log does not know, so it refused the whole
rotation on every push ("envelope for a key the team log does not know"; for a
folder the put-back log does not know either, "another account gets a key only
with an access.set"). The device could not sync any more.

Now such an envelope stays out of the rotation, as the server holds it. Once
the device holding the lost records made them again, the member could not open
it (sealed under the retired identity); an admin device then seals the key
again under the identity the log names. The same held, without any lost log,
for a grant sealed while another device of the account rotated the identity.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.crypto.envelope_crypto import create_envelope
from sezam.models import new_ulid
from sezam.vault import oplock, pending_states, revocation
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _forget_server_cache

SECRET = [{"key": "password", "value": "ops-pw", "sensitive": True}]


def _join(url, admin_client, tmp_path, monkeypatch, name: str):
    """A member registers with an invitation and the admin approves them."""
    invitation = admin_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    vault = _vault(tmp_path / name, name)
    cli._server_register_and_upload(
        url, vault, PASSWORD, is_bootstrap=False,
        invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
    )
    user_id = vault.db.get_meta("user_id")
    admin_client.approve_user(user_id)
    return user_id, vault


def _signed_out(vault, url) -> SyncClient:
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    return client


def _lose_the_log(db) -> None:
    db._storage["team_log"] = []
    _forget_server_cache()


def _the_phone_cannot_make_the_re_key_again(monkeypatch) -> None:
    """The lost re-key stays out of the log until the laptop, which holds its
    records, makes them again. Since R13 d15-sa an admin device of the account
    whose own key and archive name the re-key puts it back itself
    (lost_rekey_record, tests/test_r13_d15_sa_lost_rekey_record.py); here the
    phone stands for a device that cannot (as for another admin's re-key), so
    that the rotation still meets a key the log lacks."""
    monkeypatch.setattr("sezam.vault.sync_push.put_back_lost_own_rekeys", lambda _client: 0)


def _rotate(vault, client, url) -> SyncClient:
    client.prepare_key_change()
    vault.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    return _client(vault, url)


def _take_the_rotation_over(vault, url) -> SyncClient:
    """What the device offers once the account's keys changed elsewhere."""
    client = _signed_out(vault, url)
    with pytest.raises(KeyEpochStale):
        client.pull()
    client.adopt_rotated_key_material(vault, PASSWORD)
    return _client(vault, url)


def _member_syncs(client) -> None:
    """'sezam pull' on the member's device: it asks about the admin's new key."""
    for _ in range(3):
        client.push()
        pulled = client.pull()
        for change in pulled.get("key_changes") or []:
            client.confirm_tofu_key_change(change, change.new_fingerprint)


def _reads(vault, folder: str) -> list[str]:
    return [vault.get_field_value(entry["id"], "password") for entry in vault.list_entries(folder)]


def _envelopes(db, user_id: str) -> list[tuple[str, int, bool]]:
    return sorted(
        (o["id"], o["version"], bool(o["is_deleted"])) for o in db._storage["vault_objects"]
        if o["object_type"] == "envelope" and o.get("target_user_id") == user_id
    )


def _settled(vault, client) -> None:
    assert not client.has_pending_key_change()
    assert not (pending_states.rekey_batch(vault.db) or None)
    assert client.dirty_object_count() == 0


def _log_keys(db) -> set[str]:
    import json

    return {
        json.loads(row["body"])["data"]["dek_id"] for row in db._storage["team_log"]
        if json.loads(row["body"])["type"] == "folder.key"
    }


def _the_lost_records_come_back(laptop, url, db, key: str, bob, bob_id, folder, tmp_path) -> None:
    """The device holding the lost records takes the rotation over and makes
    them again; the member then reads the folder on its device and on a new one."""
    laptop_client = _take_the_rotation_over(laptop, url)
    for _ in range(2):
        laptop_client.pull()
        laptop_client.push()
    assert key in _log_keys(db), "the lost records were made again"
    assert any(not deleted for _id, _version, deleted in _envelopes(db, bob_id))
    _member_syncs(_signed_out(bob, url))
    assert _reads(bob, folder) == ["ops-pw"]
    fresh = _vault(tmp_path / "bob-new-device", "bob")
    cli._server_connect_flow(url, fresh, PASSWORD)
    _client(fresh, url).pull()
    assert _reads(fresh, folder) == ["ops-pw"]
    fresh.lock()


def test_a_rotation_keeps_out_an_envelope_on_a_folder_the_put_back_log_lacks(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    phone_client.pull()  # the phone's copy of the log ends here
    revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    _client(bob, url).pull()
    assert _reads(bob, folder) == ["ops-pw"]
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    granted = _envelopes(db, bob_id)
    assert len(granted) == 1 and key in _log_keys(db)

    _lose_the_log(db)
    phone_client = _client(phone, url)
    phone_client.push()  # puts its shorter copy back
    phone_client.pull()
    assert db._storage["team_log"] and key not in _log_keys(db)
    assert phone.db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (granted[0][0],))

    phone_client = _rotate(phone, phone_client, url)
    phone_client.push()  # refused for good before: 409 team_log_envelope
    _settled(phone, phone_client)
    assert _envelopes(db, bob_id) == granted, "the envelope stays as the server holds it"
    assert phone.db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (granted[0][0],))

    _the_lost_records_come_back(laptop, url, db, key, bob, bob_id, folder, tmp_path)
    for vault in (laptop, phone, bob):
        vault.lock()


def test_a_rotation_keeps_out_an_envelope_on_a_rekey_the_put_back_log_lacks(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    for member in (bob_id, carol_id):
        revocation.grant_member(laptop, laptop_client, member, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()  # the phone's copy of the log ends here
    first = phone.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    assert revocation.revoke_member(laptop, laptop_client, carol_id) == 1  # the folder's re-key
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    assert key != first and key in _log_keys(db)
    _client(bob, url).pull()
    assert _reads(bob, folder) == ["ops-pw"]
    on_the_rekey = [e for e in _envelopes(db, bob_id) if not e[2]]
    assert len(on_the_rekey) == 1

    _lose_the_log(db)
    _the_phone_cannot_make_the_re_key_again(monkeypatch)
    phone_client = _client(phone, url)
    phone_client.push()
    phone_client.pull()
    assert key not in _log_keys(db) and first in _log_keys(db)
    # The lost re-key's key names the team folder; the log does not know it.
    assert phone.db.fetchone("SELECT node_id FROM deks WHERE id = ?", (key,))["node_id"] == folder
    assert phone.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"] == first

    phone_client = _rotate(phone, phone_client, url)
    try:
        phone_client.push()  # refused for good before: 409 team_log_envelope
    except RuntimeError as exc:
        # The entry the lost re-key sealed again was not applied here (its
        # key is not in the log), so the rotation cannot vouch for it: the
        # way out it names, which works.
        assert "key_vouchers_incomplete" in str(exc) and "full-resync" in str(exc), exc
        phone_client.full_resync(confirmed=True)
        phone_client = _client(phone, url)
        phone_client.push()
    _settled(phone, phone_client)
    assert on_the_rekey[0] in _envelopes(db, bob_id), "the envelope stays as the server holds it"

    _the_lost_records_come_back(laptop, url, db, key, bob, bob_id, folder, tmp_path)
    for vault in (laptop, phone, bob, carol):
        vault.lock()


def test_this_accounts_own_envelope_on_such_a_key_stays_out_too(server, tmp_path, monkeypatch):  # noqa: F811
    """The server takes no envelope at all on a key outside the log that
    names a folder of the log, this account's own neither."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    for member in (bob_id, carol_id):
        revocation.grant_member(laptop, laptop_client, member, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()
    assert revocation.revoke_member(laptop, laptop_client, carol_id) == 1
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    _lose_the_log(db)
    _the_phone_cannot_make_the_re_key_again(monkeypatch)
    phone_client = _client(phone, url)
    phone_client.push()
    phone_client.pull()
    assert key not in _log_keys(db)

    phone_client = _rotate(phone, phone_client, url)
    # As the rotation seals a key this account holds by an envelope to itself.
    me, own = phone.db.get_meta("user_id"), new_ulid()
    with oplock.exclusive(phone.db.path):  # INV-6
        phone.db.execute(
            "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
            "VALUES (?, ?, ?, ?, 'write', ?)",
            (own, key, me, me, create_envelope(
                phone.dek_mgr.unlock_dek(key), phone.keypair.to_nacl_private_key().encode(),
                bytes(phone.keypair.encryption_pk))),
        )
        batch = pending_states.rekey_batch(phone.db)
        pending_states.set_rekey_batch(phone.db, {**batch, "object_ids": [*batch["object_ids"], own]})

    phone_client.push()  # refused for good before: 409 team_log_envelope
    _settled(phone, phone_client)
    assert not phone.db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (own,))
    assert not [o for o in db._storage["vault_objects"] if o["id"] == own]
    for vault in (laptop, phone, bob, carol):
        vault.lock()


def test_a_grant_sealed_before_a_sibling_rotation_opens_for_the_member(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    laptop_client.pull()
    phone_client.pull()

    # The laptop shares the folder while it cannot send.
    real = laptop_client._request

    def offline(method, path, *args, **kwargs):
        if method == "POST" and path.startswith("/api/sync"):
            raise OSError("network down")
        return real(method, path, *args, **kwargs)

    laptop_client._request = offline
    with pytest.raises(RuntimeError, match="goes with the next push"):
        revocation.grant_member(laptop, laptop_client, bob_id, folder, confirm_fingerprint=lambda _fp: True)
    assert not _envelopes(db, bob_id)

    phone_client = _rotate(phone, phone_client, url)
    phone_client.push()
    _settled(phone, phone_client)

    laptop_client = _take_the_rotation_over(laptop, url)
    for _ in range(2):
        laptop_client.push()
        laptop_client.pull()
    laptop_client.push()
    _settled(laptop, laptop_client)
    _member_syncs(_signed_out(bob, url))
    assert _reads(bob, folder) == ["ops-pw"]  # before: No authorized team envelope opens this key
    # Asked once: the same log, identity and envelopes seal nothing more.
    sealed = _envelopes(db, bob_id)
    _client(laptop, url).pull()
    phone_client = _client(phone, url)
    phone_client.pull()
    phone_client.push()
    assert _envelopes(db, bob_id) == sealed
    for vault in (laptop, phone, bob):
        vault.lock()
