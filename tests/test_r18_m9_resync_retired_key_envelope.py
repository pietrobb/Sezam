"""R18 #508 (review f474fc4, deep case 4): a full resync leaves no envelope the server refuses for good.

The admin's phone had pulled the laptop's grant of a folder to Bob. Removing
Carol re-keyed the folder on the laptop: Bob's grant went over to the new key,
the old key was retired. The server then lost its database and the laptop
reseeded it - the retired key names no folder there. The phone's full resync
sent its pulled copy of Bob's grant again as one the server lost; the server
takes no live envelope under a key that names no folder ('envelope references
unknown DEK'), so it was refused on every push and the phone never had
nothing left to send. A grant under a key the server holds without a folder
gives nothing current (the re-key decided about the member), so the full
resync no longer sends it again.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_common import unsent_envelope_count
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder


def _member(url, admin_client, tmp_path, monkeypatch, name):
    invitation = admin_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    member = _vault(tmp_path / name, name)
    cli._server_register_and_upload(
        url, member, PASSWORD, is_bootstrap=False,
        invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
    )
    admin_client.approve_user(member.db.get_meta("user_id"))
    return member


def _unknown_dek(result) -> list:
    return [c for c in result.get("conflicts") or [] if "unknown DEK" in str(c.get("error"))]


def test_a_pulled_grant_under_a_retired_key_is_not_sent_again_after_a_reseed(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    laptop_client.push()
    bob = _member(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol = _member(url, laptop_client, tmp_path, monkeypatch, "carol")
    bob_id, carol_id = bob.db.get_meta("user_id"), carol.db.get_meta("user_id")
    for user_id in (bob_id, carol_id):
        revocation.grant_member(laptop, laptop_client, user_id, folder, confirm_fingerprint=lambda _fp: True)
    phone_client.pull()
    retired = phone.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    assert phone.db.fetchone(
        "SELECT 1 FROM access_envelopes WHERE user_id = ? AND dek_id = ?", (bob_id, retired)
    )
    _confirm_founder(laptop, bob)
    _client(bob, url).pull()

    revocation.revoke_member(laptop, laptop_client, carol_id)
    revocation.push_with_queued_revocations(laptop, laptop_client)
    assert laptop.db.fetchone("SELECT node_id FROM deks WHERE id = ?", (retired,))["node_id"] is None

    _wipe(db)
    assert not reseed_server(laptop, url, PASSWORD)["conflicts"]
    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]
    phone_client = _client(phone, url)
    phone_client.full_resync(confirmed=True)
    results = [phone_client.push() for _ in range(2)]

    assert not any(_unknown_dek(r) for r in results), results
    assert unsent_envelope_count(phone.db) == 0
    for device in (laptop, phone, bob, carol):
        device.lock()
