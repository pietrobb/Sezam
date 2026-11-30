"""R18-M8 (review f474fc4, deep case 3): a key the server swapped once does not stop every pull.

During a grant the server answered /api/users/<id>/keys for a member of the
team log with a keypair of its own. The device had pinned nothing for that
member yet, so the server's key was pinned on first use; from then on the
member's real key looked like a key change and every pull raised
TofuKeyChangeError, the whole pull and not just the member's part. The team
log (its founder confirmed on this device) names every member's keys, so for
a member it names, the log's keys are the ones checked and pinned; the
server's answer never replaces them.
"""

from __future__ import annotations

import hashlib

from sezam.crypto.keys import generate_keypair
from sezam.vault import revocation
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def _lie_about_keys(client, monkeypatch, user_id):
    fake = generate_keypair()
    original = client._request

    def lying(method, path, *args, **kwargs):
        reply = original(method, path, *args, **kwargs)
        if method == "GET" and path == f"/api/users/{user_id}/keys":
            reply = {**reply, "signing_pk": bytes(fake.signing_pk).hex(),
                     "encryption_pk": bytes(fake.encryption_pk).hex()}
        return reply

    monkeypatch.setattr(client, "_request", lying)
    return lambda: monkeypatch.setattr(client, "_request", original)


def _pinned(vault, user_id) -> tuple[bytes, bytes]:
    row = vault.db.fetchone("SELECT signing_pk, encryption_pk FROM known_keys WHERE user_id = ?", (user_id,))
    return bytes(row["signing_pk"]), bytes(row["encryption_pk"])


def _shared_with_bob(team):
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), _ops(admin), "read")
    client.push()
    _confirm_founder(admin, bob)
    return admin, bob, bob_client


def _real(vault) -> tuple[bytes, bytes]:
    return bytes(vault.keypair.signing_pk), bytes(vault.keypair.encryption_pk)


def test_a_key_the_server_swapped_on_first_contact_is_not_pinned(team, monkeypatch):
    admin, bob, bob_client = _shared_with_bob(team)
    admin_id = admin.db.get_meta("user_id")

    undo = _lie_about_keys(bob_client, monkeypatch, admin_id)
    bob_client.pull()  # the admin's folder verifies under the log's key, not the server's
    undo()
    assert _pinned(bob, admin_id) == _real(admin)

    bob_client._tofu_checked_user_ids.clear()
    bob_client.pull()
    assert bob.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (_ops(admin),)) is not None


def test_a_stale_pin_of_a_log_member_gives_way_to_the_log_s_key(team):
    admin, bob, bob_client = _shared_with_bob(team)
    admin_id = admin.db.get_meta("user_id")
    fake = generate_keypair()
    bob.db.execute(
        "INSERT OR REPLACE INTO known_keys (user_id, signing_pk, encryption_pk, fingerprint, first_seen, "
        "last_verified) VALUES (?, ?, ?, ?, 0, 0)",
        (admin_id, bytes(fake.signing_pk), bytes(fake.encryption_pk),
         hashlib.sha256(bytes(fake.signing_pk) + bytes(fake.encryption_pk)).hexdigest()),
    )

    bob_client.pull()  # before: TofuKeyChangeError on every pull

    assert _pinned(bob, admin_id) == _real(admin)
    assert bob.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (_ops(admin),)) is not None
