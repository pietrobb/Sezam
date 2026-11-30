"""R18-M8 (review f474fc4, deep case 3): a signer whose keys changed holds up only what it signed.

During a grant the server answered /api/users/<id>/keys for a member of the
team log with a keypair of its own. The device had pinned nothing for that
member yet, so the server's key was pinned on first use; from then on the
member's real key looked like a key change and every pull raised
TofuKeyChangeError: the whole pull, not just that member's part, with no
way out but a fingerprint confirmation the GUI never asks for.

Now a first contact never pins keys the trusted team log contradicts (the
log's are pinned), and a key change holds back only what that account
signed (sezam status names it), until its new fingerprint is accepted.
The TOFU check itself is not bypassed (docs/DESIGN_TEAM_LOG.md).
"""

from __future__ import annotations

import hashlib

from sezam.crypto.keys import generate_keypair
from sezam.vault import pending_states, revocation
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


def _shared_with_bob(team):  # noqa: F811
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), _ops(admin), "read")
    client.push()
    _confirm_founder(admin, bob)
    return admin, bob, bob_client


def _real(vault) -> tuple[bytes, bytes]:
    return bytes(vault.keypair.signing_pk), bytes(vault.keypair.encryption_pk)


def _held(vault) -> dict:
    return vault.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META) or {}


def _has_ops(bob, admin) -> bool:
    return bob.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (_ops(admin),)) is not None


def test_a_key_the_server_swapped_on_first_contact_is_not_pinned(team, monkeypatch):  # noqa: F811
    admin, bob, bob_client = _shared_with_bob(team)
    admin_id = admin.db.get_meta("user_id")

    undo = _lie_about_keys(bob_client, monkeypatch, admin_id)
    lied = bob_client.pull()  # before: the lie was pinned, every later pull raised
    undo()
    assert [c.user_id for c in lied["key_changes"]] == [admin_id]
    assert _pinned(bob, admin_id) == _real(admin)  # the log's keys, not the server's
    assert not _has_ops(bob, admin)  # what the admin signed waits

    honest = bob_client.pull()  # the server's answer matches the pin again
    assert "key_changes" not in honest
    assert _held(bob) == {}
    assert _has_ops(bob, admin)


def test_a_key_change_holds_back_only_what_its_signer_signed(team):  # noqa: F811
    admin, bob, bob_client = _shared_with_bob(team)
    admin_id = admin.db.get_meta("user_id")
    fake = generate_keypair()
    bob.db.execute(
        "INSERT OR REPLACE INTO known_keys (user_id, signing_pk, encryption_pk, fingerprint, first_seen, "
        "last_verified) VALUES (?, ?, ?, ?, 0, 0)",
        (admin_id, bytes(fake.signing_pk), bytes(fake.encryption_pk),
         hashlib.sha256(bytes(fake.signing_pk) + bytes(fake.encryption_pk)).hexdigest()),
    )

    pulled = bob_client.pull()  # before: TofuKeyChangeError, nothing pulled, every pull
    (change,) = pulled["key_changes"]
    assert change.user_id == admin_id
    assert _held(bob) and not _has_ops(bob, admin)
    assert "held_for_key_change" in {s.key for s in pending_states.pending_states(bob)}
    assert _pinned(bob, admin_id) != _real(admin)  # TOFU is not bypassed
    assert "key_changes" in bob_client.pull()  # still held, still reported, no raise

    bob_client.confirm_tofu_key_change(change, change.new_fingerprint)
    assert "key_changes" not in bob_client.pull()
    assert _held(bob) == {}
    assert _has_ops(bob, admin)
    assert "held_for_key_change" not in {s.key for s in pending_states.pending_states(bob)}
