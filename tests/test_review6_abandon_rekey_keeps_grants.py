"""Review main@d615826 (desktop): 'sezam abandon-rekey' dropped grants silently.

While Bob's removal re-key waited for the server, the admin shared the
folder with Carol; her envelope sealed the batch's new folder key. Dropping
the batch deleted every envelope on its new keys, so Carol's grant vanished
without a word and she never got the folder. It is now sealed again under
the key the folder goes back to, and the re-queued re-key carries it over.
"""

from __future__ import annotations

import time

from sezam.crypto.envelope_crypto import open_envelope
from sezam.crypto.keys import generate_keypair
from sezam.vault import revocation
from sezam.vault.rekey_abandon import abandon_pending_rekey
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    _client,
    _logged_member,
    _server_member,
    server,
)
from tests.test_rekey_rebase_review8 import _assert_member_cut_off, _folder_shared_with_member


def _pinned_member(db, laptop):
    carol_id = _server_member(db)
    carol = generate_keypair()
    now = int(time.time() * 1000)
    laptop.db.execute(
        "INSERT INTO known_keys (user_id, signing_pk, encryption_pk, fingerprint, "
        "first_seen, last_verified) VALUES (?, ?, ?, ?, ?, ?)",
        (carol_id, carol.signing_pk, carol.encryption_pk, carol.fingerprint, now, now),
    )
    return carol_id, carol


def _grant_with_its_record(laptop, folder, member_id, member) -> str:
    """A team grant made while the re-key waits: the envelope and its access.set."""
    from sezam.vault import outbox
    from sezam.vault.sync_common import confirm_member_keys

    known = laptop.db.fetchone("SELECT fingerprint FROM known_keys WHERE user_id = ?", (member_id,))
    confirm_member_keys(laptop.db, {member_id: known["fingerprint"]})
    laptop.grant_folder_access(folder, member_id, member.encryption_pk, "write")
    dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    grant = laptop.db.fetchone(
        "SELECT id FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (dek, member_id)
    )["id"]
    records = [["access.set", {"folder": folder, "user_id": member_id, "level": "write"}]]
    with laptop.db.transaction():
        outbox.put(laptop.db, outbox.TEAM_GRANT, records, grant)
    return grant


def _opens_for(laptop, carol, envelope) -> bytes:
    return bytes(open_envelope(
        bytes(envelope["encrypted_dek"]), bytes(carol.encryption_sk), laptop.keypair.encryption_pk,
    ))


def test_a_grant_made_while_the_rekey_waited_survives_abandon(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone, folder, _entry, old_dek, bob = _folder_shared_with_member(url, tmp_path, db)
    # Review 12 of d70aba5 (part 3): Carol is a member the log names, and her
    # grant waits with its access.set (a bare envelope goes to no server).
    carol_id, carol_vault = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    carol = carol_vault.keypair
    _client(laptop, url).verified_encryption_pk(carol_id)  # pins her keys

    assert laptop.rekey_after_revocation(bob) == 1
    _grant_with_its_record(laptop, folder, carol_id, carol)

    client = _client(laptop, url)
    abandon_pending_rekey(client)

    dek_now = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    assert dek_now == old_dek
    envelope = laptop.db.fetchone(
        "SELECT * FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (old_dek, carol_id)
    )
    assert envelope is not None, "Carol's grant was dropped with the re-key"
    assert envelope["access_level"] == "write"
    assert _opens_for(laptop, carol, envelope) == bytes(laptop.dek_mgr.unlock_dek(old_dek))

    # The re-queued removal of Bob keeps Carol on the folder's next key.
    assert client.push()["conflicts"] == []
    assert revocation.finish_queued_revocations(laptop, client) == {bob: 1}
    new_dek = _assert_member_cut_off(db, laptop, folder, old_dek, bob)
    carol_on_server = [
        o for o in db._storage["vault_objects"]
        if o["object_type"] == "envelope" and o.get("target_user_id") == carol_id
        and not o["is_deleted"]
    ]
    assert carol_on_server
    current = laptop.db.fetchone(
        "SELECT * FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (new_dek, carol_id)
    )
    assert current is not None
    assert _opens_for(laptop, carol, current) == bytes(laptop.dek_mgr.unlock_dek(new_dek))
    laptop.lock()
    phone.lock()
    carol_vault.lock()


def test_a_waiting_grant_keeps_its_log_records_through_abandon(server, tmp_path):  # noqa: F811
    """Manual stateful-deep 46855934415 (R19): a team grant (its access.set
    waits with its envelope) on a new key of a batch the server has not taken
    was sent, refused and dropped. It waits for the batch, and a dropped batch
    seals it again on the folder's key with its records."""
    from sezam.vault import outbox, pending_states

    url, db = server
    laptop, phone, folder, _entry, old_dek, bob = _folder_shared_with_member(url, tmp_path, db)
    carol_id, carol = _pinned_member(db, laptop)

    assert laptop.rekey_after_revocation(bob) == 1
    laptop.grant_folder_access(folder, carol_id, carol.encryption_pk, "write")
    batch_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    assert batch_dek in (pending_states.rekey_batch(laptop.db).get("dek_map") or {}).values()
    grant = laptop.db.fetchone(
        "SELECT id FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (batch_dek, carol_id)
    )["id"]
    records = [["access.set", {"folder": folder, "user_id": carol_id, "level": "write"}]]
    with laptop.db.transaction():
        outbox.put(laptop.db, outbox.TEAM_GRANT, records, grant)

    client = _client(laptop, url)
    assert client._push_team_grants() == []
    assert outbox.body(laptop.db, outbox.TEAM_GRANT, grant) == records, "the waiting grant was sent"

    abandon_pending_rekey(client)

    envelope = laptop.db.fetchone(
        "SELECT * FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (old_dek, carol_id)
    )
    assert envelope is not None
    assert outbox.body(laptop.db, outbox.TEAM_GRANT, envelope["id"]) == records
    assert outbox.body(laptop.db, outbox.TEAM_GRANT, grant) is None
    laptop.lock()
    phone.lock()
