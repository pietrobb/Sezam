"""R18 #513 (manual stateful-deep run 46488037634, TeamLogMachine "mismatch"):
a reseed by a device that changed the account's own keys.

The change of the keys waited on the admin's device when the server lost its
database, and the reseed by it stopped for good: nothing linked the keys the
log named to the ones the device registered, and a tombstone of an envelope
for a member who had not rejoined was refused ('unknown target user').

Since step 3.1 no change of the keys waits, so the log names the held keys.
What stays (INV-7, INV-2 on the server; R18-M7): the reseeding device puts the
log back with that change in it, and an envelope for a member who has not
rejoined waits for that rejoin instead of stopping the reseed.
"""

from __future__ import annotations

from nacl.public import Box, PrivateKey, PublicKey

from sezam.vault import pending_states, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_review9_team_identity import _rotate
from tests.test_review9_team_log_restore import _pull_confirming
from tests.test_team_log_desktop import (  # noqa: F401
    _confirm_founder,
    _forget_server_cache,
    _found_with_bob,
    team,
)


def test_a_reseed_puts_the_log_back_with_the_change_of_the_keys(team, server):  # noqa: F811
    url, db = server
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    bob_id = bob.db.get_meta("user_id")
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    revocation.grant_member(admin, client, bob_id, ops, "read", confirm_fingerprint=lambda _fp: True)
    uid = admin.db.get_meta("user_id")
    _rotate(admin, client, url)
    new_pk = bytes(admin.keypair.signing_pk).hex()
    assert bytes(next(u for u in db._storage["users"] if u["id"] == uid)["signing_pk"]).hex() == new_pk

    _wipe(db)
    _forget_server_cache()
    assert not reseed_server(admin, url, PASSWORD)["conflicts"]

    again = _client(admin, url)
    again.push()
    again.pull()
    assert not pending_states.rekey_batch(admin.db)
    assert db._storage["team_log"], "the reseed did not put the log back"
    assert again.team_state().members[uid].signing_pk == new_pk
    assert set(pending_states.envelopes_waiting_for_rejoin(admin.db).values()) == {bob_id}

    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]  # 'sezam server rejoin'
    again.push()  # the envelope that waited for bob's rejoin
    assert not pending_states.envelopes_waiting_for_rejoin(admin.db)


def test_an_envelope_that_waits_goes_out_under_the_newest_keys(team, server):  # noqa: F811
    """The admin changes his keys while his envelope waits for bob's rejoin."""
    url, db = server
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    item = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "read",
                            confirm_fingerprint=lambda _fp: True)
    _wipe(db)
    _forget_server_cache()
    assert not reseed_server(admin, url, PASSWORD)["conflicts"]
    _client(admin, url).push()
    assert pending_states.envelopes_waiting_for_rejoin(admin.db)
    _rotate(admin, _client(admin, url), url)

    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]
    _client(admin, url).push()
    assert not pending_states.envelopes_waiting_for_rejoin(admin.db)
    _pull_confirming(_client(bob, url))
    assert bob.get_field_value(item, "password") == "ops-pw"
    # And none that nobody opens: a page or a phone may meet that one first.
    sealed = [o for o in db._storage["vault_objects"] if o["object_type"] == "envelope" and not o["is_deleted"]]
    assert sealed
    for envelope in sealed:
        Box(PrivateKey(bytes(bob.keypair.encryption_sk)), PublicKey(bytes(admin.keypair.encryption_pk))).decrypt(
            bytes(envelope["payload"]))
