"""R18 #513 (manual stateful-deep run 46488037634, TeamLogMachine "mismatch"):
a reseed while this device's identity rotation has not reached the server.

The admin rotated its identity key; the push failed before the server took it,
so the admin's log copy still names the old keys. The server then lost its
database and the admin reseeded it. Two things stopped it for good:

1. The reseed registers the keys the device holds now (the new ones) and
   dropped the rotation's journal with its old keys before its push, so
   nothing linked the log's keys to the new ones: the server refused the log
   back ("gives <admin> keys the account does not sign in with"), and every
   later push of the admin stopped with TeamLogMismatch (confirmed genesis).
2. The rotation's atomic batch went out on the empty server with tombstones
   of envelopes it never held; one for a member who had not rejoined yet was
   refused ('unknown target user'), and the reseed raised "Atomic re-key
   batch was refused and this device cannot rebase it".

Invariant (INV-7, INV-2 on the server; R18-M7): the reseeding device that
holds the log puts it back with its own pending rotation (member.keys from the
old keys to the ones it signs in with), and an envelope for a member who has
not rejoined waits for that rejoin instead of stopping the reseed.
"""

from __future__ import annotations

from sezam.vault import pending_states, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_review9_team_identity import _rotate
from tests.test_sync_state_machine import _fail_once, _injected
from tests.test_team_log_desktop import (  # noqa: F401
    _confirm_founder,
    _forget_server_cache,
    _found_with_bob,
    team,
)


def test_a_reseed_puts_the_log_back_with_the_pending_rotation(team, server):  # noqa: F811
    url, db = server
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    bob_id = bob.db.get_meta("user_id")
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    revocation.grant_member(admin, client, bob_id, ops, "read", confirm_fingerprint=lambda _fp: True)
    uid = admin.db.get_meta("user_id")
    old_pk = next(u for u in db._storage["users"] if u["id"] == uid)["signing_pk"]

    rotated = _rotate(admin, client, url)
    undo = _fail_once(rotated, "POST", "/api/sync", "before")
    try:
        rotated.push()
    except Exception as exc:  # noqa: BLE001
        assert _injected(exc), exc
    finally:
        undo()
    new_pk = bytes(admin.keypair.signing_pk).hex()
    assert next(u for u in db._storage["users"] if u["id"] == uid)["signing_pk"] == old_pk
    batch = pending_states.rekey_batch(admin.db)
    assert any(t["user_id"] == bob_id for t in batch["envelope_tombstones"]), batch

    _wipe(db)
    _forget_server_cache()
    assert not reseed_server(admin, url, PASSWORD)["conflicts"]

    again = _client(admin, url)
    again.push()
    again.pull()
    assert not pending_states.key_change_journal(admin.db)
    assert not pending_states.rekey_batch(admin.db)
    assert db._storage["team_log"], "the reseed did not put the log back"
    assert again.team_state().members[uid].signing_pk == new_pk
    assert set(pending_states.envelopes_waiting_for_rejoin(admin.db).values()) == {bob_id}

    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]  # 'sezam server rejoin'
    again.push()  # the envelope that waited for bob's rejoin
    assert not pending_states.envelopes_waiting_for_rejoin(admin.db)
