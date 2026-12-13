"""R13 d12-sa1 (review): a folder key an interim admin made, lost by a server restore.

The admin role went to a member and back. As admin the member re-keyed a
team folder (finish_handover_rekeys): the team log names their key the
folder's current one. The server then went back to a backup from before the
handover, and the devices put the team log back (INV-7). The member's device
kept the key, since the log names it, but a member sends neither a folder
key nor an envelope: the server refused both on every push for good. The
admin never held the key (or only through the handover's envelope, which the
server lost with the rest). The folder's items on the server stayed sealed
with the key before it, which every device refuses as an old generation, so
the member who could read them before the restore got 'No authorized team
envelope opens this key'. The admin's re-key after a handover waited for a
key that could not come, and no pending state said so.

Now the admin's push sees that the key is lost (it does not hold it and the
server holds no key object of it) and makes the folder's next key from the
generation it holds, the one the server's copies are sealed with. The
member's device drops the key the server refused once the log moved past it.
"""

from __future__ import annotations

import copy

import pytest

from sezam import teamlog
from sezam.vault import revocation
from sezam.vault.pending_states import pending_states
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _restore, sees_rollback
from tests.test_team_log_desktop import (  # noqa: F401
    _confirm_founder, _forget_server_cache, _found_with_bob, team,
)
from tests.test_web_queued_change_after_rekey_sm70 import _entry_dek

FIELD = [{"key": "password", "value": "side-pw"}]


def _shared_folder(team, level="read"):  # noqa: F811
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    side = admin.create_node("Side")
    entry = admin.create_entry(side, "db", FIELD)
    assert admin_client.push()["conflicts"] == []
    revocation.grant_member(admin, admin_client, bob.db.get_meta("user_id"), side, level)
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    assert bob.read_entry(entry)["fields"][0]["value"] == "side-pw"
    return side, entry


def _role_to_bob_and_back(team, side, entry):  # noqa: F811
    """Bob re-keys ``side`` as the interim admin; returns his key."""
    db, admin, admin_client, bob, bob_client = team
    admin_id, bob_id = admin.db.get_meta("user_id"), bob.db.get_meta("user_id")
    hand_over_admin(admin, admin_client, bob_id, lambda _fingerprint: True)
    bob_client.pull()
    assert revocation.push_with_queued_revocations(bob, bob_client)["handover_rekeyed"]
    bob_key = _entry_dek(db, entry)
    hand_over_admin(bob, bob_client, admin_id, lambda _fingerprint: True)
    state = bob_client.team_state()
    assert teamlog.is_admin(state, admin_id) and not teamlog.is_admin(state, bob_id)
    assert state.folders[side][-1] == (bob_key, bob_id)
    return bob_key


def _sealing_keys(vault, entry):
    return {row["dek_id"] for row in vault.db.fetchall("SELECT dek_id FROM entries WHERE id = ?", (entry,))}


def _restored_to_before_the_handover(team, level="read"):  # noqa: F811
    """The server back at a backup from before the handover; Bob's device
    put the log back, ran its full resync and had its key refused twice."""
    db, admin, admin_client, bob, bob_client = team
    side, entry = _shared_folder(team, level)
    first_key = _entry_dek(db, entry)
    backup = copy.deepcopy(db._storage)
    bob_key = _role_to_bob_and_back(team, side, entry)
    assert bob_key != first_key

    _restore(db, backup)
    _forget_server_cache()
    assert sees_rollback(bob_client)  # Bob's pull puts the team log back
    bob_client.full_resync(confirmed=True)
    for _ in range(2):  # a member may send neither the key nor its envelopes
        refused = revocation.push_with_queued_revocations(bob, bob_client)["conflicts"]
        assert bob_key in {c["id"] for c in refused}
        bob_client.pull()
    # While the log names it current, the key stays on the device that made it.
    assert bob.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (bob_key,))
    state = bob_client.team_state()
    assert teamlog.current_key(state, side) == bob_key
    assert _entry_dek(db, entry) == first_key  # an old generation: every device refuses it
    return side, entry, first_key, bob_key


@pytest.mark.parametrize("level", ["read", "write"])
def test_the_admin_re_keys_a_folder_whose_current_key_the_restore_took(team, server, level):  # noqa: F811
    db, admin, admin_client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    side, entry, first_key, bob_key = _restored_to_before_the_handover(team, level)

    # The admin never pulled the handover: it holds the first key only.
    assert not admin.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (bob_key,))
    admin_client.pull()
    result = revocation.push_with_queued_revocations(admin, admin_client)
    assert result["conflicts"] == [] and result["handover_rekeyed"] == {bob_id: 1}
    admin_client.pull()

    state = admin_client.team_state()
    new_key = teamlog.current_key(state, side)
    assert new_key not in (first_key, bob_key)
    assert [gen[0] for gen in state.folders[side]] == [first_key, bob_key, new_key]
    assert _entry_dek(db, entry) == new_key  # the server's copy is on the log's current key
    assert admin.read_entry(entry)["fields"][0]["value"] == "side-pw"

    # Bob reads the entry again, and what the server refused is gone from his queue.
    bob_client.pull()
    bob.dek_mgr._dek_cache.clear()
    assert bob.read_entry(entry)["fields"][0]["value"] == "side-pw"
    for _ in range(2):  # (a member's audit record of the read above is refused as ever)
        refused = revocation.push_with_queued_revocations(bob, bob_client)["conflicts"]
        assert [c for c in refused if c["error"] != "admin only"] == []
    assert not bob.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (bob_key,))
    assert not bob.db.fetchone("SELECT 1 FROM access_envelopes WHERE dek_id = ?", (bob_key,))
    assert not bob.db.fetchone("SELECT 1 FROM outbox WHERE kind = 'envelope'")
    assert revocation.push_with_queued_revocations(admin, admin_client)["handover_rekeyed"] == {}

    # Review 1 B3 of plan WP3: the folder takes new writes again. Before, the
    # admin's was refused ('sealed with an old key generation') and Bob's
    # ('sealed with a key this push may not add'), with no way out named.
    writers = [(admin, admin_client, bob, bob_client)]
    if level == "write":
        writers.append((bob, bob_client, admin, admin_client))
    for writer, writer_client, reader, reader_client in writers:
        new = writer.create_entry(side, "new", [{"key": "password", "value": "new-pw"}])
        refused = revocation.push_with_queued_revocations(writer, writer_client)["conflicts"]
        assert [c for c in refused if c["error"] != "admin only"] == []
        assert _entry_dek(db, new) == new_key
        reader_client.pull()
        reader.dek_mgr._dek_cache.clear()
        assert reader.read_entry(new)["fields"][0]["value"] == "new-pw"
    for vault in (admin, bob):
        assert "writes_refused" not in {state.key for state in pending_states(vault)}


def test_a_key_the_server_holds_is_not_lost(team, server):  # noqa: F811
    """What the re-key over a lost key relies on: it is tried only when the
    server holds no key object of the log's current key. Without a restore
    the admin that has not pulled the handover's envelope yet is in the same
    local state; the key is on its way, and the re-key waits for it."""
    from sezam.vault.lost_log_key import lost_with_a_former_admin  # new with this fix

    db, admin, admin_client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    side, entry = _shared_folder(team)
    bob_key = _role_to_bob_and_back(team, side, entry)

    admin_client._refresh_team_log()  # the log names the admin again; nothing pulled yet
    state = admin_client.team_state()
    assert teamlog.current_key(state, side) == bob_key
    assert not admin.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (bob_key,))
    assert lost_with_a_former_admin(admin, admin_client, state, bob_id) == {}

    admin_client.pull()  # the handover's envelope arrives: the ordinary re-key after a handover
    assert revocation.push_with_queued_revocations(admin, admin_client)["handover_rekeyed"] == {bob_id: 1}
    state = admin_client.team_state()
    assert [gen[1] for gen in state.folders[side]][-2:] == [bob_id, admin.db.get_meta("user_id")]
    bob_client.pull()
    bob.dek_mgr._dek_cache.clear()
    assert bob.read_entry(entry)["fields"][0]["value"] == "side-pw"


def test_a_refused_key_the_log_still_names_current_is_kept(team, server):  # noqa: F811
    """What dropping a refused key relies on: only the log's word that the
    folder has moved past it. Until then the device that made the key is the
    only one that holds it, even where nothing here is bound to it any more
    (its folder's row gone or back on an earlier key)."""
    from sezam.vault import oplock
    from sezam.vault.lost_log_key import forget_superseded_own_keys  # new with this fix

    db, admin, admin_client, bob, bob_client = team
    side, entry, first_key, bob_key = _restored_to_before_the_handover(team)
    assert bob_key in (bob.db.get_meta_json("refused_folder_deks") or [])
    bob.db.execute("UPDATE nodes SET dek_id = ? WHERE dek_id = ?", (first_key, bob_key))
    bob.db.execute("UPDATE deks SET node_id = NULL WHERE id = ?", (bob_key,))

    with oplock.exclusive(bob.db.path):
        assert forget_superseded_own_keys(bob_client) == set()
    assert bob.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (bob_key,))
    assert bob.db.fetchone("SELECT 1 FROM access_envelopes WHERE dek_id = ?", (bob_key,))
