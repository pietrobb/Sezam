"""Plan WP4, critique C3 (attack test): the restore re-queue never sends an
envelope for a member the confirmed log removed.

A restored copy sends again this account's envelopes the server lost
(key_resend.own_envelopes_lost), but only those the confirmed log still
allows: the folder's current key, to a member the log holds active and lets
hold that key at that level. An envelope this device still holds for a
member the log has removed since (here: written back as a device that never
saw its tombstone would hold it) is not sent, even on the folder's current
key.
"""

from __future__ import annotations

from sezam import teamlog
from sezam.vault import revocation
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401


def _held_unsent(db, row: dict) -> None:
    """``row`` as an envelope this device holds and sent (not queued)."""
    db.execute(
        "INSERT OR IGNORE INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (row["id"], row["dek_id"], row["user_id"], row["created_by"], row["access_level"], row["encrypted_dek"]))
    db.execute("DELETE FROM outbox WHERE kind = 'envelope' AND object_id = ?", (row["id"],))


def test_no_envelope_goes_again_for_a_member_the_log_removed(team, server):  # noqa: F811
    from sezam.vault.key_resend import own_envelopes_lost

    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    admin_id, bob_id = admin.db.get_meta("user_id"), bob.db.get_meta("user_id")
    folder = admin.create_node("Shared")
    admin.create_entry(folder, "db", [{"key": "password", "value": "db-pw"}])
    revocation.grant_member(admin, admin_client, bob_id, folder, "read")
    admin_client.pull()
    grant = dict(admin.db.fetchone("SELECT * FROM access_envelopes WHERE user_id = ?", (bob_id,)))
    _held_unsent(admin.db, grant)
    keys = {grant["dek_id"]}
    # While the log gives Bob the folder, his envelope the server lost goes again.
    assert own_envelopes_lost(admin.db, admin_id, set(), keys) == [grant["id"]]

    assert revocation.revoke_member(admin, admin_client, bob_id) > 0
    admin_client.pull()
    team_state = admin_client.team_state()
    new_key = teamlog.current_key(team_state, folder)
    assert not team_state.members[bob_id].active
    stale = {**grant, "id": grant["id"][:-1] + ("A" if grant["id"][-1] != "A" else "B"), "dek_id": new_key}
    _held_unsent(admin.db, grant)
    _held_unsent(admin.db, stale)
    assert own_envelopes_lost(admin.db, admin_id, set(), {grant["dek_id"], new_key}) == []
