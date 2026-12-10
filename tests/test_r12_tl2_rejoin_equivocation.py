"""R12-TL2 / capability run 1039: a rejoin never swaps the copy a member holds unseen.

The server lost its data; the admin's device reseeded it with its own copy of
an item at version 2, while the member held another version 2 (its own edit,
which the admin never pulled). The rejoin's closing pull met the same version
with other content. A desktop-only override took the server's copy over the
held one without reporting the equivocation and without saving the held copy
first. Rule (b) lets the server's state win only as the full resync does:
this device's copy saved to a file first, and what was replaced reported.
"""

from __future__ import annotations

import sqlite3

from sezam.vault import revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def test_a_rejoin_reports_and_saves_the_member_copy_the_server_replaces(team, server):  # noqa: F811
    url, _ = server
    db, admin, client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(client, bob)
    ops = _ops(admin)
    item = admin.create_entry(ops, "vpn", [{"key": "password", "value": "v1"}])
    revocation.grant_member(admin, client, bob_id, ops, "write")
    client.push()
    stored = next(o for o in db._storage["vault_objects"] if o["id"] == item)
    assert "write_policy" in stored
    stored["write_policy"] = "shared"  # the admin shares it for editing (spec 3.4)
    _confirm_founder(admin, bob)
    bob_client.pull()
    bob.update_entry(item, fields=[{"key": "password", "value": "bob-v2"}])
    assert item in {a["id"] for a in bob_client.push()["accepted"]}
    admin.update_entry(item, fields=[{"key": "password", "value": "admin-v2"}])  # never pulled bob's
    held_version = bob.db.fetchone("SELECT version FROM entries WHERE id = ?", (item,))["version"]
    assert admin.db.fetchone("SELECT version FROM entries WHERE id = ?", (item,))["version"] == held_version

    _wipe(db)
    reseed_server(admin, url, PASSWORD)
    result = rejoin_server(bob, url, PASSWORD)

    reported = [e["id"] for e in result.get("equivocations") or []]
    assert item in reported, result  # the user is told which copy was replaced
    saved = result.get("saved_to")
    assert saved, result  # and where the held copy went first
    copy = sqlite3.connect(saved)
    try:
        row = copy.execute("SELECT version, encrypted_data FROM entries WHERE id = ?", (item,)).fetchone()
    finally:
        copy.close()
    assert row is not None and row[0] == held_version
    now = bob.db.fetchone("SELECT encrypted_data FROM entries WHERE id = ?", (item,))
    assert bytes(row[1]) != bytes(now["encrypted_data"])  # the saved file holds bob's own v2
    _client(admin, url).push()  # the admin's grant waited for the rejoin
    _client(bob, url).pull()  # and the member syncs on
    assert bob.get_field_value(item, "password") == "admin-v2"  # the server's copy, as rule (b)
