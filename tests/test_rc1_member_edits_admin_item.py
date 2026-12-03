"""A member with write access to a team folder and the admin's item in it (spec 3.4).

The server refuses a member's change to an item another account made unless
its write_policy is 'shared' ('not owner (read-only)'). The desktop saved the
edit anyway; it was refused on every push and never left the device
(stateful run, team_log seed 66). The member's own items stay editable.
"""

from __future__ import annotations

import pytest

from sezam.vault import revocation
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops


def _shared_write(team):  # noqa: F811
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    ops = _ops(admin)
    revocation.grant_member(admin, admin_client, bob.db.get_meta("user_id"), ops, "write")
    item = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw"}])
    assert admin_client.push()["conflicts"] == []
    _confirm_founder(admin, bob)
    bob_client.pull()
    return ops, item, bob, bob_client


def _refused(reply: dict) -> list[str]:
    # A member's desktop audit records are the admin's to keep ('admin only').
    return [c["error"] for c in reply["conflicts"] if c["error"] != "admin only"]


def test_a_member_cannot_edit_or_delete_the_admins_item(team):  # noqa: F811
    _ops_id, item, bob, bob_client = _shared_write(team)
    with pytest.raises(RuntimeError, match="Read-only"):
        bob.update_entry(item, name="mine now")
    with pytest.raises(RuntimeError, match="Read-only"):
        bob.delete_entry(item)
    assert _refused(bob_client.push()) == []


def test_a_member_edits_her_own_item_in_the_admins_folder(team):  # noqa: F811
    ops, _item, bob, bob_client = _shared_write(team)
    own = bob.create_entry(ops, "bob's", [{"key": "password", "value": "b"}])
    reply = bob_client.push()
    assert _refused(reply) == [] and own in {a["id"] for a in reply["accepted"]}
    bob.update_entry(own, name="bob's renamed")
    reply = bob_client.push()
    assert _refused(reply) == [] and own in {a["id"] for a in reply["accepted"]}
