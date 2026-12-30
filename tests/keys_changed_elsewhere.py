"""Somebody changed the keys of an account, and a device or the server is behind.

Moved here from files that go with the old recovery after a loss (package X).
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.crypto.keys import compute_fingerprint
from sezam.vault import pending_states, revocation
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_review9_team_identity import _rotate
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob
from tests.test_team_log_desktop_changes import _ops


def _pull_confirming(client) -> dict:
    """A pull whose user confirms a rotated member key (TOFU), as the CLI asks."""
    from sezam.vault.sync_common import TofuKeyChangeError

    for _ in range(4):
        try:
            pulled = client.pull()
            if not pulled.get("key_changes"):
                return pulled
            raise pulled["key_changes"][0]  # R18-M8: the CLI asks about it
        except TofuKeyChangeError as change:
            client.confirm_tofu_key_change(change, change.new_fingerprint)
    raise AssertionError("pull kept asking to confirm keys")


def _confirming(call, client):
    from sezam.vault.sync_common import TofuKeyChangeError

    for _ in range(4):
        try:
            result = call()
            if not (isinstance(result, dict) and result.get("key_changes")):
                return result
            raise result["key_changes"][0]  # R18-M8: a pull names it, the CLI asks
        except TofuKeyChangeError as change:
            client.confirm_tofu_key_change(change, change.new_fingerprint)
    raise AssertionError("kept asking to confirm keys")


def _fingerprint(vault) -> str:
    return compute_fingerprint(bytes(vault.keypair.signing_pk), bytes(vault.keypair.encryption_pk))


def _lost_rotated_device(team, url, tmp_path):
    """Bob rotated K1 -> K2, lost that device, the server went back to K1."""
    db, admin, client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(client, bob)
    ops = _ops(admin)
    item = admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw"}])
    revocation.grant_member(admin, client, bob_id, ops, "write")
    _confirm_founder(admin, bob)
    bob_client.pull()
    assert bob.get_field_value(item, "password") == "ops-pw"
    own = bob.create_entry(bob.db.get_meta("root_node_id"), "mine", [{"key": "password", "value": "own"}])
    bob_client.push()
    backup = copy.deepcopy(db._storage)
    _rotate(bob, bob_client, url).push()
    rotated_pk = bytes(bob.keypair.signing_pk).hex()
    admin_client = _client(admin, url)
    _pull_confirming(admin_client)
    assert admin_client.team_state().members[bob_id].signing_pk == rotated_pk
    bob.lock()  # the device holding K2 is gone

    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))
    _forget_server_cache()
    _pull_confirming(admin_client)  # puts member.keys (K2) back

    laptop = _vault(tmp_path / "laptop", "bob")
    cli._server_connect_flow(url, laptop, PASSWORD)  # K1, the key the log retired
    assert laptop.db.get_meta("user_id") == bob_id
    assert bytes(laptop.keypair.signing_pk).hex() != rotated_pk
    _confirm_founder(admin, laptop)  # the user compares it on the new device
    return admin_client, laptop, ops, item, own


def _admin_behind_the_members_key_change(team, url, behind=None, backups=None):
    """Bob rotates twice and writes into the shared folder between; the
    admin's device ``behind`` (default: its only one) holds back what Bob
    signed since. Returns it and the item Bob wrote. ``backups`` gets the
    server's database from before the rotations."""
    db, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "write",
                            confirm_fingerprint=lambda _fp: True)
    bob_client.pull()
    # Every device of the admin pins Bob's first key with what he wrote.
    bob.create_entry(ops, "written before the rotations", [])
    assert bob_client.push()["accepted"]
    client.pull()
    if behind is not None:
        _client(behind, url).pull()
    if backups is not None:
        backups.append(copy.deepcopy(db._storage))
    bob_client = _rotate(bob, bob_client, url)
    bob_client.push()
    # The admin's first device seals the folder's key to Bob's new key.
    client.pull()
    client.push()
    bob_client.pull()
    between = bob.create_entry(ops, "written between the rotations", [])
    assert between in {a["id"] for a in bob_client.push()["accepted"]}
    bob_client = _rotate(bob, bob_client, url)
    bob_client.push()
    device = behind if behind is not None else admin
    device_client = _client(device, url)
    assert device_client.pull().get("key_changes")
    assert between in (device.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META) or {})
    return device, between


def _change_password(vault, url: str, old: str, new: str) -> None:
    change_keys(vault, old, new)
    vault.unlock(new)
    _client(vault, url).push()  # the key change bumps the token epoch
