"""INV-7 (review e443cbc, goal #438): a team log copy this device refuses never
keeps the vault locked, on the emergency paths either.

The unlock already opens with a damaged copy or keys naming another genesis
(tests/test_inv7_unlock_never_blocked.py). A Shamir org recovery and a
password change are the ways back in when the password is lost or leaked;
each must work in the same states, the team alone waiting.
"""

from __future__ import annotations

import pytest

from sezam.vault.crud import Vault
from sezam.vault.key_change import Offline
from sezam.vault.team_log_local import CONFIRMED_GENESIS_META, local_team_state
from tests.key_changes import change_keys, print_shares, server_has_the_keys_of
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401
from tests.test_inv7_unlock_never_blocked import DAMAGED, OTHER_GENESIS, STATES, _device, _wrap_keys
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401

NEW_PASSWORD = "a-new-recovered-passw0rd!"


def _damage(vault, state, pinned):
    """The damage _device makes, after the shares were handed out. Unpinned,
    the device trusts the log through the founder's own keys only (no
    confirm-genesis, account keys naming no genesis): publishable_anchor then
    reads the copy itself."""
    vault.unlock(PASSWORD)
    with vault.db.transaction(immediate=True):
        if not pinned:
            vault.db.execute("DELETE FROM vault_meta WHERE key = ?", (CONFIRMED_GENESIS_META,))
            _wrap_keys(vault, None)
        last = "(SELECT MAX(seq) FROM team_log)"
        if state == "holds_damaged_sig":
            vault.db.execute(f"UPDATE team_log SET sig = ? WHERE seq = {last}", ("00" * 64,))
        elif state == "holds_damaged_hash":
            vault.db.execute(f"UPDATE team_log SET hash = ? WHERE seq = {last}", ("00" * 32,))
        elif state == "holds_damaged_genesis_sig":
            vault.db.execute("UPDATE team_log SET sig = ? WHERE seq = 0", ("00" * 64,))
        elif state == "holds_damaged_genesis_hash":
            vault.db.execute("UPDATE team_log SET hash = ? WHERE seq = 0", ("00" * 32,))
        elif state == "anchor_names_other":
            _wrap_keys(vault, OTHER_GENESIS)
    vault.lock()


@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "founder_lineage"])
@pytest.mark.parametrize("state", STATES)
def test_the_shares_open_the_vault(tmp_path, state, pinned):
    """Its server is out of reach: no new password, but nobody is kept out."""
    vault, entry = _device(tmp_path, "none")
    vault.unlock(PASSWORD)
    server_url = vault.db.get_meta("server_url")
    vault.db.set_meta("server_url", "")
    shares = print_shares(vault, PASSWORD)
    vault.db.set_meta("server_url", server_url)
    vault.lock()
    _damage(vault, state, pinned)

    recovered = Vault(vault.path)
    with pytest.raises(Offline):
        recovered.org_recovery(shares[:2], NEW_PASSWORD)
    recovered.open_with_shares(shares[:2])
    assert recovered.get_field_value(entry, "password") == "keep-me"
    recovered.lock()
    recovered.unlock(PASSWORD)
    assert recovered.get_field_value(entry, "password") == "keep-me"
    recovered.lock()


@pytest.mark.parametrize("by", ["password", "shares"])
@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "founder_lineage"])
@pytest.mark.parametrize("state", DAMAGED)
def test_the_password_change_of_a_damaged_copy_reaches_the_server(team, state, pinned, by):  # noqa: F811
    """The way out of local_damaged is the next pull; the change makes it
    first and goes out whole, and the server holds the new key material."""
    db, admin, admin_client, bob, _ = team
    _found_with_bob(admin_client, bob)
    admin_client.pull()
    shares = print_shares(admin, PASSWORD)
    admin.lock()
    _damage(admin, state, pinned)
    if by == "password":
        admin.unlock(PASSWORD)
        change_keys(admin, PASSWORD, NEW_PASSWORD)
    else:
        admin.org_recovery(shares[:2], NEW_PASSWORD)
    assert local_team_state(admin.db) is not None  # fetched again under its pins
    assert server_has_the_keys_of(db, admin)
    admin.lock()
    admin.unlock(NEW_PASSWORD)


@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "founder_lineage"])
def test_a_password_change_while_the_keys_name_another_team(team, pinned):  # noqa: F811
    """Only the user can say which team is his; until then the change is
    refused whole, and the password he knows opens the vault."""
    db, admin, admin_client, bob, _ = team
    _found_with_bob(admin_client, bob)
    admin_client.pull()
    admin.lock()
    _damage(admin, "anchor_names_other", pinned)
    admin.unlock(PASSWORD)
    before = admin.db.get_meta("argon2_salt")
    with pytest.raises(RuntimeError):
        change_keys(admin, PASSWORD, NEW_PASSWORD)
    assert admin.db.get_meta("argon2_salt") == before
    assert server_has_the_keys_of(db, admin)
    admin.lock()
    admin.unlock(PASSWORD)


@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "founder_lineage"])
@pytest.mark.parametrize("state", STATES)
def test_a_local_password_change_opens_the_vault(tmp_path, state, pinned):
    vault, entry = _device(tmp_path, "none")
    _damage(vault, state, pinned)
    vault.unlock(PASSWORD)
    vault.db.set_meta("server_url", "")
    change_keys(vault, PASSWORD, NEW_PASSWORD)
    assert vault.get_field_value(entry, "password") == "keep-me"
    vault.lock()
    vault.unlock(NEW_PASSWORD)
    assert vault.get_field_value(entry, "password") == "keep-me"
