"""R18-L7 (review f474fc4): a member does not see a folder shared with them.

A folder's name is sealed under its parent's key. Shared from the admin's
root, the member holds the folder's own key (its items open) but not the
root's: 'sezam list' left the folder out and search showed '?/vpn'. The web
shows such a folder under a placeholder; the desktop now does too, at the
top of the member's tree, and its items are listed and found under it.
"""

from __future__ import annotations

from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_revoke_unseen_grant_sm23 import invite_bob
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices


def test_a_member_lists_and_finds_a_folder_shared_from_the_admin_root(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, _phone = _two_devices(url, tmp_path)
    admin = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    admin.push()
    bob_id = invite_bob(url, admin, tmp_path, monkeypatch)
    revocation.grant_member(laptop, admin, bob_id, folder, confirm_fingerprint=lambda _fp: True)

    from sezam.vault.crud import Vault

    bob = Vault(tmp_path / "bob")
    bob.unlock(PASSWORD)
    try:
        _client(bob, url).pull()
        bob.lock()
        bob.unlock(PASSWORD)  # as 'sezam list' / 'sezam search' open the vault
        tops = [n for n in bob.list_nodes() if n["id"] == folder]
        assert len(tops) == 1, bob.get_tree()
        name = tops[0]["name"]
        assert name == f"(shared folder {folder[-8:]})"
        assert any("vpn" in line for line in bob.get_tree())
        hits = bob.search("vpn")
        assert hits and all(not hit["path"].startswith("?") for hit in hits), hits
    finally:
        bob.lock()
        laptop.lock()
