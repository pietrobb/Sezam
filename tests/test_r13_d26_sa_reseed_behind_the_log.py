"""R13 d26-sa (SecondAdminMachine, deep run on 86b9f2a: "written on A is gone
everywhere"): a reseed from a device whose team log is ahead of its copies.

The admin role went to a member and back, which re-keyed the team folder more
than once. The admin's laptop took one of those keys. Its next pull stored the
team log first and then stopped (a crash, the network), so its log names a
key the laptop does not hold. The server lost its database and the laptop
reseeded it. The folder's copies there are under another account's key, which
a reseed does not send (reseed._mark_everything_for_push); the reseed's own
re-key (_finish_handover_rekeys, lost_log_key) puts them back under a new key.
It left out a deleted folder: its trash was not on the server, and the full
resync every other device is told to run took it from them too.

A deleted folder's trash goes the way of a live folder's items, as in the
re-key after a handover (crud._rekey_rows, #518 and R19).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam import cli, teamlog
from sezam.vault import revocation, trash
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_r13_saved_copy_restores_in_one_step import _restore_with_cli
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401


def _to_bob_and_back(team):  # noqa: F811
    """Bob is the admin for a while and makes the re-key the handover owes."""
    _db, admin, admin_client, bob, bob_client = team
    hand_over_admin(admin, admin_client, bob.db.get_meta("user_id"), lambda _fingerprint: True)
    bob_client.pull()
    assert revocation.push_with_queued_revocations(bob, bob_client)["handover_rekeyed"]
    hand_over_admin(bob, bob_client, admin.db.get_meta("user_id"), lambda _fingerprint: True)


def _behind_the_log(team, url, laptop, deleted, last):  # noqa: F811
    """(folder, item): the laptop holds them under Bob's first key; its log
    names the later key the desktop made, or the one Bob made after it."""
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    folder = admin.create_node("Shared")
    revocation.grant_member(admin, admin_client, bob.db.get_meta("user_id"), folder, "write")
    item = admin.create_entry(folder, "db", [{"key": "password", "value": "db-pw"}])
    if deleted:
        assert admin_client.push()["conflicts"] == []  # what never left the device is not sent when it is deleted
        admin.delete_node(folder)
    assert admin_client.push()["conflicts"] == []
    cli._server_connect_flow(url, laptop, PASSWORD)
    _to_bob_and_back(team)
    laptop_client = _client(laptop, url)
    laptop_client.pull()
    admin_client.pull()
    assert revocation.push_with_queued_revocations(admin, admin_client)["handover_rekeyed"]
    if last == "bob":
        _to_bob_and_back(team)
    laptop_client._refresh_team_log()  # what a pull stores first; the rest did not get through
    current = teamlog.current_key(laptop_client.team_state(), folder)
    assert not laptop.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (current,))
    return folder, item


@pytest.mark.parametrize("last", ["bob", "desktop"])  # whose key the server lost
@pytest.mark.parametrize("deleted", [False, True], ids=["live", "in-the-trash"])
def test_a_reseed_behind_the_log_puts_back_the_folder(team, server, tmp_path, deleted, last):  # noqa: F811
    url, db = server
    _db, admin, admin_client, _bob, _bob_client = team
    laptop, new = _vault(tmp_path / "laptop", "admin"), _vault(tmp_path / "new", "admin")
    try:
        folder, item = _behind_the_log(team, url, laptop, deleted, last)
        _wipe(db)
        _forget_server_cache()
        assert reseed_server(laptop, url, PASSWORD)["conflicts"] == []

        served = {o["id"]: bool(o["is_deleted"]) for o in db._storage["vault_objects"]}
        assert {i: served.get(i) for i in (folder, item)} == {folder: deleted, item: deleted}
        # What each other device is told to run, and a new device.
        admin_client.full_resync(confirmed=True)
        cli._server_connect_flow(url, new, PASSWORD)
        for vault in (admin, new):
            if deleted:
                assert [(t["id"], t["name"], t["entries"]) for t in trash.list_trash(vault)] == [(folder, "Shared", 1)]
            else:
                assert vault.get_field_value(item, "password") == "db-pw"
        if deleted:
            trash.restore_node(new, folder)
            assert _client(new, url).push()["conflicts"] == []
            admin_client.pull()
            assert admin.get_field_value(item, "password") == "db-pw"
    finally:
        laptop.lock()
        new.lock()


@pytest.mark.parametrize("writer", ["desktop", "bob"])
def test_an_item_the_laptop_never_saw_is_named_and_comes_back_under_the_new_key(
        team, server, tmp_path, monkeypatch, writer):  # noqa: F811
    """With I9. The reseed gives the folder its next key, so what the desktop
    alone still holds there is on a replaced one: its full resync names the
    item, and its saved copy sends it again under the key the log names now."""
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    laptop = _vault(tmp_path / "laptop", "admin")
    try:
        folder, _item = _behind_the_log(team, url, laptop, False, "desktop")
        bob_client.pull()
        vault, client = {"desktop": (admin, admin_client), "bob": (bob, bob_client)}[writer]
        extra = vault.create_entry(folder, "extra", [{"key": "password", "value": "ex-pw"}])
        assert client.push()["conflicts"] == []
        admin_client.pull()
        _wipe(db)
        _forget_server_cache()
        assert reseed_server(laptop, url, PASSWORD)["conflicts"] == []
        rejoin_server(bob, url, PASSWORD)

        resynced = admin_client.full_resync(confirmed=True)
        assert resynced["lost_by_server"] == {"nodes": [], "entries": [extra]}
        admin = _restore_with_cli(admin, Path(resynced["saved_to"]), monkeypatch)
        for _ in range(2):  # Bob's key comes with the laptop's first sync after his rejoin
            for vault in (admin, laptop, bob):
                client = _client(vault, url)
                client.pull()
                assert revocation.push_with_queued_revocations(vault, client)["conflicts"] == []
        for vault in (admin, laptop, bob):
            assert vault.get_field_value(extra, "password") == "ex-pw"
        admin.lock()
    finally:
        laptop.lock()
