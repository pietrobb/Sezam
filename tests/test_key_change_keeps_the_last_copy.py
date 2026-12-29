"""A key change takes nothing away that could still be opened.

Review A of package 3.1: (1) an own folder key whose copy on this device does
not open, while the server's copy does (SPEC G4, section 2: "takes a login
record only if it contains the key of every private folder"); (2) a right
raised on one device of the admin while the member changed his keys (SPEC G3).
"""

from __future__ import annotations

import os
from urllib.error import URLError

import pytest

from sezam import cli
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault import oplock
from sezam.vault.key_change import NotChanged
from sezam.vault.revocation import grant_member, push_with_queued_revocations, revoke_member
from sezam.vault.sync_client import SyncClient
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_key_change_cut_everywhere import NEW, _change, _never_kept, _syncs, _wrap_instead, pair  # noqa: F401


def _reads(vault, title: str) -> str | None:
    """In whichever folder: a member has a shared one under a name of its own."""
    return next((vault.get_field_value(entry["id"], "password") for node in vault.list_nodes()
                 for entry in vault.list_entries(node["id"]) if entry["name"] == title), None)


def _under_another_password(key: str, version: int) -> bytes:
    return encrypt_dek_wrap(
        dek_to_wrap=os.urandom(32), wrapping_key=os.urandom(32), wrapping_key_id=ulid_to_bytes(new_ulid()),
        dek_archive_id=ulid_to_bytes(key), version=version)


def _new_device_reads(url, path, name, password, title) -> str | None:
    device = _vault(path, name)
    cli._server_connect_flow(url, device, password)
    try:
        return _reads(device, title)
    finally:
        device.lock()


@pytest.mark.parametrize("kind", ["password", "own keys"])
@pytest.mark.parametrize(("bad", "kept"), [
    ("stale", True), ("stale", False), ("damaged", True), ("damaged", False), ("no key at all", False),
    ("ahead", False)])
def test_a_key_the_server_still_opens_goes_with_the_change(pair, tmp_path, bad, kept, kind):  # noqa: F811
    """``kept``: this device has a copy of its own beside the row (key_store.py);
    without one only the server's opens. ``no key at all``: the row is no wrapped
    key; ``ahead``: the row that does not open has a later version than the server's."""
    url, _db, laptop, _desktop = pair
    folder = laptop.create_node("Old lab")
    laptop.create_entry(folder, "gone", [{"key": "password", "value": "treasure", "sensitive": True}])
    _syncs(laptop, url)
    row = laptop.db.fetchone(
        "SELECT d.id, d.version, d.encrypted_dek FROM nodes n JOIN deks d ON d.id = n.dek_id WHERE n.id = ?", (folder,))
    held, version = bytes(row["encrypted_dek"]), row["version"] + (bad == "ahead")
    wrap = {
        "damaged": held[:-1] + bytes([held[-1] ^ 1]), "no key at all": b"\1" * 72,
    }.get(bad) or _under_another_password(row["id"], version)
    with oplock.exclusive(laptop.db.path):
        laptop.db.execute("UPDATE deks SET encrypted_dek = ?, version = ? WHERE id = ?", (wrap, version, row["id"]))
        if not kept:
            _never_kept(laptop, row["id"])
    laptop.lock()
    laptop.unlock(PASSWORD)
    assert _new_device_reads(url, tmp_path / "before", "admin", PASSWORD, "gone") == "treasure"

    done = _change(laptop, url, kind)

    now = NEW if kind == "password" else PASSWORD
    assert not done.unopened
    assert _reads(laptop, "gone") == "treasure"
    assert _new_device_reads(url, tmp_path / "after", "admin", now, "gone") == "treasure"


def test_a_key_only_this_device_keeps_open_goes_with_the_change(pair, tmp_path):  # noqa: F811
    """Neither its own row nor the server's copy opens; the device still shows
    the folder with the key it kept. The change seals that one again."""
    url, db, laptop, _desktop = pair
    folder = laptop.create_node("Old lab")
    laptop.create_entry(folder, "gone", [{"key": "password", "value": "treasure", "sensitive": True}])
    _syncs(laptop, url)
    key = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    _wrap_instead(db, laptop, url, key, _under_another_password(key, 1))
    laptop.lock()
    laptop.unlock(PASSWORD)
    assert _reads(laptop, "gone") == "treasure"

    done = _change(laptop, url, "password")

    assert not done.unopened
    assert _new_device_reads(url, tmp_path / "after", "admin", NEW, "gone") == "treasure"


def _pulls(vault, url) -> None:
    client = _client(vault, url)
    for _ in range(3):
        changes = client.pull().get("key_changes")
        if not changes:
            return
        for change in changes:
            client.confirm_tofu_key_change(change, change.new_fingerprint)


def _in_step(vault, url) -> None:
    _pulls(vault, url)
    push_with_queued_revocations(vault, _client(vault, url))


def test_a_right_raised_while_the_member_changed_his_keys_reaches_him(server, tmp_path, monkeypatch):  # noqa: F811
    """The read right was sealed to his new key, the waiting write right to the
    old one: at the level the log names, nothing opened with any key he has."""
    url, db = server
    desk = _vault(tmp_path / "desk", "admin")
    lab = desk.create_node("Lab")
    desk.create_entry(lab, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, desk, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, desk, "bob", keep=True)
    grant_member(desk, _client(desk, url), bob_id, lab, "read", confirm_fingerprint=lambda _fp: True)
    travel = _vault(tmp_path / "travel", "admin")
    cli._server_connect_flow(url, travel, PASSWORD)
    _in_step(travel, url)
    _in_step(bob, url)

    def down(*_args, **_kwargs):
        raise URLError("no network")

    grants = _client(travel, url)  # signed in while the network was there
    with monkeypatch.context() as offline:
        offline.setattr(SyncClient, "_request", down)
        with pytest.raises(RuntimeError, match="was not sent"):  # it waits on this device
            grant_member(travel, grants, bob_id, lab, "write", confirm_fingerprint=lambda _fp: True)
    _client(bob, url).change_password(bob, PASSWORD, PASSWORD, rotate_identity=True)

    for _ in range(2):
        for device in (desk, travel, bob):
            _in_step(device, url)

    assert [o["access_level"] for o in db._storage["vault_objects"]  # the raised right did arrive
            if o["object_type"] == "envelope" and o["target_user_id"] == bob_id and not o["is_deleted"]].count("write")
    assert _reads(bob, "db01") == "s3cret"
    assert _new_device_reads(url, tmp_path / "new", "bob", PASSWORD, "db01") == "s3cret"


def _key_from_unconfirmed_hands(server, tmp_path):  # noqa: F811
    """Bob, the admin now, changed his own keys and gave Lab its next key. Desk
    (who handed the role over) and Dave (a reader) have not confirmed his keys:
    what he sent waits on their devices."""
    url, _db = server
    desk = _vault(tmp_path / "desk", "admin")
    lab = desk.create_node("Lab")
    desk.create_entry(lab, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, desk, PASSWORD)
    people = {name: _logged_member(url, tmp_path, desk, name, keep=True) for name in ("bob", "carol", "dave")}
    for user, _vault_of in people.values():
        grant_member(desk, _client(desk, url), user, lab, "write", confirm_fingerprint=lambda _fp: True)
    (bob_id, bob), (carol_id, carol), (_dave_id, dave) = people.values()
    carol.lock()
    hand_over_admin(desk, _client(desk, url), bob_id, lambda _fp: True)
    for device in (bob, desk, dave):
        _in_step(device, url)
    _client(bob, url).change_password(bob, PASSWORD, PASSWORD, rotate_identity=True)
    revoke_member(bob, _client(bob, url), carol_id)  # Lab gets its next key
    _in_step(bob, url)
    return url, desk, bob, dave


def test_the_admins_new_keys_wait_for_a_folder_key_that_waits_to_be_confirmed(server, tmp_path):  # noqa: F811
    """His only envelope of it opens with the keys he would leave behind, and no
    other admin could seal him another."""
    url, desk, bob, dave = _key_from_unconfirmed_hands(server, tmp_path)
    hand_over_admin(bob, _client(bob, url), desk.db.get_meta("user_id"), lambda _fp: True)
    before = desk.keypair.fingerprint
    with pytest.raises(NotChanged, match="key of the team folder Lab waits on this device.*'sezam pull'"):
        _client(desk, url).change_password(desk, PASSWORD, PASSWORD, rotate_identity=True)
    assert desk.keypair.fingerprint == before

    _in_step(desk, url)  # it shows Bob's new fingerprint, which is confirmed
    assert _client(desk, url).change_password(desk, PASSWORD, PASSWORD, rotate_identity=True).unopened == []
    assert _reads(desk, "db01") == "s3cret"
    assert _new_device_reads(url, tmp_path / "new", "admin", PASSWORD, "db01") == "s3cret"
    for vault in (desk, bob, dave):
        vault.lock()


def test_a_members_new_keys_name_the_folder_that_waits_to_be_confirmed(server, tmp_path):  # noqa: F811
    """Nothing waits for him: the admin's next sync seals the key to his new keys."""
    url, desk, bob, dave = _key_from_unconfirmed_hands(server, tmp_path)
    shared = next(node["name"] for node in dave.list_nodes() if any(
        entry["name"] == "db01" for entry in dave.list_entries(node["id"])))
    done = _client(dave, url).change_password(dave, PASSWORD, PASSWORD, rotate_identity=True)
    assert done.unopened == [shared]
    for device in (dave, bob, dave):
        _in_step(device, url)
    assert _reads(dave, "db01") == "s3cret"
    assert _new_device_reads(url, tmp_path / "new", "dave", PASSWORD, "db01") == "s3cret"
    for vault in (desk, bob, dave):
        vault.lock()


def test_a_folder_the_server_has_nothing_of_stops_no_new_keys(server, tmp_path):  # noqa: F811
    """The log names it still (its database was lost, or its rows never came):
    there is nothing to lose with the old keys, and no pull would bring it. It is named."""
    url, _db = server
    desk = _vault(tmp_path / "desk", "admin")
    desk.create_entry(desk.create_node("Lab"), "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, desk, PASSWORD)
    _bob_id, bob = _logged_member(url, tmp_path, desk, "bob", keep=True)
    gone = new_ulid()
    _client(desk, url).append_team_log(
        [("folder.key", {"folder": gone, "gen": 0, "dek_id": new_ulid(), "prev_dek_id": None})])
    done = _client(desk, url).change_password(desk, PASSWORD, PASSWORD, rotate_identity=True)
    assert done.unopened == [gone] and _reads(desk, "db01") == "s3cret"
    for vault in (desk, bob):
        vault.lock()
