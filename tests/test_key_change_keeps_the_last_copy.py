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
from sezam.vault.revocation import grant_member, push_with_queued_revocations
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import STALE_OWN_WRAPS_META
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_key_change_cut_everywhere import NEW, _change, _syncs, _wrap_instead, pair  # noqa: F401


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
@pytest.mark.parametrize(("bad", "flagged"), [
    ("stale", False), ("stale", True), ("damaged", False), ("damaged", True), ("no key at all", True),
    ("ahead", True)])
def test_a_key_the_server_still_opens_goes_with_the_change(pair, tmp_path, bad, flagged, kind):  # noqa: F811
    """``flagged``: a pull marked the row here as one that does not open;
    ``no key at all``: the key this device kept (key_store.py) is not used
    then, so only the server's copy opens; ``ahead``: the row that does not
    open has a later version than the server's."""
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
        if flagged:
            for meta in ("foreign_dek_ids", STALE_OWN_WRAPS_META):
                laptop.db.set_meta_json(meta, [row["id"]])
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
