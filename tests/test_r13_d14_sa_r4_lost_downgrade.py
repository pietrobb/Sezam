"""R13 d14-sa, review 4: a folder refused on its own that no log takes goes back.

B1. A restore lost the laptop's downgrade of Carol (write to read on the
account's team folder F; the downgrade re-keyed F, Sub and the item in it).
The laptop had renamed Sub after that and not sent it. Carol, on the
restored server, renamed Sub on F's retired key. The admin's devices put
the log back and full-resynced: the laptop kept its rename in the saved
copy (rule (b)); the phone held Sub confirmed as the laptop's re-key, but
Carol's copy was not older than it and nothing of the phone's own waited
below it. No device sent Sub again: neither admin device held Sub, the
server kept Carol's refused copy, and an edit of the item below it stayed
queued for good, 'sezam push' named as the way out and sending nothing.
Now the folder refused on its own, which no team log will take (a retired
key: rekey_trash.refused_for_good), goes back from the device that holds
it confirmed, whatever its version.

The exclusion: a copy refused only for the folder above it was never
judged. A newer one (another device's rename, where it may write) is not
sent over; once its folder goes back, the pull takes it.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import outbox, revocation
from sezam.vault.pending_states import pending_states
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d14_sa_kept_copy_below_a_refused_folder import _member, _row, _serve, _value
from tests.test_r13_d14_sa_r2_waits_end_synced import _bob_writes_sub_in_the_account_folder, _rounds
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder


def _names(vault, folder: str, sub: str) -> list[str]:
    return [n["name"] for n in vault.list_nodes(parent_id=folder) if n["id"] == sub]


@pytest.mark.parametrize("renames", [1, 2, 3])
@pytest.mark.parametrize("edit", ["phone", "laptop"])
def test_a_lost_downgrade_and_an_unsent_rename_end_synced(server, tmp_path, monkeypatch, renames, edit):  # noqa: F811
    """Review 4's probe (test_r4_lost_downgrade2, unsent=True, with an
    edit): every device ends with Sub, the edit sent and nothing queued."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    assert laptop_client.push()["conflicts"] == []
    carol = _member(url, laptop_client, tmp_path, monkeypatch, "carol")
    carol_id, carol_client = carol.db.get_meta("user_id"), _client(carol, url)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, carol)
    carol_client.pull()
    sub = carol.create_node("Sub", parent_id=folder)
    carol_client.push()
    phone_client.pull()
    entry = phone.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    carol_client.pull()
    backup = copy.deepcopy(db._storage)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "read", confirm_fingerprint=lambda _fp: True)
    assert revocation.push_with_queued_revocations(laptop, laptop_client)["conflicts"] == []
    phone_client.pull()
    laptop.rename_node(sub, "LaptopName")  # not sent
    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))  # the operator restores the backup
    carol_client.pull()
    for i in range(renames):
        carol.rename_node(sub, f"Carol{i}")
        carol_client.push()
    assert _row(db, sub)["signature_user_id"] == carol_id
    for client in (phone_client, laptop_client):
        client.pull()
        client.full_resync(confirmed=True)
        client.push()
    editor = phone if edit == "phone" else laptop
    editor.update_entry(entry, fields=[{"key": "password", "value": edit, "sensitive": True}])

    for _ in range(3):
        _rounds(laptop_client, phone_client)
        carol_client.pull()
    for vault in (laptop, phone):
        assert [s.key for s in pending_states(vault) if s.key == "unpushed"] == []
        assert not outbox.has_write(vault.db, sub) and not outbox.has_write(vault.db, entry)
    assert _names(laptop, folder, sub) == _names(phone, folder, sub) == ["Sub"]
    assert _value(laptop, entry) == _value(phone, entry) == edit
    assert _row(db, sub)["signature_user_id"] != carol_id
    for vault in (laptop, phone, carol):
        vault.lock()


def test_a_newer_copy_only_below_a_refused_folder_is_not_sent_over(server, tmp_path, monkeypatch):  # noqa: F811
    """The phone removed Bob (Sub re-keyed), made Deep in Sub, and renamed
    it after the laptop took it. The server serves Bob's Sub from before
    the removal: the laptop's full resync refuses Sub on its own and the
    phone's rename of Deep only for Sub. Sub goes back from the laptop; its
    older Deep is not sent over the rename, which comes in on every
    device."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, _entry, bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=True))
    deep = phone.create_node("Deep", parent_id=sub)
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    phone.rename_node(deep, "Renamed")
    assert phone_client.push()["conflicts"] == []
    renamed = copy.deepcopy(_row(db, deep))
    _serve(db, {sub: bobs_sub})
    laptop_client.full_resync(confirmed=True)
    assert outbox.has_write(laptop.db, sub)
    assert not outbox.has_write(laptop.db, deep)

    assert _rounds(laptop_client, phone_client) == []
    assert _row(db, deep) == renamed
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _names(laptop, sub, deep) == _names(phone, sub, deep) == ["Renamed"]
    for vault in (laptop, phone, bob):
        vault.lock()
