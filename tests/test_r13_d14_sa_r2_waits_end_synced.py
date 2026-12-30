"""R13 d14-sa, review 2: what waits below a folder the server serves refused ends synced.

B1. A full resync left the laptop's own copy of an item waiting below a
folder it refused (Bob's copy of Sub from before his removal) while the
server held the phone's newer edit of it. An edit made on the laptop then
was rebased over that copy, which the core had never judged (refused only
for its folder), and silently replaced the phone's edit: by R18-H3
(rekey_trash.refused_server_copy) or by the entry the resync left with the
server's copy as its base. Now that copy is not superseded, the edit builds
on the laptop's own copy, and the pull names the conflict.

B3. The phone did the re-key, so the laptop held Sub only as the phone had
sent it; no device sent it again after the restore. The laptop's resync
now sends the folder the server went back on (resync_went_back).

What a change below such a folder needs goes back with it: a folder whose
refused copy is newer than every device's (signed by Bob after his
removal) is superseded from the device whose own copies wait below it, or
whose change below it conflicts.

B2 (review 2's surviving conditions): a copy refused on its own still makes
the own copy go back, whatever its version; the own copy the server holds
unchanged below a refused folder is not sent again.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import outbox, revocation
from tests.old_copies_served import _member, _row, _serve, _value
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d14_sa_kept_copy_below_a_refused_folder import _removed_members_folder_served
from tests.test_r13_x2_push_conflict_no_pull_explains import _signed_again
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder


def _rounds(laptop_client, phone_client, choose: str = "local") -> list[str]:
    """Push and pull on both devices; every named conflict resolved as the
    user chooses. The ids the pulls named."""
    named = []
    for _ in range(4):
        laptop_client.push()
        phone_client.push()
        for client in (laptop_client, phone_client):
            client.pull()
            for conflict in client.get_pull_conflicts():
                named.append(conflict["id"])
                client.resolve_conflict(conflict["id"], choose)
    return named


def _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, *, phone_removes: bool):
    """Bob (write on the account's team folder F) makes Sub; the laptop puts
    an item in it; one of the account's devices removes Bob (Sub re-keyed)."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    assert laptop_client.push()["conflicts"] == []
    bob = _member(url, laptop_client, tmp_path, monkeypatch, "bob")
    bob_id, bob_client = bob.db.get_meta("user_id"), _client(bob, url)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, bob)
    bob_client.pull()
    sub = bob.create_node("Sub", parent_id=folder)
    bob_client.push()
    laptop_client.pull()
    entry = laptop.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    before_the_removal = copy.deepcopy(_row(db, sub))
    phone_client.pull()
    remover, remover_client = (phone, phone_client) if phone_removes else (laptop, laptop_client)
    assert revocation.revoke_member(remover, remover_client, bob_id) >= 1
    assert remover_client.push()["conflicts"] == []
    laptop_client.pull()
    phone_client.pull()
    return db, laptop, phone, laptop_client, phone_client, bob, sub, entry, before_the_removal


def _bob_signs_sub_after_his_removal(db, bob, sub: str) -> None:
    """A lying server holds Sub as Bob signed it after his removal, one
    version above every device's copy."""
    _signed_again(db, sub, bob.keypair.to_nacl_signing_key(), version=_row(db, sub)["version"] + 1,
                  signature_user_id=bob.db.get_meta("user_id"))


def test_an_edit_while_the_kept_copy_waits_is_a_named_conflict(server, tmp_path, monkeypatch):  # noqa: F811
    """B1 (review 2's candidate). The laptop edits the item while its own
    copy waits below Bob's old Sub: the phone's newer edit is not replaced
    silently; the pull names the conflict and the user's choice holds."""
    db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob = _removed_members_folder_served(
        server, tmp_path, monkeypatch)
    phone_copy = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
    named = False
    for _ in range(4):
        laptop_client.push()
        assert named or (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == phone_copy
        laptop_client.pull()
        for conflict in laptop_client.get_pull_conflicts():
            named = named or conflict["id"] == entry
            laptop_client.resolve_conflict(conflict["id"], "local")  # the user keeps the laptop's edit
    assert named, "the phone's edit was replaced without a conflict naming it"
    assert not outbox.has_write(laptop.db, entry)
    assert _value(laptop, entry) == "laptop-edit"
    phone_client.pull()
    assert _value(phone, entry) == "laptop-edit"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_the_folder_the_server_went_back_on_goes_back_from_the_device_that_held_it(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """B3 (review 2's probe V2b). The phone removed Bob; the laptop edited
    the item after that, then the phone did. The server serves Bob's Sub
    from before the removal. The laptop's full resync sends the phone's Sub
    again (the laptop held it, newer): every device shows the phone's edit,
    and the server holds Sub on F's current key, not Bob's copy."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=True))
    laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    phone.update_entry(entry, fields=[{"key": "password", "value": "phone", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    _serve(db, {sub: bobs_sub})
    laptop_client.full_resync(confirmed=True)
    kept = laptop.db.fetchone("SELECT base_version FROM nodes WHERE id = ?", (sub,))
    assert kept is not None, "the laptop dropped Sub and nothing sends it again"
    assert kept["base_version"] == bobs_sub["version"]
    assert [c for c in laptop_client.push()["conflicts"] if c["id"] == sub] == []

    assert _rounds(laptop_client, phone_client) == []
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _row(db, sub)["version"] > bobs_sub["version"]
    assert not outbox.has_write(laptop.db, sub) and not outbox.has_write(laptop.db, entry)
    assert laptop.db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (sub,)) is not None
    assert _value(laptop, entry) == _value(phone, entry) == "phone"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_the_folder_above_copies_that_wait_goes_back_whatever_its_version(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """The phone removed Bob, the laptop and then the phone edited the item;
    the server holds Sub as Bob signed it after his removal, above every
    device's copy (no device holds it newer). The laptop's own copy of the
    item waits below it, so the laptop's Sub goes back over Bob's: the
    phone's edit comes in on the laptop."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, _bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=True))
    laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    _bob_signs_sub_after_his_removal(db, bob, sub)
    bobs_version = _row(db, sub)["version"]
    phone.update_entry(entry, fields=[{"key": "password", "value": "phone", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    laptop_client.full_resync(confirmed=True)
    # Queued above Bob's copy, as a change of it.
    assert outbox.has_write(laptop.db, sub)
    assert laptop.db.fetchone("SELECT version FROM nodes WHERE id = ?", (sub,))["version"] > bobs_version
    assert laptop.db.fetchone("SELECT base_version FROM nodes WHERE id = ?", (sub,))["base_version"] == bobs_version
    assert [c for c in laptop_client.push()["conflicts"] if c["id"] == sub] == []

    assert _rounds(laptop_client, phone_client) == []
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _row(db, sub)["version"] > bobs_version
    assert _value(laptop, entry) == _value(phone, entry) == "phone"
    for vault in (laptop, phone, bob):
        vault.lock()


@pytest.mark.parametrize("nested", [False, True])
def test_a_change_below_a_folder_refused_on_its_own_supersedes_it_and_names_the_conflict(
    server, tmp_path, monkeypatch, nested,  # noqa: F811
):
    """Delta pulls only. The server holds Sub as Bob signed it after his
    removal; the phone edits the item; the laptop's pull refuses Sub and holds
    the phone's edit back below it. The laptop edits the item too: its push
    sends its Sub over Bob's (R18-H3 on the folder that blocks the change),
    and the pull names the conflict instead of the edit replacing the
    phone's unseen. ``nested``: the item is in Deep, a folder in Sub, held
    back below it as well."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, _bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=False))
    if nested:
        deep = laptop.create_node("Deep", parent_id=sub)
        laptop.move_entry(entry, deep)
        assert laptop_client.push()["conflicts"] == []
        phone_client.pull()
    _bob_signs_sub_after_his_removal(db, bob, sub)
    bobs_version = _row(db, sub)["version"]
    if nested:
        phone.rename_node(deep, "Deeper")
    phone.update_entry(entry, fields=[{"key": "password", "value": "phone", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    phone_copy = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    laptop_client.pull()
    laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop", "sensitive": True}])

    laptop_client.push()
    assert (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == phone_copy
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _row(db, sub)["version"] == bobs_version + 1  # superseded once
    assert not outbox.has_write(laptop.db, sub)
    assert entry in _rounds(laptop_client, phone_client, "local")
    assert not outbox.has_write(laptop.db, entry)
    assert _value(laptop, entry) == _value(phone, entry) == "laptop"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_a_copy_refused_on_its_own_above_the_own_copy_still_makes_it_go_back(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """B2 (A1). The server holds the item as Bob signed it after his removal,
    one version above the laptop's own copy: refused on its own, not for its
    folder. The laptop's own copy goes back over it (R16-N8); it does not
    wait for a copy no pull ever lets in."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, _bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=False))
    own = _row(db, entry)["version"]
    _signed_again(db, entry, bob.keypair.to_nacl_signing_key(), version=own + 1,
                  signature_user_id=bob.db.get_meta("user_id"))
    laptop_client.full_resync(confirmed=True)
    assert outbox.has_write(laptop.db, entry)

    assert _rounds(laptop_client, phone_client) == []
    assert _row(db, entry)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _row(db, entry)["version"] > own + 1
    assert _value(laptop, entry) == _value(phone, entry) == "first"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_the_own_copy_the_server_holds_below_a_refused_folder_is_not_sent_again(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """B2 (A2, the same version). The server holds the laptop's own copy of
    the item, unchanged, below Bob's Sub from before his removal. The
    laptop's own Sub goes back (R16-N8); the item is not queued and not sent
    again, and no push meets a conflict over it."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=False))
    own = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    _serve(db, {sub: bobs_sub})
    laptop_client.full_resync(confirmed=True)
    assert not outbox.has_write(laptop.db, entry)

    for _ in range(3):
        assert [c for c in laptop_client.push()["conflicts"] if c["id"] == entry] == []
        laptop_client.pull()
    assert _rounds(laptop_client, phone_client) == []
    assert (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == own
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")
    assert _value(laptop, entry) == _value(phone, entry) == "first"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_a_newer_folder_copy_the_log_does_not_take_yet_is_not_sent_over(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """Only a folder the server went back on goes back. The phone removed Bob
    (F re-keyed) and renamed Sub; the server withholds that part of the team
    log from the laptop's full resync, so the laptop refuses the rename (a
    key its log does not name yet). The laptop's older copy is not sent over
    it: once the log comes, the rename comes in."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    assert laptop_client.push()["conflicts"] == []
    bob = _member(url, laptop_client, tmp_path, monkeypatch, "bob")
    revocation.grant_member(laptop, laptop_client, bob.db.get_meta("user_id"), folder, "write",
                            confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    sub = phone.create_node("Sub", parent_id=folder)
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    before = list(db._storage["team_log"])
    assert revocation.revoke_member(phone, phone_client, bob.db.get_meta("user_id")) >= 1
    assert phone_client.push()["conflicts"] == []
    phone.rename_node(sub, "Renamed")
    assert phone_client.push()["conflicts"] == []
    renamed = copy.deepcopy(_row(db, sub))
    whole = list(db._storage["team_log"])
    db._storage["team_log"] = before
    laptop_client.full_resync(confirmed=True)
    assert not outbox.has_write(laptop.db, sub)
    db._storage["team_log"] = whole

    for _ in range(3):
        assert laptop_client.push()["conflicts"] == []
        laptop_client.pull()
    assert _row(db, sub) == renamed
    assert [n["name"] for n in laptop.list_nodes(parent_id=folder) if n["id"] == sub] == ["Renamed"]
    for vault in (laptop, phone, bob):
        vault.lock()


def test_a_member_who_may_not_write_the_folder_does_not_send_it_again(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """Only where the log lets this account write. Carol reads F; the laptop
    removed Bob (Sub re-keyed) and Carol took that copy. The server serves
    Bob's Sub from before. Carol's full resync does not send her copy of
    Sub: the server would refuse it on every push."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=False))
    url, _ = server
    carol = _member(url, laptop_client, tmp_path, monkeypatch, "carol")
    carol_client = _client(carol, url)
    revocation.grant_member(laptop, laptop_client, carol.db.get_meta("user_id"), _folder(laptop), "read",
                            confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, carol)
    carol_client.pull()
    assert carol.db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (sub,)) is not None
    _serve(db, {sub: bobs_sub})
    carol_client.full_resync(confirmed=True)
    assert not outbox.has_write(carol.db, sub)
    assert carol_client.push()["conflicts"] == []
    assert not outbox.has_write(carol.db, sub)
    for vault in (laptop, phone, bob, carol):
        vault.lock()


def test_a_folder_with_unsent_work_here_is_not_sent_again(server, tmp_path, monkeypatch):  # noqa: F811
    """Rule (b). The phone removed Bob; the laptop renamed Sub and did not
    send it. The server serves Bob's Sub from before. The laptop's full
    resync does not send the rename (it is in the copy it saved)."""
    db, laptop, phone, laptop_client, phone_client, bob, sub, entry, bobs_sub = (
        _bob_writes_sub_in_the_account_folder(server, tmp_path, monkeypatch, phone_removes=True))
    laptop.rename_node(sub, "Unsent")
    _serve(db, {sub: bobs_sub})
    laptop_client.full_resync(confirmed=True)
    assert not outbox.has_write(laptop.db, sub)
    laptop_client.push()
    assert _row(db, sub) == bobs_sub
    for vault in (laptop, phone, bob):
        vault.lock()
