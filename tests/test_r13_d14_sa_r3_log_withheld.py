"""R13 d14-sa, review 3: a folder copy the log does not take yet is not sent over.

B1. The phone removed Bob (F and Sub re-keyed), renamed Sub and edited the
laptop's item in it; the server withheld that part of the team log from
the laptop. The laptop refused the rename (a key its log does not name
yet, stored to apply once the log names it) and held the item back below
it. Both ways out of the wait sent the laptop's own older Sub over the
rename: the full resync's ('the folder above own copies that wait goes back
whatever its version') and the push's (rekey_trash.supersede_refused_folder
_above). Once the log came, the rename was gone on every device and the
server, with no conflict named; in the delta mode the phone's edit too. A
withheld grant of write (Carol, a member) was the same. Now only a copy no
longer log takes is superseded (rekey_trash.refused_for_good): the others
wait for the log, and the change below them is a conflict the pull names.

B2 (review 3's surviving conditions). A device that holds no team log (one
account) sends again a folder the server went back on. Outside every team
folder an account that is not the log's admin (its role handed over) does
not: the server would refuse it on every push.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import outbox, revocation
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d14_sa_kept_copy_below_a_refused_folder import _member, _row, _serve, _value
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob


def _set(vault, entry: str, value: str) -> None:
    vault.update_entry(entry, fields=[{"key": "password", "value": value, "sensitive": True}])


def _name(vault, folder: str, sub: str) -> list[str]:
    return [n["name"] for n in vault.list_nodes(parent_id=folder) if n["id"] == sub]


def _withheld_then_served(db, laptop_client, clients: list, before: list, whole: list) -> list[str]:
    """Three rounds of the laptop with the log tail withheld, then four of
    every device with the whole log; each named conflict resolved as the
    user keeps the local copy. The ids the pulls named."""
    db._storage["team_log"] = before
    for _ in range(3):
        laptop_client.push()
        laptop_client.pull()
    db._storage["team_log"] = whole
    named = []
    for _ in range(4):
        for client in clients:
            client.push()
        for client in clients:
            client.pull()
            for conflict in client.get_pull_conflicts():
                named.append(conflict["id"])
                client.resolve_conflict(conflict["id"], "local")
    return named


@pytest.mark.parametrize("mode", ["full_resync", "delta_edit"])
def test_a_folder_on_a_key_the_withheld_log_names_is_not_sent_over(
    server, tmp_path, monkeypatch, mode,  # noqa: F811
):
    """Review 3's probe. The phone removes Bob, renames Sub and edits the
    laptop's item in it; the server withholds that log tail from the
    laptop, which runs a full resync (``full_resync``) or pulls and edits
    the item (``delta_edit``). Once the log comes, the rename is on every
    device and the server; the item is the phone's, or (the laptop edited
    it too) a conflict the pull names and the user's choice."""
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
    entry = laptop.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    before = list(db._storage["team_log"])
    assert revocation.revoke_member(phone, phone_client, bob.db.get_meta("user_id")) >= 1
    assert phone_client.push()["conflicts"] == []
    phone.rename_node(sub, "Renamed")
    _set(phone, entry, "phone")
    assert phone_client.push()["conflicts"] == []
    renamed = copy.deepcopy(_row(db, sub))
    whole = list(db._storage["team_log"])
    db._storage["team_log"] = before
    if mode == "full_resync":
        laptop_client.full_resync(confirmed=True)
        assert not outbox.has_write(laptop.db, sub)
    else:
        laptop_client.pull()
        _set(laptop, entry, "laptop")
    laptop_client.push()
    assert _row(db, sub) == renamed, "the laptop sent its Sub over the phone's rename"

    named = _withheld_then_served(db, laptop_client, [laptop_client, phone_client], before, whole)
    assert _name(laptop, folder, sub) == _name(phone, folder, sub) == ["Renamed"]
    assert not outbox.has_write(laptop.db, sub) and not outbox.has_write(laptop.db, entry)
    if mode == "full_resync":
        assert named == []
        assert _value(laptop, entry) == _value(phone, entry) == "phone"
    else:
        assert entry in named
        assert _value(laptop, entry) == _value(phone, entry) == "laptop"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_an_item_a_re_key_missed_is_not_sealed_for_the_root_it_hung_in(server, tmp_path, monkeypatch):  # noqa: F811
    """The laptop's item landed in Sub just before the phone's re-key, which
    did not hold it (R16-N21): no newer copy of it holds the laptop back. The
    laptop's full resync while the log is withheld refuses Sub (a key its log
    does not name) and hangs the item in the root. Once the log comes the item
    is sealed for F's readers in Sub, not for the root: nobody moved it."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    assert laptop_client.push()["conflicts"] == []
    bob, carol = (_member(url, laptop_client, tmp_path, monkeypatch, name) for name in ("bob", "carol"))
    for member in (bob, carol):
        revocation.grant_member(laptop, laptop_client, member.db.get_meta("user_id"), folder, "write",
                                confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, carol)
    phone_client.pull()
    sub = phone.create_node("Sub", parent_id=folder)
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    entry = laptop.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    _client(carol, url).pull()
    phone_client.pull()
    missed, before = copy.deepcopy(_row(db, entry)), list(db._storage["team_log"])
    assert revocation.revoke_member(phone, phone_client, bob.db.get_meta("user_id")) >= 1
    assert phone_client.push()["conflicts"] == []
    whole = list(db._storage["team_log"])
    _serve(db, {entry: missed})
    db._storage["team_log"] = before
    laptop_client.full_resync(confirmed=True)

    _withheld_then_served(db, laptop_client, [laptop_client], before, whole)
    assert _row(db, entry)["parent_ref"] == sub
    carol_client = _client(carol, url)
    carol_client.pull()
    assert _value(laptop, entry) == _value(carol, entry) == "first"
    for vault in (laptop, phone, bob, carol):
        vault.lock()


@pytest.mark.parametrize("mode", ["full_resync", "delta_edit"])
def test_a_folder_written_by_a_grant_the_log_withholds_is_not_sent_over(
    server, tmp_path, monkeypatch, mode,  # noqa: F811
):
    """A withheld grant. Carol made Sub in F; the phone took her write on F
    (its re-key) and the laptop edited the item in Sub after that. The phone
    gives Carol write again, she renames Sub and the phone edits the item;
    the server withholds that grant from the laptop (its log: Carol reads
    F). Carol is a member the log has not removed: her rename waits for the
    log, it is not superseded."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    folder = _folder(laptop)
    assert laptop_client.push()["conflicts"] == []
    carol = _member(url, laptop_client, tmp_path, monkeypatch, "carol")
    carol_id = carol.db.get_meta("user_id")
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, carol)
    carol_client = _client(carol, url)
    carol_client.pull()
    sub = carol.create_node("Sub", parent_id=folder)
    carol_client.push()
    laptop_client.pull()
    entry = laptop.create_entry(sub, "db", [{"key": "password", "value": "first", "sensitive": True}])
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    revocation.grant_member(phone, phone_client, carol_id, folder, "read", confirm_fingerprint=lambda _fp: True)
    assert revocation.push_with_queued_revocations(phone, phone_client)["conflicts"] == []
    laptop_client.pull()
    _set(laptop, entry, "laptop1")
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    carol_client.pull()
    before = list(db._storage["team_log"])
    revocation.grant_member(phone, phone_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    assert phone_client.push()["conflicts"] == []
    carol_client.pull()
    carol.rename_node(sub, "CarolsName")
    carol_client.push()
    assert _row(db, sub)["signature_user_id"] == carol_id
    phone_client.pull()
    _set(phone, entry, "phone")
    assert phone_client.push()["conflicts"] == []
    carols = copy.deepcopy(_row(db, sub))
    whole = list(db._storage["team_log"])
    db._storage["team_log"] = before
    if mode == "full_resync":
        laptop_client.full_resync(confirmed=True)
        assert not outbox.has_write(laptop.db, sub)
    else:
        laptop_client.pull()
        _set(laptop, entry, "laptop")
    laptop_client.push()
    assert _row(db, sub) == carols, "the laptop sent its Sub over Carol's rename"

    clients = [laptop_client, phone_client, carol_client]
    named = _withheld_then_served(db, laptop_client, clients, before, whole)
    assert _name(laptop, folder, sub) == _name(phone, folder, sub) == _name(carol, folder, sub) == ["CarolsName"]
    expected = "phone" if mode == "full_resync" else "laptop"
    assert (entry in named) == (mode == "delta_edit")
    assert _value(laptop, entry) == _value(phone, entry) == _value(carol, entry) == expected
    for vault in (laptop, phone, carol):
        vault.lock()


def _crossed_folders(laptop, laptop_client, phone, phone_client, db) -> tuple[str, str, str, dict]:
    """R, A in R, B in A; the phone moves B into R and A into B. The server's
    copy of B from before both moves closes a cycle with A's: B in A, A in B."""
    root = laptop.create_node("R")
    a = laptop.create_node("A", parent_id=root)
    b = laptop.create_node("B", parent_id=a)
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    old_b = copy.deepcopy(_row(db, b))
    phone.move_node(b, root)
    assert phone_client.push()["conflicts"] == []
    phone.move_node(a, b)
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    return root, a, b, old_b


def _tree(vault) -> list[tuple]:
    return sorted((r["id"], r["parent_id"], r["version"]) for r in vault.db.fetchall(
        "SELECT id, parent_id, version FROM nodes WHERE is_deleted = 0"))


def test_a_device_with_no_team_log_sends_again_a_folder_the_server_went_back_on(server, tmp_path):  # noqa: F811
    """B2 (R1). One account, no team log. The server serves B from before the
    phone's moves, which closes a cycle (refused on its own). The laptop held
    B newer, as the phone sent it: it goes back up, and the laptop does not
    lose A and B (the phone's delta pulls never meet the old B again)."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    _root, a, b, old_b = _crossed_folders(laptop, laptop_client, phone, phone_client, db)
    assert laptop_client.team_state() is None
    _serve(db, {b: old_b})
    laptop_client.full_resync(confirmed=True)
    assert outbox.has_write(laptop.db, b)
    assert laptop_client.push()["conflicts"] == []
    assert _row(db, b)["version"] > old_b["version"]
    phone_client.pull()
    laptop_client.pull()
    assert {a, b} <= {row[0] for row in _tree(laptop)}
    assert _tree(laptop) == _tree(phone)
    for vault in (laptop, phone):
        vault.lock()


def test_outside_every_team_folder_a_member_does_not_send_a_folder_again(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """B2 (R2). The laptop's account handed the admin role to Bob; it holds
    the organisation's folders R, A and B (in no team folder) from before.
    The server serves B from before the phone's moves (a cycle). Only an
    admin writes there now: the laptop does not send B again, and no push
    of it meets a refusal."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    _root, _a, b, old_b = _crossed_folders(laptop, laptop_client, phone, phone_client, db)
    bob = _member(url, laptop_client, tmp_path, monkeypatch, "bob")
    _found_with_bob(laptop_client, bob)
    assert laptop_client.push()["conflicts"] == []
    _confirm_founder(laptop, bob)
    hand_over_admin(laptop, laptop_client, bob.db.get_meta("user_id"), lambda _fp: True)
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    _serve(db, {b: old_b})
    laptop_client.full_resync(confirmed=True)
    assert not outbox.has_write(laptop.db, b)
    for _ in range(2):
        assert [c for c in laptop_client.push()["conflicts"] if c["id"] == b] == []
        laptop_client.pull()
    assert _row(db, b) == old_b
    for vault in (laptop, phone, bob):
        vault.lock()
