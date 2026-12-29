"""R13 d14-sa, review 1: what a full resync keeps of this device below a folder it refuses.

B1. A full resync refuses the server's copy of a folder on its own (here a
removed member's old copy of it, sealed with the key from before the
re-key) and every copy below it as 'below a refused folder', the item's too,
though the server's copy of the item is a legitimate newer write of the
account (the phone's). R16-N8 kept this device's own older confirmed copy of
the item and queued it on the server's copy (row version 2, base 3). Once
the good folder came back and a pull let the server's copy in, every push
was a conflict the pull took as explained, with nothing named to resolve
('sezam push' never sent it); pushed first, the older copy was rebased over
the phone's edit and replaced it (R18-H3). Now the kept copy waits, not
queued, for the server's copy (RESYNC_LEFT_UNSENT_META); an own newer copy
over an older server one still goes back (a rollback).

B2. What is below a folder the resync takes to seal again is judged again
with the folders that same pass applies, as the next pull walks them once
stored: not the local rows they replace (a folder above moved since here).
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.vault import outbox, revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401
from tests.test_unsent_under_rekeyed_folder_sm26 import _sealed_with


def _row(db, object_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == object_id)


def _serve(db, copies: dict) -> None:
    """The server holds these copies again (a reseed or a restore)."""
    for object_id, stale in copies.items():
        row = _row(db, object_id)
        row.clear()
        row.update(copy.deepcopy(stale))


def _value(vault, entry: str) -> str:
    return vault.read_entry(entry)["fields"][0]["value"]


def _member(url, inviter_client, tmp_path, monkeypatch, name: str):
    invitation = inviter_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    vault = _vault(tmp_path / name, name)
    cli._server_register_and_upload(
        url, vault, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
        genesis_hash=invitation.get("genesis_hash"),
    )
    inviter_client.approve_user(vault.db.get_meta("user_id"))
    return vault


def _removed_members_folder_served(server, tmp_path, monkeypatch, *, laptop_edits=False, phone_edits_on=False):
    """Bob makes Sub in the account's team folder F; the laptop puts an item
    in it and removes Bob (F, Sub and the item re-keyed); the phone edits the
    item. Then the server serves Bob's copy of Sub from before the re-key,
    and the laptop runs a full resync. ``laptop_edits``: the laptop edits
    the item instead, and the server serves the item's copy before that
    edit (on the current key) too. ``phone_edits_on``: the phone, which never
    saw the laptop's edit, edits the item on that server."""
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
    assert _row(db, sub)["signature_user_id"] == bob_id
    served = {sub: copy.deepcopy(_row(db, sub))}
    phone_client.pull()
    assert revocation.revoke_member(laptop, laptop_client, bob_id) >= 1
    assert laptop_client.push()["conflicts"] == []
    laptop_client.pull()
    phone_client.pull()
    editor, editor_client = (laptop, laptop_client) if laptop_edits else (phone, phone_client)
    if laptop_edits:
        served[entry] = copy.deepcopy(_row(db, entry))
    editor.update_entry(entry, fields=[{"key": "password", "value": "edit", "sensitive": True}])
    assert editor_client.push()["conflicts"] == []
    good_sub = copy.deepcopy(_row(db, sub))
    _serve(db, served)
    if phone_edits_on:
        phone.update_entry(entry, fields=[{"key": "password", "value": "phone", "sensitive": True}])
        phone_client.push()
        assert _row(db, entry)["version"] == served[entry]["version"] + 1
    laptop_client.full_resync(confirmed=True)
    return db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob


def test_the_kept_copy_below_a_refused_folder_waits_for_the_servers_copy(server, tmp_path, monkeypatch):  # noqa: F811
    """Pull first: the good folder comes back (the phone renames it), and the
    server's copy of the item replaces the kept one; nothing is queued for
    good."""
    db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob = _removed_members_folder_served(
        server, tmp_path, monkeypatch)
    server_copy = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    assert server_copy[0] == 3
    assert not outbox.has_write(laptop.db, entry)  # not queued on the phone's copy

    _serve(db, {sub: good_sub})
    phone.rename_node(sub, "Sub2")
    assert phone_client.push()["conflicts"] == []
    for _ in range(3):
        laptop_client.pull()
        for conflict in laptop_client.get_pull_conflicts():
            laptop_client.resolve_conflict(conflict["id"], "server")
        assert [c for c in laptop_client.push()["conflicts"] if c["id"] == entry] == []
    assert not outbox.has_write(laptop.db, entry)
    assert _value(laptop, entry) == "edit"
    assert (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == server_copy
    phone_client.pull()
    assert _value(phone, entry) == "edit"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_the_kept_copy_below_a_refused_folder_does_not_replace_the_other_devices_edit(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """Push first: the laptop's push sends its own copy of the folder (Bob's
    is refused on its own: R16-N8 still sends it back), not its older copy of
    the item over the phone's edit."""
    db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob = _removed_members_folder_served(
        server, tmp_path, monkeypatch)
    server_copy = (_row(db, entry)["version"], _row(db, entry)["payload_hash"])
    for _ in range(3):
        assert [c for c in laptop_client.push()["conflicts"] if c["id"] == entry] == []
        laptop_client.pull()
    assert (_row(db, entry)["version"], _row(db, entry)["payload_hash"]) == server_copy
    assert _row(db, sub)["signature_user_id"] == laptop.db.get_meta("user_id")  # the folder went back
    assert not outbox.has_write(laptop.db, entry)
    assert _value(laptop, entry) == "edit"
    phone_client.pull()
    assert _value(phone, entry) == "edit"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_an_own_newer_copy_over_an_older_one_below_a_refused_folder_still_goes_back(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    """What the rule leaves to R16-N8: the laptop edited the item after the
    re-key; the server serves the copy before that edit (on the current key)
    below Bob's old folder. The laptop's own newer copy goes back; it is not
    replaced by the older one once the folder is taken."""
    db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob = _removed_members_folder_served(
        server, tmp_path, monkeypatch, laptop_edits=True)
    older = _row(db, entry)["version"]
    assert outbox.has_write(laptop.db, entry)
    for _ in range(3):
        assert laptop_client.push()["conflicts"] == []
        laptop_client.pull()
    assert not outbox.has_write(laptop.db, entry)
    assert _row(db, entry)["version"] > older
    assert _value(laptop, entry) == "edit"
    phone_client.pull()
    assert _value(phone, entry) == "edit"
    for vault in (laptop, phone, bob):
        vault.lock()


def test_two_copies_of_one_number_below_a_refused_folder_are_a_question(server, tmp_path, monkeypatch):  # noqa: F811
    """Package 3.2: the server went back behind the laptop's edit, and the
    phone's edit took its number. Once the folder is let in, the pull named a
    second version and kept the laptop's: neither edit ever reached the other
    device. It asks, and nothing is replaced before that."""
    db, laptop, phone, laptop_client, phone_client, entry, sub, good_sub, bob = _removed_members_folder_served(
        server, tmp_path, monkeypatch, laptop_edits=True, phone_edits_on=True)
    for _ in range(2):
        laptop_client.push()
        laptop_client.pull()
    assert [c["id"] for c in laptop_client.get_pull_conflicts()] == [entry]
    assert _value(laptop, entry) == "edit" and outbox.has_write(laptop.db, entry)
    laptop_client.resolve_conflict(entry, "local")
    assert laptop_client.push()["conflicts"] == []
    phone_client.pull()
    assert _value(phone, entry) == _value(laptop, entry) == "edit"
    assert not outbox.has_write(laptop.db, entry)
    for vault in (laptop, phone, bob):
        vault.lock()


def test_below_a_folder_taken_the_folders_the_same_pass_applies_decide(
    team, server, tmp_path, monkeypatch,  # noqa: F811
):
    """B2. Bob (write on team folder F) made P in F, Sub in P, and an item in
    Sub; the admin removed Carol (F re-keyed) and Bob edited the item. The
    admin then moved P out of F into its own folder G. A restore serves P from
    before the move (in F), Sub from before the re-key, and Bob's edit. The
    full resync takes Sub to seal again; Bob's edit is judged in F, where the
    restored P is (as the next pull would), not below G, where the admin's
    local P was: there only an admin writes."""
    url, _ = server
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    carol = _member(url, admin_client, tmp_path, monkeypatch, "carol")
    folder, other = admin.create_node("F"), admin.create_node("G")
    assert admin_client.push()["conflicts"] == []
    bob_id = bob.db.get_meta("user_id")
    revocation.grant_member(admin, admin_client, bob_id, folder, "write")
    revocation.grant_member(admin, admin_client, carol.db.get_meta("user_id"), folder, "read",
                            confirm_fingerprint=lambda _fp: True)
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    mid = bob.create_node("P", parent_id=folder)
    sub = bob.create_node("Sub", parent_id=mid)
    item = bob.create_entry(sub, "bobs", [{"key": "password", "value": "bob"}])
    assert [c for c in bob_client.push()["conflicts"] if c["error"] != "admin only"] == []
    admin_client.pull()
    before_the_rekey = copy.deepcopy(_row(db, sub))
    old_key = _sealed_with(db, sub)
    assert revocation.revoke_member(admin, admin_client, carol.db.get_meta("user_id")) == 1
    assert admin_client.push()["conflicts"] == []
    assert _sealed_with(db, sub) != old_key
    bob_client.pull()
    bob.update_entry(item, fields=[{"key": "password", "value": "bob-edit"}])
    assert [c for c in bob_client.push()["conflicts"] if c["error"] != "admin only"] == []
    admin_client.pull()
    restored = {mid: copy.deepcopy(_row(db, mid)), item: copy.deepcopy(_row(db, item)), sub: before_the_rekey}
    assert restored[item]["signature_user_id"] == bob_id
    admin.move_node(mid, other)
    assert admin_client.push()["conflicts"] == []
    admin_client.pull()
    assert admin.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (mid,))["parent_id"] == other

    _serve(db, restored)
    admin_client.full_resync(confirmed=True)
    # Bob's edit, the server's copy, applied; not refused and the admin's own
    # older copy queued on it.
    assert not outbox.has_write(admin.db, item)
    assert admin.db.fetchone("SELECT version FROM entries WHERE id = ?", (item,))["version"] == restored[item]["version"]
    assert admin.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (mid,))["parent_id"] == folder
    assert _value(admin, item) == "bob-edit"
    for _ in range(2):
        assert [c for c in admin_client.push()["conflicts"] if c["error"] != "admin only"] == []
        admin_client.pull()
    assert not outbox.has_write(admin.db, item)
    assert _row(db, item)["signature_user_id"] == bob_id
    assert _sealed_with(db, sub) != old_key  # Sub sealed again on F's current key
    bob_client.pull()
    assert _value(bob, item) == "bob-edit"
    carol.lock()
