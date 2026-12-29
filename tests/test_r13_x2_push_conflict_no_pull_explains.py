"""R13, seed 120504 x2: a copy behind the cursor is asked for again (the list from 0).

x2 ('sync did not settle in 6 rounds', known open since R12): device B was
behind a re-key's copy of an entry (version 3 on the server). The server
served B that version signed again by a key the team log retired, below another
folder, at a new commit number; B held it back (held_for_retired_key) and its
cursor moved to that number. The server then held the true copy again, under
its old commit number: behind B's cursor, so no pull brought it. The copy B
held back was never the server's again and nobody vouches for it; B's own
change of the entry (the same re-key's seal, made on version 2) was a version
conflict on every push. Nothing named a way out of either.

A device's pull now asks the server's list from 0 by itself (vault/sync_reask.py)
for a copy held back for a retired key that the next delta does not bring, and
for a push conflict the next delta does not explain. The first two tests put
the server's copy behind a device's cursor as x2 did (a copy a retired key
signed again, held back); the next two the plainest way (the server leaves it
out of a pull) and follow that device's own edit of the entry.

The tests after them are the honest places that list from 0 is asked in
(review of the first version of this fix): nothing was committed since the
device's last pull, so the list ends at its checkpoint's own commit, and the
device holds work it has not sent. That work, not the server, is what moved
the device's state since the checkpoint: no rollback warning, no full resync
named, a key change stays allowed, and the list is asked once. The last test
pins what stays refused: a delta that brings objects and does not move the
cursor.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli
from sezam.vault import outbox, pending_states
from sezam.vault.sync_client import SyncClient
from sezam.vault.revocation import grant_member
from sezam.vault.sync_common import SERVER_ROLLBACK_META
from tests.test_archived_key_bound_v4 import _bob_desktop, _forge_envelope, _held_back, _rotated_team
from tests.test_grant_folder_access import team  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401

FIELD = [{"key": "password", "value": "s3cret", "sensitive": True}]


def _signed_again(db, object_id: str, signer, **changed) -> dict:
    """A lying server holding a retired key: its copy of the object signed
    again by that key with other signed fields, at a new commit number.
    Returns the true row."""
    row = next(o for o in db._storage["vault_objects"] if o["id"] == object_id)
    true = copy.deepcopy(row)
    counter = db._storage["commit_counter"][0]
    commit_seq = counter["next_seq"]
    counter["next_seq"] += 1
    forged = {**row, **changed}
    canonical = SyncClient._build_signature_payload(
        id=object_id, object_type=row["object_type"], parent_ref=forged.get("parent_ref"),
        target_user_id=forged.get("target_user_id"), is_deleted=forged["is_deleted"],
        version=forged["version"], payload_hash=forged["payload_hash"],
    )
    row.update(changed, commit_seq=commit_seq, client_signature=signer.sign(canonical).signature)
    return true


def _put_back(db, true: dict) -> None:
    row = next(o for o in db._storage["vault_objects"] if o["id"] == true["id"])
    row.clear()
    row.update(copy.deepcopy(true))


def _member_behind_a_held_back_copy(team, monkeypatch, tmp_path):  # noqa: F811
    """The admin rotated its identity and edited an entry the member holds;
    the server served the member that version signed again by the retired key
    (as deleted) once, and holds the true copy again."""
    url, db, admin_id, bob_id, _dek, old_signer, _sk = _rotated_team(team, monkeypatch)
    admin, ops = team[2], team[5]["Ops"]
    desk = SyncClient(admin.db, url, admin.keypair, admin_id)
    desk.set_dek_manager(admin.dek_mgr)
    bob, client = _bob_desktop(tmp_path, url)
    client.pull()
    [vpn] = [e["id"] for e in bob.list_entries(ops)]
    admin.update_entry(vpn, name="vpn (new)")
    assert vpn in {a["id"] for a in desk.push()["accepted"]}

    true = _signed_again(db, vpn, old_signer, is_deleted=1)
    result = client.pull()
    assert result.get("held_for_retired_key") == 1, result
    assert list(bob.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)) == [vpn]
    assert bob.read_entry(vpn)["name"] == "vpn"  # not taken, and behind the admin's edit
    _put_back(db, true)
    return admin, desk, bob, client, ops, vpn


def _nothing_held(bob) -> bool:
    return not bob.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META) and (
        "held_for_retired_key" not in {s.key for s in pending_states.pending_states(bob)})


def test_a_held_back_copy_the_server_no_longer_serves_gives_way_to_the_one_it_serves(
        team, monkeypatch, tmp_path):  # noqa: F811
    admin, desk, bob, client, ops, vpn = _member_behind_a_held_back_copy(team, monkeypatch, tmp_path)
    try:
        admin.create_entry(ops, "printer", FIELD)
        desk.push()  # the server moves on

        result = client.pull()
        assert not result.get("rollback_warning"), result
        assert _nothing_held(bob), "the copy held back is not the server's and waits for good"
        assert bob.read_entry(vpn)["name"] == "vpn (new)", "the admin's edit never reaches this device"
        assert {e["name"] for e in bob.list_entries(ops)} == {"vpn (new)", "printer"}
    finally:
        bob.lock()


def test_a_held_back_copy_at_a_commit_the_server_took_back_names_the_full_resync(
        team, monkeypatch, tmp_path):  # noqa: F811
    admin, desk, bob, client, ops, vpn = _member_behind_a_held_back_copy(team, monkeypatch, tmp_path)
    try:
        # Nothing was committed since: the list from 0 ends below this
        # device's checkpoint (the commit of the copy it held back is gone).
        # Refused as from a server that went back, on every pull, with the
        # way out; the full resync takes the server's copy and ends the hold.
        for _ in range(2):
            result = client.pull()
            assert "Sync rollback detected" in (result.get("rollback_warning") or ""), (
                "the copy held back is not the server's and nothing says so", result)
            assert "sezam pull --full-resync" in result["rollback_warning"]
            assert bob.read_entry(vpn)["name"] == "vpn"
        client.full_resync(confirmed=True)
        assert _nothing_held(bob)
        assert bob.read_entry(vpn)["name"] == "vpn (new)"
        assert not client.pull().get("rollback_warning")
    finally:
        bob.lock()


def _leave_out_once(client, object_id: str) -> None:
    """A lying server: the next pull reply lacks ``object_id``; its cursor
    (max_commit_seq) is the honest one, past the copy left out."""
    real = client._request

    def request(method, path, *args, **kwargs):
        reply = real(method, path, *args, **kwargs)
        if method == "GET" and path.startswith("/api/sync?") and isinstance(reply, dict):
            client._request = real
            reply = {**reply, "objects": [o for o in reply["objects"] if o.get("id") != object_id]}
        return reply

    client._request = request


def _two_devices(url, tmp_path):
    """Two devices of one account; the second is behind the first one's edit
    of an entry, which the server left out of its pull, and edits it too: a
    version conflict on its push."""
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Work")
    entry = laptop.create_entry(folder, "wifi", FIELD)
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    desk.push()
    other = _vault(tmp_path / "other", "admin")
    cli._server_connect_flow(url, other, PASSWORD)
    phone = _client(other, url)
    phone.pull()

    laptop.update_entry(entry, name="wifi (laptop)")
    desk.push()
    _leave_out_once(phone, entry)
    phone.pull()
    assert other.read_entry(entry)["name"] == "wifi"  # behind, and the cursor is past it

    other.update_entry(entry, name="wifi (other)")
    # Without the pull that ends a push: it asks for the copy itself.
    assert [c["id"] for c in phone._push()["conflicts"]] == [entry]
    return laptop, desk, other, phone, folder, entry


def test_a_push_conflict_with_a_copy_behind_the_cursor_becomes_a_conflict_to_settle(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, desk, other, phone, folder, entry = _two_devices(url, tmp_path)
    laptop.create_entry(folder, "printer", FIELD)
    desk.push()  # the server moves on

    result = phone.pull()
    assert not result.get("rollback_warning"), result
    # The server's copy is named now; neither copy was dropped.
    assert [c["id"] for c in phone.get_pull_conflicts()] == [entry], (
        "the edit is refused on every push and no pull names the server's copy")
    assert outbox.has_write(other.db, entry) and other.read_entry(entry)["name"] == "wifi (other)"
    phone.resolve_conflict(entry, "local")
    pushed = phone.push()
    assert entry in {a["id"] for a in pushed["accepted"]} and not pushed["conflicts"], pushed
    assert "unpushed" not in {s.key for s in pending_states.pending_states(other)}
    desk.pull()
    assert laptop.read_entry(entry)["name"] == "wifi (other)"
    # Asked once: the next pull is a delta again.
    asked = []
    real = phone._request
    phone._request = lambda m, path, *a, **k: (asked.append(path), real(m, path, *a, **k))[1]
    phone.pull()
    pulls = [p for p in asked if p.startswith("/api/sync?")]
    assert pulls and not [p for p in pulls if p.startswith("/api/sync?since_commit_seq=0")], asked
    for vault in (laptop, other):
        vault.lock()


def test_a_server_that_leaves_the_copy_out_of_its_list_too_is_asked_once(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, desk, other, phone, folder, entry = _two_devices(url, tmp_path)
    asked = []
    real = phone._request

    def without_the_entry(method, path, *args, **kwargs):
        reply = real(method, path, *args, **kwargs)
        if method == "GET" and path.startswith("/api/sync?"):
            asked.append(path.split("&")[0])
            reply = {**reply, "objects": [o for o in reply["objects"] if o.get("id") != entry]}
        return reply

    phone._request = without_the_entry
    for _ in range(3):
        result = phone.pull()
        assert not result.get("rollback_warning"), result
        # Withheld: nothing is deleted (R12-N1) and the edit stays queued.
        assert other.read_entry(entry)["name"] == "wifi (other)" and outbox.has_write(other.db, entry)
        assert [c["id"] for c in phone.push()["conflicts"]] == [entry]
    # One list from 0 for the copy the conflict names, not one on every pull.
    assert asked.count("/api/sync?since_commit_seq=0") == 1, asked
    for vault in (laptop, other):
        vault.lock()


def _lists_asked(client) -> list:
    """Every pull request of the client from now on, by its ``since``."""
    asked = []
    real = client._request

    def request(method, path, *args, **kwargs):
        if method == "GET" and path.startswith("/api/sync?"):
            asked.append(path.split("&")[0])
        return real(method, path, *args, **kwargs)

    client._request = request
    return asked


FROM_ZERO = "/api/sync?since_commit_seq=0"


@pytest.mark.parametrize("held", ["a new envelope", "a version of an entry"])
def test_a_copy_the_server_keeps_serving_and_unsent_work_are_no_rollback(
        team, monkeypatch, tmp_path, held):  # noqa: F811
    """#513's state, an honest one: the server keeps serving what the retired
    key signed (a device of that account behind its key change wrote it). The
    member has an entry it has not sent."""
    url, db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk = _rotated_team(team, monkeypatch)
    admin, ops = team[2], team[5]["Ops"]
    bob, client = _bob_desktop(tmp_path, url)
    try:
        if held == "a new envelope":
            held_id = _forge_envelope(db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk)
            _held_back(bob, client.pull(), held_id)
        else:
            desk = SyncClient(admin.db, url, admin.keypair, admin_id)
            desk.set_dek_manager(admin.dek_mgr)
            client.pull()
            [held_id] = [e["id"] for e in bob.list_entries(ops)]
            admin.update_entry(held_id, name="vpn (new)")
            desk.push()
            _signed_again(db, held_id, old_signer, is_deleted=1)
            assert client.pull().get("held_for_retired_key") == 1
        root = bob.db.fetchone("SELECT id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0")["id"]
        mine = bob.create_entry(root, "mine", FIELD)

        asked = _lists_asked(client)
        for _ in range(3):
            result = client.pull()
            assert not result.get("rollback_warning"), (
                "this device's own unsent entry read as a server that changed history", result)
            assert result.get("held_for_retired_key") == 1, result
        # A password or identity change pulls first and stops at a rollback.
        client.prepare_key_change()
        assert bob.db.get_meta(SERVER_ROLLBACK_META) is None
        # Asked once for the copy held back; it waits on, with its way out.
        assert asked.count(FROM_ZERO) == 1, asked
        assert list(bob.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)) == [held_id]
        assert "held_for_retired_key" in {s.key for s in pending_states.pending_states(bob)}
        # The unsent entry is where it was, and goes out.
        assert bob.read_entry(mine)["name"] == "mine" and outbox.has_write(bob.db, mine)
        assert mine in {a["id"] for a in client.push()["accepted"]}
        assert not client.pull().get("rollback_warning")
    finally:
        bob.lock()


def _member_with_a_conflict_at_rest(team, tmp_path):  # noqa: F811
    """A member's push of its own entry is a version conflict with the admin's
    edit, which the server left out of the member's pull, and commits nothing
    (a member's audit record is refused): the member's checkpoint is the
    server's newest commit, and its edit was made after it."""
    url, db, admin, desk, bob_id, folders = team
    ops = folders["Ops"]
    desk.approve_user(bob_id)
    grant_member(admin, desk, bob_id, ops, "write", confirm_fingerprint=lambda _fingerprint: True)
    bob, client = _bob_desktop(tmp_path, url)
    client.pull()
    door = bob.create_entry(ops, "door", FIELD)
    assert door in {a["id"] for a in client.push()["accepted"]}
    client.pull()
    desk.pull()
    admin.update_entry(door, name="door (admin)")
    assert door in {a["id"] for a in desk.push()["accepted"]}
    _leave_out_once(client, door)
    client.pull()
    assert bob.read_entry(door)["name"] == "door"  # behind, and the cursor is past it

    bob.update_entry(door, name="door (bob)")
    head = db._storage["commit_counter"][0]["next_seq"]
    pushed = client._push()  # without the pull that ends a push: it asks for the copy itself
    assert not pushed["accepted"] and door in {c["id"] for c in pushed["conflicts"]}, pushed
    assert db._storage["commit_counter"][0]["next_seq"] == head  # nothing committed
    return admin, desk, bob, client, ops, door


def _replies(client, changed) -> None:
    """A lying server: ``changed(reply)`` is what the client gets for a pull."""
    real = client._request

    def request(method, path, *args, **kwargs):
        reply = real(method, path, *args, **kwargs)
        if method == "GET" and path.startswith("/api/sync?") and isinstance(reply, dict):
            reply = changed(reply)
        return reply

    client._request = request


@pytest.mark.parametrize("the_list", ["serves the copy", "leaves the copy out too"])
def test_a_push_conflict_with_nothing_committed_since_is_no_rollback(
        team, tmp_path, the_list):  # noqa: F811
    """The conflict's trigger at rest: the list from 0 ends at the member's
    checkpoint, and the member's edit was made after it."""
    admin, desk, bob, client, _ops, door = _member_with_a_conflict_at_rest(team, tmp_path)
    try:
        asked = _lists_asked(client)
        if the_list == "leaves the copy out too":
            _replies(client, lambda reply: {
                **reply, "objects": [o for o in reply["objects"] if o.get("id") != door]})
        for _ in range(3):
            result = client.pull()
            assert not result.get("rollback_warning"), (
                "this device's own unsent edit read as a server that changed history", result)
            # Neither copy is dropped: the edit stays queued.
            assert bob.read_entry(door)["name"] == "door (bob)" and outbox.has_write(bob.db, door)
        client.prepare_key_change()
        assert bob.db.get_meta(SERVER_ROLLBACK_META) is None
        assert asked.count(FROM_ZERO) == 1, asked
        named = [c["id"] for c in client.get_pull_conflicts()]
        if the_list == "serves the copy":
            # The admin's copy is named now, to settle.
            assert named == [door]
            client.resolve_conflict(door, "local")
            assert door in {a["id"] for a in client.push()["accepted"]}
            desk.pull()
            assert admin.read_entry(door)["name"] == "door (bob)"
        else:
            assert named == []
    finally:
        bob.lock()


def test_a_delta_with_objects_at_an_unchanged_cursor_is_refused_as_before(team, tmp_path):  # noqa: F811
    """Only a list from 0 asked after a delta that brought nothing is at rest.
    A server that sends objects and names the device's old cursor as their
    last commit is refused as it was (a same seq with another state), also
    when the device then asks the list from 0 for its conflict."""
    admin, desk, bob, client, ops, _door = _member_with_a_conflict_at_rest(team, tmp_path)
    try:
        admin.create_entry(ops, "printer", FIELD)
        desk.push()
        cursor = int(bob.db.get_meta("last_known_commit_seq"))
        _replies(client, lambda reply: {**reply, "max_commit_seq": cursor})
        result = client.pull()
        assert "Sync state mismatch" in (result.get("rollback_warning") or ""), result
        assert {e["name"] for e in bob.list_entries(ops)} == {"vpn", "door (bob)"}  # nothing applied
    finally:
        bob.lock()
