"""R13 deep run d12-sa1 (plan WP3): what a restored server holds on a key the team log replaced is sealed again.

The server went back to a backup taken before a re-key (here a member
removed, or the admin role handed to a member and back, which re-keys every
team folder twice). The devices put the team log back, so the log still names
the re-key, while the server's copies of the folder's items are sealed with
the key it replaced. Every client refuses such a copy ('sealed with an old key
generation'). The folder's owner, which holds both keys, took the copies in
its full resync to seal them again, but the reseal took its candidates from
the mirror ('deks' rows of scope folder bound to no folder) and asked the
re-key's archive for proof that another writer's key was replaced; the full
resync had just pruned the archives (the restored server serves none). The
copies stayed on the replaced key on the server and on the owner's desktop:
no other device and no new device ever showed the folder's items, and the
server kept them readable with the key the removed member holds.

Now the candidates are the items whose header key the confirmed log names an
earlier generation of their folder, and the target is the core's
reseal_targets answer with the log (vault/reseal_plan.py). Who seals again
keeps today's rules (review C13), one test each below: the writer its own
item, the folder's owner any writer's live item, not another writer's item
below a folder deleted elsewhere (R15 #441), never into another account's
folder; a tombstone only by its writer or the owner, and only when the
folder's current key is held here.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from sezam import cli, teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import revocation
from sezam.vault.pending_states import pending_states
from tests import property_seeds
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _restore, sees_rollback
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _entry_dek, _member

FIELD = [{"key": "password", "value": "ops-pw", "sensitive": True}]

# The three steps of d12-sa1 that matter (reduced by hand from the deep run):
# a server backup, the admin role handed to a member and back (each side
# re-keys every team folder), the server restored from the backup.
REDUCED = {
    "target": "SecondAdminMachine",
    "file": "test_sync_state_machine.py",
    "name": "d12-sa1-reduced",
    "steps": [
        {"rule": "server_backup", "args": {}, "draws": []},
        {"rule": "yield_the_admin_role_and_take_it_back", "args": {"chain": False, "unsent": False},
         "draws": [["member", "index", 0], ["device", "index", 0], ["folder", "index", 0]]},
        {"rule": "server_restore", "args": {}, "draws": []},
    ],
}


def test_the_three_step_reduction_of_d12_sa1_settles(loopback_server):  # noqa: F811
    """After the settle every device shows the team folder's items again
    (the state machine's oracle: equal views, nothing lost)."""
    SecondAdminMachine.server = loopback_server
    property_seeds.replay_program(SecondAdminMachine, REDUCED)


def test_the_reduction_is_pinned():
    programs = json.loads(Path(__file__).with_name("property_programs.json").read_text(encoding="utf-8"))
    assert programs["SecondAdminMachine-r13-d12-sa1-min-backup-handover-restore"]["steps"] == REDUCED["steps"]


def _server_copy(db, object_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == object_id)


def _header(vault, table: str, object_id: str) -> str:
    row = vault.db.fetchone(f"SELECT encrypted_meta FROM {table} WHERE id = ?", (object_id,))
    return bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)


def _queued(vault, object_id: str) -> bool:
    return vault.db.fetchone(
        "SELECT 1 FROM outbox WHERE kind = 'write' AND object_id = ?", (object_id,)) is not None


def test_the_owner_seals_again_another_writers_copy_the_restored_server_holds(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "read", confirm_fingerprint=lambda _fp: True)
    entry = laptop.create_entry(team, "vpn", FIELD)
    assert desk.push()["conflicts"] == []
    old_key = _entry_dek(db, entry)

    other = _vault(tmp_path / "other", "admin")
    cli._server_connect_flow(url, other, PASSWORD)
    phone = _client(other, url)
    phone.pull()
    backup = copy.deepcopy(db._storage)

    # Another device's version on top: the laptop keeps no record of the
    # version it sent below a copy it took from elsewhere (SM17).
    other.update_entry(entry, fields=[{"key": "password", "value": "newer-pw", "sensitive": True}])
    assert phone.push()["conflicts"] == []
    desk.pull()
    assert revocation.revoke_member(laptop, desk, member) == 1  # the re-key
    assert desk.push()["conflicts"] == []
    new_key = _entry_dek(db, entry)
    assert new_key != old_key

    _restore(db, backup)
    _forget_server_cache()
    assert _entry_dek(db, entry) == old_key  # the key the removed member holds
    assert sees_rollback(desk)  # its pull puts the team log back
    desk.full_resync(confirmed=True)
    state = desk.team_state()
    assert teamlog.current_key(state, team) == new_key  # the log kept the re-key
    assert teamlog.key_generation(state, team, old_key)[0] == "old"
    # Neither the archive nor the old key's mirror row is what decides. Since
    # I11 the full resync keeps the archive, to send it again; gone here, as
    # on a device that never had it.
    assert laptop.db.execute("DELETE FROM dek_archive").rowcount == 1
    assert desk.push()["conflicts"] == []
    assert desk.push()["conflicts"] == []  # sync settles

    # The server's copy went one version up, onto the folder's current key.
    assert _entry_dek(db, entry) == new_key
    assert _server_copy(db, entry)["version"] == 2
    assert laptop.get_field_value(entry, "password") == "ops-pw"  # the server's state won

    # The other device and a new one show the entry (they refused the old copy).
    assert sees_rollback(phone)
    phone.full_resync(confirmed=True)
    phone.pull()
    assert other.get_field_value(entry, "password") == "ops-pw"
    fresh = _vault(tmp_path / "fresh", "admin")
    cli._server_connect_flow(url, fresh, PASSWORD)
    _client(fresh, url).pull()
    assert fresh.get_field_value(entry, "password") == "ops-pw"
    for vault in (laptop, other, fresh):
        vault.lock()


def _two_desktops_resynced_after_the_restore(server, tmp_path):  # noqa: F811
    """Laptop and a second desktop of the folder's owner, both holding the
    old and the current key; the server restored to before the re-key; both
    ran their full resync before either pushed (the documented order: every
    device runs 'sezam pull --full-resync', which does not push)."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "read", confirm_fingerprint=lambda _fp: True)
    entry = laptop.create_entry(team, "vpn", FIELD)
    sub = laptop.create_node("Sub", parent_id=team)  # its name is sealed with the team folder's key
    assert desk.push()["conflicts"] == []
    second = _vault(tmp_path / "second", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    second_client = _client(second, url)
    second_client.pull()
    backup = copy.deepcopy(db._storage)

    assert revocation.revoke_member(laptop, desk, member) == 1
    assert desk.push()["conflicts"] == []
    new_key = _entry_dek(db, entry)
    second_client.pull()  # the second desktop holds the current key too

    _restore(db, backup)
    _forget_server_cache()
    assert sees_rollback(desk)
    assert sees_rollback(second_client)
    desk.full_resync(confirmed=True)
    second_client.full_resync(confirmed=True)
    for vault in (laptop, second):  # each sealed the server's copies again, unsent
        assert vault.db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))["version"] == 2
        for object_id in (entry, sub):
            assert _queued(vault, object_id)
    return db, (entry, sub), new_key, (laptop, desk), (second, second_client)


def _view(vault):
    return sorted(
        (row["id"], row["version"], bytes(row["encrypted_meta"]), bytes(row["encrypted_data"] or b""))
        for row in vault.db.fetchall(
            "SELECT id, version, encrypted_meta, encrypted_data FROM entries WHERE is_deleted = 0 "
            "UNION ALL SELECT id, version, encrypted_meta, NULL FROM nodes WHERE is_deleted = 0")
    )


@pytest.mark.parametrize("push_first", [False, True])
def test_the_second_desktop_that_sealed_the_same_copy_again_gives_way(server, tmp_path, push_first):  # noqa: F811
    """Every desktop of the owner that holds both keys seals the same server
    copy again. The one that sends second kept a conflict to settle by hand
    for every item, with the same content on both sides; its own seal now
    gives way to the server's copy (second_pass.py)."""
    db, (entry, sub), new_key, (laptop, desk), (second, second_client) = _two_desktops_resynced_after_the_restore(
        server, tmp_path)

    assert desk.push()["conflicts"] == []
    desk.pull()
    if push_first:  # refused once: the server holds the laptop's seals of those versions
        assert {c["id"] for c in second_client._push()["conflicts"]} == {entry, sub}  # before the pull that ends a push
    second_client.pull()
    for _ in range(2):
        for client in (desk, second_client):
            assert client.push()["conflicts"] == []
            client.pull()

    assert _entry_dek(db, entry) == new_key  # the log's current key
    assert _server_copy(db, entry)["version"] == 2
    for vault, client in ((laptop, desk), (second, second_client)):
        assert client.get_pull_conflicts() == []
        assert "conflicts" not in {state.key for state in pending_states(vault)}
        for object_id in (entry, sub):
            assert not _queued(vault, object_id)
        assert vault.get_field_value(entry, "password") == "ops-pw"
        team = vault.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (sub,))["parent_id"]
        assert [node["name"] for node in vault.list_nodes(team) if node["id"] == sub] == ["Sub"]
    assert _view(laptop) == _view(second)  # the very copies the server holds, on both
    for vault in (laptop, second):
        vault.lock()


def test_a_change_of_the_users_on_the_copy_sealed_again_goes_out_above_it(server, tmp_path):  # noqa: F811
    """What the give-way relies on: only the very same content gives way. An
    edit the user made here on top stays. It is no question either since
    package 3.2: the server's copy says what the edit was made on, only its key
    is new."""
    db, (entry, _sub), new_key, (laptop, desk), (second, second_client) = _two_desktops_resynced_after_the_restore(
        server, tmp_path)
    second.update_entry(entry, fields=[{"key": "password", "value": "edited-here", "sensitive": True}])

    assert desk.push()["conflicts"] == []
    second_client.pull()

    assert second_client.get_pull_conflicts() == []
    assert second.get_field_value(entry, "password") == "edited-here"
    assert _queued(second, entry)
    assert _entry_dek(db, entry) == new_key

    assert second_client.push()["conflicts"] == []
    assert not _queued(second, entry) and _entry_dek(db, entry) == new_key
    desk.pull()
    assert laptop.get_field_value(entry, "password") == "edited-here"
    for vault in (laptop, second):
        vault.lock()


def test_a_members_full_resync_takes_the_owners_copy_with_a_key_only_its_key_store_holds(  # noqa: F811
        team, server, tmp_path):
    """The restored server lost the member's envelope of the folder's current
    key, so the member's full resync prunes that key's mirror row; the key
    stays in key_store (R1). Taking the owner's copy on the replaced key
    (capability review run 134) asks whether this device holds both keys:
    what it opens now, not the mirror's rows (plan WP3). The member shows the
    item and leaves the reseal to the folder's owner."""
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    side = admin.create_node("Side")
    entry = admin.create_entry(side, "vpn", FIELD)
    assert admin_client.push()["conflicts"] == []
    carol = _member(url, tmp_path, admin, admin_client)
    revocation.grant_member(admin, admin_client, bob.db.get_meta("user_id"), side, "read")
    revocation.grant_member(admin, admin_client, carol, side, "read", confirm_fingerprint=lambda _fp: True)
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    backup = copy.deepcopy(db._storage)
    old_key = _entry_dek(db, entry)

    assert revocation.revoke_member(admin, admin_client, carol) == 1  # the re-key
    assert admin_client.push()["conflicts"] == []
    new_key = _entry_dek(db, entry)
    bob_client.pull()
    assert bob.get_field_value(entry, "password") == "ops-pw"

    _restore(db, backup)
    _forget_server_cache()
    assert sees_rollback(bob_client)
    bob_client.full_resync(confirmed=True)
    # The first full resync pruned the mirror after it took the copy; the
    # next one (the settle's way out, run again) asks with the mirror gone.
    bob_client.full_resync(confirmed=True)
    assert teamlog.key_generation(bob_client.team_state(), side, old_key)[0] == "old"
    assert not bob.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (new_key,))  # the mirror lost it
    assert bob.db.fetchone("SELECT 1 FROM key_store WHERE id = ?", (new_key,))  # R1 kept it
    assert bob.get_field_value(entry, "password") == "ops-pw"
    assert not _queued(bob, entry)  # the owner's to seal again
