"""Review C13 (plan WP3): who seals an item on a replaced team key again.

The candidates of the reseal now come from the team log (an item whose header
key the log names an earlier generation of its folder) and the proof that
another writer's key was replaced is the log, not the re-key's archive that a
full resync prunes (tests/test_reseal_after_archive_pruned.py). Who seals
again keeps today's rules, so that several devices do not seal the same
object at once (version conflicts, the d9 family). One test per rule:

1. the writer seals its own item again, also in another account's folder;
2. the folder's owner seals any writer's live item again; for a team folder
   the owner is the log's admin, not a member whose own interim-admin key
   the log names current (review 1 B1);
3. another writer's item below a folder deleted elsewhere is not sealed
   again as a live one (R15 #441: its re-seal revived the folder); with the
   folder's delete sent from this device it goes to the trash on the
   current key;
4. nothing is sealed into another account's folder that is not this
   device's own write;
5. a tombstone is sealed again only while it is this device's own unsent
   delete that a waiting re-key names (package 3.2: any other goes out with
   the copy the server has), and only when the folder's current key is held here; a delete
   the server holds stays on its key, whoever holds it, and nothing waits
   for it (R18-H3).

The scene: the admin's team folder 'Side' and its subfolder 'Sub' (a team
folder with a key of its own); Bob may write both, Carol reads them. Bob and
the admin's second desktop write items; Bob deletes one (sent), and another
after the re-key without having pulled it (unsent). The admin removes
Carol on a desktop whose pull failed (capability review run 134), so the
re-key misses those writes: the server keeps them sealed with the keys Carol
holds. No device here has an archive of the re-key any more (a full resync
prunes them: R13 d12-sa1), so only the team log can say the keys were
replaced.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli, teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import oplock, revocation
from sezam.vault.pending_states import pending_states, set_rekey_batch
from sezam.vault.dek import DEKManager
from sezam.vault.rekey_net import stay_lines
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_rekey import FolderKeyNotHeld
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _restore, sees_rollback
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member

FIELD = [{"key": "password", "value": "ops-pw", "sensitive": True}]


def _header(vault, table: str, object_id: str) -> str:
    row = vault.db.fetchone(f"SELECT encrypted_meta FROM {table} WHERE id = ?", (object_id,))
    return bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)


def _queued(vault, object_id: str) -> bool:
    return vault.db.fetchone(
        "SELECT 1 FROM outbox WHERE kind = 'write' AND object_id = ?", (object_id,)) is not None


def _row(vault, table: str, object_id: str):
    return vault.db.fetchone(f"SELECT version, is_deleted FROM {table} WHERE id = ?", (object_id,))


def _accepted(client) -> set:
    # (A member's push also offers audit records only an admin may send.)
    return {o["id"] for o in client.push()["accepted"]}


def _served_key(db, object_id: str) -> str:
    obj = next(o for o in db._storage["vault_objects"] if o["id"] == object_id)
    payload = bytes(obj["payload"])
    return bytes_to_ulid(parse_envelope(payload[4:4 + int.from_bytes(payload[:4], "big")]).dek_id)


@pytest.fixture
def scene(team, server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    _db, admin, admin_client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    side = admin.create_node("Side")
    sub = admin.create_node("Sub", parent_id=side)
    assert admin_client.push()["conflicts"] == []
    carol = _member(url, tmp_path, admin, admin_client)
    for folder in (side, sub):  # a subfolder is a team folder of its own, with its own key
        revocation.grant_member(admin, admin_client, bob_id, folder, "write")
        revocation.grant_member(admin, admin_client, carol, folder, "read", confirm_fingerprint=lambda _fp: True)
    assert admin_client.push()["conflicts"] == []
    second = _vault(tmp_path / "second", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    second_client = _client(second, url)
    second_client.pull()
    old_side = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (side,))["dek_id"]
    old_sub = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (sub,))["dek_id"]

    # Writes the admin's laptop never pulls before its re-key.
    bob_client.pull()
    bob_item = bob.create_entry(side, "bob-item", FIELD)
    below = bob.create_entry(sub, "bob-below", FIELD)
    gone = bob.create_entry(side, "bob-gone", FIELD)
    late = bob.create_entry(side, "bob-late", FIELD)
    assert {bob_item, below, gone, late} <= _accepted(bob_client)
    bob.delete_entry(gone)
    assert gone in _accepted(bob_client)
    second_item = second.create_entry(side, "second-item", FIELD)
    assert second_client.push()["conflicts"] == []

    def no_pull(*_a, **_k):
        raise RuntimeError("Network error: the pull did not get through")

    admin_client.pull = no_pull
    try:
        assert revocation.revoke_member(admin, admin_client, carol) == 2  # Side and Sub
    finally:
        del admin_client.pull
    new_side = admin.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (side,))["dek_id"]
    assert new_side != old_side
    for item, key in ((bob_item, old_side), (below, old_sub), (gone, old_side), (second_item, old_side)):
        assert _served_key(db, item) == key  # what the re-key missed
    bob.delete_entry(late)  # not sent: Bob has not pulled the re-key

    # What a full resync leaves: no archive of the re-key (R13 d12-sa1).
    for vault in (admin, bob, second):
        with vault.db.transaction():
            vault.db.execute("DELETE FROM dek_archive")
    monkeypatch.setattr(DEKManager, "_successor_links", lambda self, dek_id: [])
    items = {"bob_item": bob_item, "below": below, "gone": gone, "late": late, "second_item": second_item,
             "side": side, "sub": sub}
    yield db, (admin, admin_client), (bob, bob_client), items, (old_side, old_sub), new_side
    second.lock()


def test_the_writer_seals_its_own_item_again_in_another_accounts_folder(scene):
    db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    bob_client.pull()  # the re-key: the log names the new key
    state = bob_client.team_state()
    assert teamlog.key_generation(state, items["side"], old_side)[0] == "old"
    assert _header(bob, "entries", items["bob_item"]) == new_side
    assert _row(bob, "entries", items["bob_item"])["version"] == 2
    assert items["bob_item"] in _accepted(bob_client)
    assert _served_key(db, items["bob_item"]) == new_side


def test_the_folders_owner_seals_another_writers_live_item_again(scene):
    db, (admin, admin_client), _bob, items, (old_side, _old_sub), new_side = scene
    admin_client.pull()
    for key in ("bob_item", "second_item"):
        assert _header(admin, "entries", items[key]) == new_side, key
        assert _queued(admin, items[key]), key
    assert admin_client.push()["conflicts"] == []
    for key in ("bob_item", "second_item"):
        assert _served_key(db, items[key]) == new_side, key


def _deleted_before_the_reseal(monkeypatch, vault, folder: str, here: bool) -> None:
    """The pull brings the folder's delete before its reseal runs: one made
    on another device (``here`` False), or one this device sent."""
    real = SyncClient._reseal_under_successors

    def reseal(self):
        if self._db is vault.db and not vault.db.fetchone(
                "SELECT is_deleted FROM nodes WHERE id = ?", (folder,))["is_deleted"]:
            with self._db.transaction():
                self._db.execute("UPDATE nodes SET is_deleted = 1, version = version + 1 WHERE id = ?", (folder,))
                if here:
                    self._db.execute("DELETE FROM object_sent_version WHERE object_id = ?", (folder,))
                    self._db.execute(
                        "INSERT INTO object_sent_version (object_id, version, payload_hash) "
                        "SELECT id, version, '' FROM nodes WHERE id = ?", (folder,))
        return real(self)

    monkeypatch.setattr(SyncClient, "_reseal_under_successors", reseal)


def test_another_writers_item_below_a_folder_deleted_elsewhere_is_not_sealed_again_as_live(scene, monkeypatch):
    db, (admin, admin_client), _bob, items, (_old_side, old_sub), _new_side = scene
    _deleted_before_the_reseal(monkeypatch, admin, items["sub"], here=False)
    admin_client.pull()
    below = items["below"]
    state = admin_client.team_state()
    assert teamlog.key_generation(state, items["sub"], old_sub)[0] == "old"  # a candidate by the log
    assert _header(admin, "entries", below) == old_sub  # R15 #441: it stays on its key
    assert not _row(admin, "entries", below)["is_deleted"]
    assert not _queued(admin, below)
    assert _row(admin, "nodes", items["sub"])["is_deleted"]  # and the folder stays deleted


def test_another_writers_item_below_a_folder_deleted_here_goes_to_the_trash_on_the_current_key(scene, monkeypatch):
    db, (admin, admin_client), _bob, items, (_old_side, old_sub), _new_side = scene
    _deleted_before_the_reseal(monkeypatch, admin, items["sub"], here=True)
    admin_client.pull()
    below = items["below"]
    current = teamlog.current_key(admin_client.team_state(), items["sub"])
    assert current != old_sub
    assert _header(admin, "entries", below) == current
    assert _row(admin, "entries", below)["is_deleted"] and _queued(admin, below)


def test_nothing_is_sealed_into_another_accounts_folder_that_is_not_this_devices_write(scene):
    db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    second_item = items["second_item"]  # the admin's, in the admin's folder
    bob_client.pull()
    # Holding both keys, Bob's full resync takes the copy as one the owner
    # finishes (capability review run 134), and leaves it to the owner.
    bob_client.full_resync(confirmed=True)
    assert bob.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (second_item,))
    assert _header(bob, "entries", second_item) == old_side
    assert not _queued(bob, second_item)
    bob_client.push()
    assert _served_key(db, second_item) == old_side


def _named_by_a_waiting_rekey(vault, *object_ids):
    """What a waiting re-key names goes out with it, sealed again as ever (until package 3.3)."""
    with oplock.exclusive(vault.db.path):
        set_rekey_batch(vault.db, {"object_ids": list(object_ids)})


def test_an_unsent_delete_a_waiting_rekey_names_goes_on_the_current_key(scene):
    """Sent on the replaced key, a removed member would read the deleted item's last content."""
    _db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    late = items["late"]
    assert _queued(bob, late) and _header(bob, "entries", late) == old_side
    _named_by_a_waiting_rekey(bob, late)
    bob_client.pull()
    assert _row(bob, "entries", late)["is_deleted"]
    assert _header(bob, "entries", late) == new_side


def test_an_unsent_delete_goes_out_with_the_copy_the_server_has(scene):
    """Package 3.2: nothing seals it again. Its request carries the copy the
    server has, so a removed member finds nothing in it he did not have, and
    the row here stays under the key it was deleted under."""
    db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    late = items["late"]
    assert _queued(bob, late) and _header(bob, "entries", late) == old_side

    def served():
        return next(o for o in db._storage["vault_objects"] if o["id"] == late)

    there = bytes(served()["payload"])
    bob_client.pull()
    assert _row(bob, "entries", late)["is_deleted"]
    assert _header(bob, "entries", late) == old_side
    assert late in _accepted(bob_client)
    assert served()["is_deleted"] and bytes(served()["payload"]) == there


def test_a_delete_the_server_holds_stays_on_its_key_for_its_writer_and_the_owner(scene):
    """R18-H3: written again it is a new write that races another device's
    revival (pinned TeamLogMachine@66); key_store keeps its key (R1)."""
    db, (admin, admin_client), (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    gone = items["gone"]
    for vault, client in ((bob, bob_client), (admin, admin_client)):
        client.pull()
        if vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (gone,)):
            assert _row(vault, "entries", gone)["is_deleted"]
            assert _header(vault, "entries", gone) == old_side
            assert not _queued(vault, gone)
        client.push()
    assert _served_key(db, gone) == old_side


def test_a_tombstone_this_device_cannot_open_stays_and_holds_nothing_back(scene):
    """R18-H3 as the fallback, also for a tombstone whose blob does not open
    with its key (damaged here): it stays as it is, and the pull and the
    other items' reseal go on."""
    db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene
    late = items["late"]
    blob = bytearray(bob.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (late,))["encrypted_meta"])
    blob[-1] ^= 0xFF  # the tag: the header still names the key
    with bob.db.transaction():
        bob.db.execute("UPDATE entries SET encrypted_meta = ? WHERE id = ?", (bytes(blob), late))
    _named_by_a_waiting_rekey(bob, late)
    bob_client.pull()
    assert _header(bob, "entries", late) == old_side
    assert _header(bob, "entries", items["bob_item"]) == new_side
    assert stay_lines(bob.db) == []  # deleted already: nobody is told to delete it


def test_a_tombstone_waits_for_nothing_when_the_current_key_is_not_held(scene, monkeypatch):
    """R18-H3 as the fallback: the folder's current key not held here, the
    unsent delete stays on its key and nothing waits for it; a live item of
    this device's waits, named (review 9 E3)."""
    db, _admin, (bob, bob_client), items, (old_side, _old_sub), new_side = scene

    def not_held(self, wanted):
        return {pair: FolderKeyNotHeld("not held here") for pair in wanted}

    monkeypatch.setattr(SyncClient, "_successor_targets", not_held)
    _named_by_a_waiting_rekey(bob, items["late"])
    bob_client.pull()
    waits = bob_client._reseal_waits
    assert items["late"] not in waits and _header(bob, "entries", items["late"]) == old_side
    assert items["bob_item"] in waits


@pytest.mark.parametrize("level", ["read", "write"])
def test_a_member_whose_interim_admin_key_is_current_is_no_owner(team, server, level):  # noqa: F811
    """Review 1 B1 of plan WP3: the folder's owner is the log's admin. The
    admin role went to Bob and back; as interim admin Bob re-keyed the folder,
    so the log names his key (his own KEK wraps it) current. The server then
    went back to a backup from before the hand-over. Bob's full resync takes
    the admin's copy on the replaced key (he holds both keys) and must leave
    it to the admin: sealed again by Bob it was refused on every push ('sealed
    with a key this push may not add'; with a read grant he may not write
    there at all) and stayed queued, a stuck 'writes_refused'."""
    db, admin, admin_client, bob, bob_client = team
    _found_with_bob(admin_client, bob)
    _confirm_founder(admin, bob)
    admin_id, bob_id = admin.db.get_meta("user_id"), bob.db.get_meta("user_id")
    side = admin.create_node("Side")
    entry = admin.create_entry(side, "db", FIELD)
    assert admin_client.push()["conflicts"] == []
    revocation.grant_member(admin, admin_client, bob_id, side, level)
    assert admin_client.push()["conflicts"] == []
    bob_client.pull()
    old_key = _served_key(db, entry)
    backup = copy.deepcopy(db._storage)
    hand_over_admin(admin, admin_client, bob_id, lambda _fingerprint: True)
    bob_client.pull()
    assert revocation.push_with_queued_revocations(bob, bob_client)["conflicts"] == []
    bob_key = _served_key(db, entry)
    hand_over_admin(bob, bob_client, admin_id, lambda _fingerprint: True)
    state = bob_client.team_state()
    assert teamlog.current_key(state, side) == bob_key != old_key
    assert not teamlog.is_admin(state, bob_id)
    assert teamlog.may_write(state, side, bob_id) is (level == "write")
    assert bob_key not in (bob.db.get_meta_json("foreign_dek_ids") or [])  # his own key

    _restore(db, backup)
    _forget_server_cache()
    assert sees_rollback(bob_client)
    bob_client.full_resync(confirmed=True)
    assert _header(bob, "entries", entry) == old_key
    assert not _queued(bob, entry)
    for _ in range(2):
        refused = {c["id"] for c in bob_client.push()["conflicts"]}
        assert entry not in refused
        bob_client.pull()
    assert "writes_refused" not in {p.key for p in pending_states(bob)}


def _rule(mine=False, owner=False, folder_deleted=False, trashed=False, tombstone=False, unsent=False,
          current_held=True) -> dict:
    return dict(mine=mine, owner=owner, folder_deleted=folder_deleted, trashed=trashed,
                tombstone=tombstone, unsent=unsent, current_held=current_held)


@pytest.mark.parametrize("rule, expected", [
    # 1. the writer, also into another account's folder
    (_rule(mine=True), True),
    (_rule(mine=True, folder_deleted=True), True),
    # 2. the owner, any writer's live item
    (_rule(owner=True), True),
    # 3. not below a folder deleted elsewhere; into the trash with its folder deleted here
    (_rule(owner=True, folder_deleted=True), False),
    (_rule(owner=True, folder_deleted=True, trashed=True), True),
    # 4. never another account's folder for another writer's item
    (_rule(), False),
    # 5. tombstones: this device's unsent delete, the current key held
    (_rule(mine=True, tombstone=True, unsent=True), True),
    (_rule(mine=True, owner=True, tombstone=True, unsent=True, current_held=False), False),
    (_rule(mine=True, owner=True, tombstone=True), False),
    (_rule(owner=True, tombstone=True, unsent=True), False),
])
def test_who_seals_again(rule, expected):
    from sezam.vault.reseal_plan import may_reseal  # new with this rule (plan WP3)

    assert may_reseal(**rule) is expected
