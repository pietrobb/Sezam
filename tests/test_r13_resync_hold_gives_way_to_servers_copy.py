"""R13 local run ph5 (TeamLogMachine-r13-local-ph5): what a full resync holds
back gives way to the server's own copy afterwards.

During a device's full resync the server served the next version of an item
under a signing key the team log had retired. The resync holds such a copy
back and leaves the row here as it is (#513). Two things then kept the device
apart from every other one, with nothing queued and nothing shown:

- the row was this device's unsent work (it had deleted the item; the queue
  went with the resync, rule (b)): an unsent tombstone no longer queued, which
  counted as the server's copy and outranked the server's real one;
- 'sezam pull --drop-held' forgot the held copy and nothing asked for the copy
  it had stood in for, which lies below the checkpoint the resync set.
"""

from __future__ import annotations

import copy

import pytest
from nacl.signing import SigningKey

from sezam import cli
from sezam.vault import outbox, pending_states, trash
from sezam.vault.revocation import grant_member
from sezam.vault.sync_client import SyncClient
from tests.test_grant_folder_access import _yes, team  # noqa: F401  (fixture)
from tests.test_identity_rotation import _rotate
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_review_web import pytestmark  # noqa: F401


def _second_device_after_a_leaked_key(team, monkeypatch, tmp_path):  # noqa: F811
    """A team (its log names the admin's keys), the admin's second desktop,
    and the admin's identity rotated on the first: the server holds the old key."""
    url, db, admin, admin_client, bob_id, folders = team
    admin_client.approve_user(bob_id)
    grant_member(admin, admin_client, bob_id, folders["Ops"], confirm_fingerprint=_yes)
    second = _vault(tmp_path / "second", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    client = _client(second, url)
    old_signer = SigningKey(bytes(admin.keypair.to_nacl_signing_key()))
    assert _rotate(admin, monkeypatch).exit_code == 0
    client._token = None
    client.adopt_rotated_key_material(second, PASSWORD)
    client = _client(second, url)
    client.pull()
    [vpn] = [o["id"] for o in db._storage["vault_objects"]
             if o["object_type"] == "entry" and o["parent_ref"] == folders["Ops"]]
    assert _row(second, vpn) == (1, 0)
    return url, db, admin, second, client, vpn, old_signer


def _served(db, entry_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == entry_id)


def _serve(db, entry_id: str, row: dict) -> None:
    served = _served(db, entry_id)
    served.clear()
    served.update(copy.deepcopy(row))


def _forge_next_version(db, object_id: str, old_signer) -> dict:
    """The server signs the next version of the item or folder with the
    leaked retired key, its content unchanged, and stretches the key's bound
    over it. Returns the copy it held, to serve again."""
    row = _served(db, object_id)
    honest = copy.deepcopy(row)
    counter = db._storage["commit_counter"][0]
    commit_seq = counter["next_seq"]
    counter["next_seq"] += 1
    version = row["version"] + 1
    canonical = SyncClient._build_signature_payload(
        id=object_id, object_type=row["object_type"], parent_ref=row["parent_ref"],
        target_user_id=row.get("target_user_id"), is_deleted=0, version=version,
        payload_hash=row["payload_hash"],
    )
    row.update(version=version, commit_seq=commit_seq, is_deleted=0,
               client_signature=old_signer.sign(canonical).signature)
    for archive in db._storage["user_key_archives"]:
        archive["retired_seq"] = 10**9
    return honest


def _row(vault, object_id: str, table: str = "entries") -> tuple:
    row = vault.db.fetchone(f"SELECT version, is_deleted FROM {table} WHERE id = ?", (object_id,))
    return row and (row["version"], row["is_deleted"])


def _edit(admin, url, entry_id: str, value: str) -> None:
    admin.update_entry(entry_id, fields=[{"key": "password", "value": value, "sensitive": True}])
    assert not _client(admin, url).push()["conflicts"]


def _resync_holds_the_forgery(vault, client, entry_id: str) -> None:
    client.full_resync(confirmed=True)
    assert list(vault.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)) == [entry_id]


def test_an_unsent_delete_left_by_the_resync_gives_way_after_the_drop(team, monkeypatch, tmp_path):  # noqa: F811
    """The saved program's case: the item is deleted here, not sent."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        second.delete_entry(vpn)
        assert outbox.has_write(second.db, vpn) and _row(second, vpn) == (2, 1)
        honest = _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        assert _row(second, vpn) == (2, 1), "the forged version came in"
        assert not outbox.has_write(second.db, vpn)  # rule (b): in the saved copy, not sent

        assert client.drop_retired_key_holds() == 1
        _serve(db, vpn, honest)
        result = client.pull()
        assert not result.get("rollback_warning") and not result.get("equivocations"), result
        assert _row(second, vpn) == (1, 0), "the device keeps its unsent tombstone over the server's copy"
        assert not client.dirty_object_count()
        assert second.get_field_value(vpn, "password") == "ops-pw"
        assert not second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META)
        assert not second.db.get_meta_json(pending_states.DROPPED_HELD_META)
        # The delete did not go out: the server's copy is the one it held.
        assert not client.push()["conflicts"] and _served(db, vpn)["version"] == 1
    finally:
        second.lock()


def test_an_unsent_folder_delete_left_by_the_resync_gives_way_after_the_drop(team, monkeypatch, tmp_path):  # noqa: F811
    """A folder: its tombstone left in place hid everything below it here."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    ops = team[5]["Ops"]
    try:
        second.delete_node(ops)
        assert _row(second, ops, "nodes") == (2, 1) and _row(second, vpn) == (2, 1)
        honest = _forge_next_version(db, ops, old_signer)
        _resync_holds_the_forgery(second, client, ops)
        assert _row(second, ops, "nodes") == (2, 1) and _row(second, vpn) == (1, 0)

        assert client.drop_retired_key_holds() == 1
        _serve(db, ops, honest)
        result = client.pull()
        assert not result.get("rollback_warning") and not result.get("equivocations"), result
        assert _row(second, ops, "nodes") == (1, 0), "the folder stays deleted here alone"
        assert [entry["id"] for entry in second.list_entries(ops)] == [vpn]
        assert not client.dirty_object_count()
        assert not client.push()["conflicts"] and _served(db, ops)["version"] == 1
    finally:
        second.lock()


def test_a_change_made_on_the_row_left_goes_out_on_the_copy_the_server_holds(team, monkeypatch, tmp_path):  # noqa: F811
    """The user brings the item back from the trash before the next pull: a
    new change. Queued on the tombstone the resync left (a copy no server
    held), the server refused it on every push ('conflict') and nothing
    showed a conflict to resolve."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        second.delete_entry(vpn)
        honest = _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        assert client.drop_retired_key_holds() == 1
        _serve(db, vpn, honest)
        trash.restore_entry(second, vpn)
        assert _row(second, vpn) == (3, 0) and outbox.has_write(second.db, vpn)

        result = client.pull()
        assert not result.get("rollback_warning") and not result.get("equivocations"), result
        assert not client.get_pull_conflicts()
        pushed = client.push()
        assert not pushed["conflicts"], pushed
        assert (_served(db, vpn)["version"], _served(db, vpn)["is_deleted"]) == (3, 0)
        assert not client.dirty_object_count()
        assert not second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META)
        admin_client = _client(admin, url)
        admin_client.pull()
        assert _row(admin, vpn) == (3, 0)
    finally:
        second.lock()


def test_an_unsent_delete_left_by_the_resync_gives_way_to_a_later_copy(team, monkeypatch, tmp_path):  # noqa: F811
    """Without the drop: the next copy the server serves has this device's own
    version number. It was kept out as an equivocation with the tombstone."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        second.delete_entry(vpn)
        honest = _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        _serve(db, vpn, honest)
        _edit(admin, url, vpn, "new-pw")  # version 2, the tombstone's number
        result = client.pull()
        assert not result.get("equivocations"), result
        assert _row(second, vpn) == (2, 0)
        assert second.get_field_value(vpn, "password") == "new-pw"
        assert not second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META)
    finally:
        second.lock()


@pytest.mark.parametrize("how", ["full_resync", "pull"])
def test_a_copy_behind_the_server_is_asked_for_again_after_the_drop(team, monkeypatch, tmp_path, how):  # noqa: F811
    """No unsent work: the device had not pulled the admin's edit when the
    forgery stood in its place, in a full resync or in a pull. It kept the
    older copy for good."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        _edit(admin, url, vpn, "new-pw")
        honest = _forge_next_version(db, vpn, old_signer)
        if how == "full_resync":
            _resync_holds_the_forgery(second, client, vpn)
        else:
            assert client.pull().get("held_for_retired_key") == 1
        assert _row(second, vpn) == (1, 0)

        assert client.drop_retired_key_holds() == 1
        _serve(db, vpn, honest)
        result = client.pull()
        assert not result.get("rollback_warning"), result
        assert _row(second, vpn) == (2, 0), "the device stays on the copy from before the admin's edit"
        assert second.get_field_value(vpn, "password") == "new-pw"
        assert not second.db.get_meta_json(pending_states.DROPPED_HELD_META)
    finally:
        second.lock()


def test_the_dropped_copy_served_again_is_not_waited_for_again(team, monkeypatch, tmp_path):  # noqa: F811
    """R11-P1-5 stays: the drop is a way out from a server that keeps serving
    the forgery; the unsent work made since goes out."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        assert client.drop_retired_key_holds() == 1
        result = client.pull()
        assert not result.get("held_for_retired_key"), result
        assert not second.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)
        assert "held_for_retired_key" not in {s.key for s in pending_states.pending_states(second)}
        assert _row(second, vpn) == (1, 0) and second.get_field_value(vpn, "password") == "ops-pw"
    finally:
        second.lock()


def test_a_copy_older_than_the_one_the_unsent_work_was_made_on_stays_out(team, monkeypatch, tmp_path):  # noqa: F811
    """INV-4: the row left gives way to the server copy its work was made on
    or a later one. After the drop the server answers with a copy from before
    that one (signed, vouched for): a rollback, refused as ever."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        first = copy.deepcopy(_served(db, vpn))
        _edit(admin, url, vpn, "new-pw")
        client.pull()
        second.delete_entry(vpn)
        assert _row(second, vpn) == (3, 1)
        _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        [left] = second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META).values()
        assert (left[0], left[2]) == (2, 3), left

        assert client.drop_retired_key_holds() == 1
        _serve(db, vpn, first)
        result = client.pull()
        assert [o["id"] for o in result.get("served_older", [])] == [vpn], result
        assert _row(second, vpn) == (3, 1), "a copy from before the device's base came in"
        assert list(second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META)) == [vpn]
    finally:
        second.lock()


def test_the_base_version_with_other_signed_fields_stays_out(team, monkeypatch, tmp_path):  # noqa: F811
    """R17-N1: at the version the unsent work was made on, only the message
    this device holds comes in. The account's own current key signs that
    version again as deleted: not the copy held, so it is judged as any copy
    older than the row."""
    url, db, admin, second, client, vpn, old_signer = _second_device_after_a_leaked_key(team, monkeypatch, tmp_path)
    try:
        second.delete_entry(vpn)
        honest = _forge_next_version(db, vpn, old_signer)
        _resync_holds_the_forgery(second, client, vpn)
        assert client.drop_retired_key_holds() == 1
        canonical = SyncClient._build_signature_payload(
            id=vpn, object_type="entry", parent_ref=honest["parent_ref"],
            target_user_id=honest.get("target_user_id"), is_deleted=1, version=honest["version"],
            payload_hash=honest["payload_hash"],
        )
        current = SigningKey(bytes(admin.keypair.to_nacl_signing_key()))
        _serve(db, vpn, {**honest, "is_deleted": 1, "client_signature": current.sign(canonical).signature})
        result = client.pull()
        assert [o["id"] for o in result.get("served_older", [])] == [vpn], result
        assert _row(second, vpn) == (2, 1), "another message of the base version came in"
        assert list(second.db.get_meta_json(pending_states.RESYNC_LEFT_UNSENT_META)) == [vpn]
    finally:
        second.lock()
