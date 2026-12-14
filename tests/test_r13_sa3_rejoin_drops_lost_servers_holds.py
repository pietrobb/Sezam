"""R13 sa3 (manual stateful-deep run 48915015061, SecondAdminMachine): after
two identity rotations of the admin, a reseed and the member's rejoin, the
member's desktop kept waiting for good on ``held_for_retired_key``.

The member had not confirmed the admin's new keys when it last pulled from
the server that was then lost: what the admin had signed came held back
(held_for_key_change), among it the withdrawals of the member's envelopes
that the first rotation made under its new key, which the second rotation
retired. The lost server vouched for them with the second rotation's voucher
lists. The reseeded server holds neither the lists nor the withdrawals (a
reseed sends the live envelopes only), but the member's rejoin kept the copies
the lost server had served; once the member confirmed the admin's keys they
did not verify (a retired key, no list, never held), counted as "signed by a
key the log retired" and waited for a device that will never send them.

The probes found the same cause in a worse shape on the admin's devices: a
held copy whose signer the emptied server does not know yet (a member not
rejoined) refused the reseed's closing pull, and on a second device every
pull after the full resync ("Pull rejected object"); and in a third place
that starts a device from checkpoint 0, the restore of a saved copy.

A hold exists because a delta pull does not send its objects again. A pull
from checkpoint 0 is sent everything the server holds and judges no copy held
from before (pending_states.held_for_their_signer); a full resync empties the
key-change hold too (it did so for the retired-key hold only). The web and
the phone already held after a full pull only what the server still serves.
"""

from __future__ import annotations

import copy

from sezam.vault import pending_states, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_common import TofuKeyChangeError
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_review9_team_identity import _rotate
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache, _found_with_bob, team  # noqa: F401


def _waiting(vault) -> dict[str, str]:
    return {s.key: s.summary for s in pending_states.pending_states(vault) if s.key.startswith("held_for_")}


def _member_behind_two_rotations(team, url):  # noqa: F811
    """Bob holds back what the admin signed since its keys changed twice; the
    copies the server served him are the withdrawals of his first envelope
    (signed by the key the second rotation retired) and what came after."""
    _, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "read",
                            confirm_fingerprint=lambda _fp: True)
    assert not bob_client.pull().get("key_changes")
    retired = []
    for _ in range(2):
        retired.append(bytes(admin.keypair.signing_pk))
        client = _rotate(admin, client, url)
        client.push()
    result = bob_client.pull()
    assert result.get("key_changes"), result
    held = bob.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META) or {}
    # Among the held copies: what the key between the two rotations signed.
    between = {o["id"]: o for o in held.values() if bob_client._signed_by(o, retired[1])}
    assert between, sorted((o["object_type"], o["version"]) for o in held.values())
    return admin, bob, bob_client, between


def _pull_accepting_new_keys(vault, url):
    """'sezam pull' twice: it asks about a changed fingerprint, the user accepts."""
    for _ in range(2):
        client = _client(vault, url)
        try:
            result = client.pull()
            for change in result.get("key_changes") or []:
                raise change
        except TofuKeyChangeError as change:
            client.confirm_tofu_key_change(change, change.new_fingerprint)
            result = _client(vault, url).pull()
    return result


def test_a_rejoin_does_not_wait_for_what_the_lost_server_served(team, server):  # noqa: F811
    url, db = server
    admin, bob, bob_client, between = _member_behind_two_rotations(team, url)

    _wipe(db)
    _forget_server_cache()
    assert not reseed_server(admin, url, PASSWORD)["conflicts"]
    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]
    _client(admin, url).push()
    # The reseeded server holds no copy of some of them (a withdrawn envelope
    # is not sent again): nothing can bring those in.
    gone = set(between) - {o["id"] for o in db._storage["vault_objects"]}
    assert gone and all(between[i]["object_type"] == "envelope" and between[i]["is_deleted"] for i in gone), [
        (between[i]["object_type"], between[i]["is_deleted"]) for i in gone]

    result = _pull_accepting_new_keys(bob, url)

    assert not result.get("held_for_retired_key"), result
    assert not _waiting(bob), _waiting(bob)
    assert not bob.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)
    # The admin's key change is still asked about, not taken silently: the
    # pin moved only with the confirmation above.
    pinned = bob.db.fetchone("SELECT signing_pk FROM known_keys WHERE user_id = ?",
                             (admin.db.get_meta("user_id"),))
    assert bytes(pinned["signing_pk"]) == bytes(admin.keypair.signing_pk)


def _admin_behind_the_members_key_change(team, url, behind=None, backups=None):  # noqa: F811
    """Bob rotates twice and writes into the shared folder between; the
    admin's device ``behind`` (default: its only one) holds back what Bob
    signed since. Returns it and the item Bob wrote. ``backups`` gets the
    server's database from before the rotations."""
    db, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    ops = next(n["id"] for n in admin.list_nodes() if n["name"] == "Ops")
    revocation.grant_member(admin, client, bob.db.get_meta("user_id"), ops, "write",
                            confirm_fingerprint=lambda _fp: True)
    bob_client.pull()
    # Every device of the admin pins Bob's first key with what he wrote.
    bob.create_entry(ops, "written before the rotations", [])
    assert bob_client.push()["accepted"]
    client.pull()
    if behind is not None:
        _client(behind, url).pull()
    if backups is not None:
        backups.append(copy.deepcopy(db._storage))
    bob_client = _rotate(bob, bob_client, url)
    bob_client.push()
    # The admin's first device seals the folder's key to Bob's new key.
    client.pull()
    client.push()
    bob_client.pull()
    between = bob.create_entry(ops, "written between the rotations", [])
    assert between in {a["id"] for a in bob_client.push()["accepted"]}
    bob_client = _rotate(bob, bob_client, url)
    bob_client.push()
    device = behind if behind is not None else admin
    device_client = _client(device, url)
    assert device_client.pull().get("key_changes")
    assert between in (device.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META) or {})
    return device, between


def test_the_reseeding_device_finishes_behind_a_members_key_change(team, server):  # noqa: F811
    """The device that reseeds held back what a member signed: the emptied
    server does not know the member before its rejoin, so the copies of the
    lost server did not verify and refused the reseed's closing pull, and
    every pull after it."""
    url, db = server
    _, admin, _client_, bob, _bob_client = team
    _device, between = _admin_behind_the_members_key_change(team, url)

    _wipe(db)
    _forget_server_cache()
    assert not reseed_server(admin, url, PASSWORD)["conflicts"]

    assert not _waiting(admin), _waiting(admin)
    assert pending_states.reseed_state(admin.db) is None
    _client(admin, url).pull()
    assert not rejoin_server(bob, url, PASSWORD)["conflicts"]
    result = _client(admin, url).pull()
    assert not result.get("held_for_retired_key"), result
    assert "held_for_retired_key" not in _waiting(admin)


def test_a_full_resync_holds_only_what_the_server_still_serves(team, server, tmp_path):  # noqa: F811
    """The admin's second device takes the full resync its pull asks for
    after the first one reseeded. The retired-key hold was already the
    snapshot's; what waited for a key change was judged again on the next
    pull and refused it (the member is not back yet), and no full resync
    helped."""
    from sezam import cli
    from tests.test_integration_client_server import _vault

    url, db = server
    _, admin, _client_, bob, _bob_client = team
    second = _vault(tmp_path / "admin2", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    try:
        _device, between = _admin_behind_the_members_key_change(team, url, behind=second)
        # The first device is not behind: it accepted Bob's keys.
        _pull_accepting_new_keys(admin, url)
        assert not _waiting(admin), _waiting(admin)

        _wipe(db)
        _forget_server_cache()
        assert not reseed_server(admin, url, PASSWORD)["conflicts"]
        second_client = _client(second, url)
        second_client.full_resync(confirmed=True)

        # The pull after it is not refused over a copy only the lost server had.
        result = _client(second, url).pull()
        assert not result.get("held_for_retired_key") and not result.get("held_for_key_change"), result
        assert not _waiting(second), _waiting(second)
    finally:
        second.lock()


def test_a_restored_copy_does_not_judge_again_what_the_server_served_before_it_went_back(
        team, server, tmp_path):  # noqa: F811
    """The third way to checkpoint 0: the server went back to a backup from
    before the member's rotations, the device took the full resync, and the
    user restores the copy that resync saved ('sezam restore PATH'). It syncs
    from scratch (snapshots._forget_server_that_went_back) with the holds it
    was saved with; the item written between the rotations, which the
    restored server lost, waited as held_for_retired_key."""
    from sezam import cli
    from sezam.vault.crud import Vault
    from sezam.vault.snapshots import install_staged, stage_file
    from tests.test_integration_client_server import _vault
    from tests.test_rollback_commit_token_sm7 import _restore

    url, db = server
    second = _vault(tmp_path / "admin2", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    backups: list = []
    _device, between = _admin_behind_the_members_key_change(team, url, behind=second, backups=backups)
    _restore(db, backups[0])
    _forget_server_cache()
    assert _client(second, url).pull().get("rollback_warning")
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()
    _client(second, url).full_resync(confirmed=True, dirty_export_path=export)
    # The full resync holds only what the server serves: nothing waits for a key change.
    assert "held_for_key_change" not in _waiting(second), _waiting(second)
    vault_dir = second.db.path.parent
    second.lock()

    install_staged(vault_dir, stage_file(vault_dir, export, "copy"))
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    try:
        assert between in (restored.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META) or {})
        assert between not in {o["id"] for o in db._storage["vault_objects"]}
        result = _client(restored, url).pull()
        assert not result.get("held_for_retired_key") and not result.get("held_for_key_change"), result
        assert not _waiting(restored), _waiting(restored)
    finally:
        restored.lock()

