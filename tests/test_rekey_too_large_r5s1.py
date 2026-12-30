"""Review d150605 S1: a re-key with an item over the server's 1 MiB limit.

An entry saved before the per-entry size check (526419e #1) could be over
the server's 1 MiB limit per object. Re-keying its folder made an atomic
batch the server never takes: every push raised SyncUnitTooLarge, so no
other change went out, and in finish_queued_revocations the error stopped
the whole queue - the next revoked member was never re-keyed. Now (R13
rekey-net) the re-key goes out without that item, which stays on its old key
and is named.
"""

from __future__ import annotations

import os

from click.testing import CliRunner

from sezam.vault import oplock, pending_states
from sezam import cli
from sezam.vault import crud
from sezam.vault.rekey_net import stay_lines
from sezam.vault.revocation import finish_queued_revocations, queued_revocations
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    _client,
    server,
)
from tests.test_revoke_second_member_8b import _admin_with_two_members, _envelopes_live


def _big_entry_in_bobs_folder(admin, bob_id, monkeypatch):
    """An entry over 1 MiB, as one saved before the per-entry check."""
    folder = admin.db.fetchone(
        "SELECT n.id FROM nodes n JOIN access_envelopes a ON a.dek_id = n.dek_id "
        "WHERE a.user_id = ?", (bob_id,)
    )["id"]
    with monkeypatch.context() as patched:
        patched.setattr(crud, "require_syncable_entry", lambda *a: None)
        return admin.create_entry(
            folder, "huge-note", [{"key": "note", "value": os.urandom(600 * 1024).hex()}]
        )


def _setup(url, db, tmp_path, monkeypatch):
    admin, bob_id, carol_id = _admin_with_two_members(url, db, tmp_path, monkeypatch)
    big = _big_entry_in_bobs_folder(admin, bob_id, monkeypatch)
    client = _client(admin, url)
    client.push()  # the big entry stays local (over the limit)
    # S6: a logged member is revoked on the server by a signed member.remove.
    client.queue_team_changes([("member.remove", {"user_id": bob_id}), ("member.remove", {"user_id": carol_id})])
    client.flush_team_log()
    return admin, client, bob_id, carol_id, big


def test_a_too_large_item_stops_no_re_key_and_the_queue_goes_on(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """R13 rekey-net (D5 item 3): bob's re-key was refused for the item, so bob
    kept a live envelope of the folder's current key until it was shortened."""
    url, db = server
    admin, client, bob_id, carol_id, big = _setup(url, db, tmp_path, monkeypatch)
    with oplock.exclusive(admin.db.path):  # INV-6
        pending_states.set_revocation_queue(admin.db, [bob_id, carol_id])

    assert finish_queued_revocations(admin, client) == {bob_id: 1, carol_id: 1}
    assert not _envelopes_live(db, carol_id) and not _envelopes_live(db, bob_id)
    assert queued_revocations(admin) == []
    # Never sent, so no removed member holds it: the sender names it (package 3.2), on every push.
    assert [(c["id"], c["error"]) for c in client.push()["conflicts"]] == [
        (big, "exceeds the server's 1 MiB limit per object")]
    assert stay_lines(admin.db) == []
    assert admin.read_entry(big)["fields"][0]["key"] == "note"


def test_an_old_too_large_rekey_batch_goes_out_without_its_items(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    admin, client, bob_id, _carol_id, big = _setup(url, db, tmp_path, monkeypatch)
    # A batch made before the check (as old versions did).
    with monkeypatch.context() as patched:
        patched.setattr(crud, "stays_because", lambda *a, **k: None)
        patched.setattr(crud, "payload_too_large", lambda size: False)
        admin.rekey_after_revocation(bob_id)
    assert big in pending_states.rekey_batch(admin.db)["object_ids"]
    other = admin.db.fetchone(
        "SELECT id FROM nodes WHERE id NOT IN "
        "(SELECT n.id FROM nodes n JOIN access_envelopes a ON a.dek_id = n.dek_id "
        "WHERE a.user_id = ?) AND parent_id IS NULL", (bob_id,)
    )["id"]
    new_entry = admin.create_entry(other, "made-meanwhile", [{"key": "password", "value": "x"}])

    result = client.push()

    assert any(a["id"] == new_entry for a in result["accepted"])
    assert [c["id"] for c in result["conflicts"]] == [big]
    assert not pending_states.rekey_batch(admin.db)  # before: it waited for 'sezam abandon-rekey'
    assert not _envelopes_live(db, bob_id)
    assert CliRunner().invoke(cli.main, ["push"]).exit_code == 0
