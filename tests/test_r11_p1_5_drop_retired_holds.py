"""R11-P1-5 (review 11 of de4a8891): the way out of ``held_for_retired_key``
was 'sezam pull --full-resync', which takes the server's state over and
leaves this device's unsent work only in a saved copy (rule b). A server that
keeps serving a copy a retired key signed could so force the loss of work
(SyncMachine 11041204, TeamLogMachine 20261204: a change lost without a
conflict). The way out now drops only what is held back; unsent work stays
queued and goes out on the next push.
"""

from __future__ import annotations

from sezam.vault import outbox, pending_states
from tests.test_archived_key_bound_v4 import _bob_desktop, _forge_envelope, _held_back, _rotated_team
from tests.test_grant_folder_access import team  # noqa: F401  (fixture)
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review_web import pytestmark  # noqa: F401


def _queued_writes(vault) -> set[str]:
    return {row["object_id"] for row in vault.db.fetchall(
        "SELECT object_id FROM outbox WHERE kind = ?", (outbox.WRITE,))}


def test_drop_retired_key_holds_keeps_unsent_work(team, monkeypatch, tmp_path):  # noqa: F811
    url, db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk = _rotated_team(team, monkeypatch)
    bob, client = _bob_desktop(tmp_path, url)
    try:
        client.pull()
        mine = bob.create_personal_folder("Mine")
        entry = bob.create_entry(mine, "wifi", [{"key": "password", "value": "unsent", "sensitive": True}])
        unsent = _queued_writes(bob)
        assert entry in unsent
        # The server keeps serving what the leaked, retired key signed.
        forged = _forge_envelope(db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk)
        _held_back(bob, client.pull(), forged)

        [state] = [s for s in pending_states.pending_states(bob) if s.key == "held_for_retired_key"]
        assert "--drop-held" in state.drop and "--full-resync" not in state.drop, state

        assert client.drop_retired_key_holds() == 1
        assert not bob.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META)
        assert "held_for_retired_key" not in {s.key for s in pending_states.pending_states(bob)}
        assert _queued_writes(bob) == unsent
        assert bob.read_entry(entry)["fields"][0]["value"] == "unsent"

        # The next pull does not hold it again, and the work goes out.
        assert not client.pull().get("held_for_retired_key")
        client.push()
        assert entry in {o["id"] for o in db._storage["vault_objects"]}
        assert not _queued_writes(bob)
    finally:
        bob.lock()
