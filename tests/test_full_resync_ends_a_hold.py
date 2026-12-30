"""An item is held back while its writer's new keys wait for the user's yes.

A pull does not send such an item twice, so the device keeps it aside and
judges it again. If the server is put back to a backup that lacks the item, and
the user takes the server's state, it must not come back out of that corner:
this device alone would show an item no other device and no server has. The
same for a saved copy of the vault that is brought back afterwards.

The team's log is the same here before and after: no old recovery is needed.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault import pending_states, revocation
from sezam.vault.crud import Vault
from sezam.vault.snapshots import install_staged, stage_file
from tests.keys_changed_elsewhere import _confirming, _pull_confirming
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_review9_team_identity import _rotate
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401
from tests.three_programs import backup_of, put_back, read


@pytest.fixture
def held(team, server):  # noqa: F811
    """Bob has new keys and wrote "lost" with them, and Anna was not asked about
    them yet. The server is back at the backup made in between."""
    url, db = server
    _, anna, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(anna, bob)
    bob_client.pull()
    ops = next(node["id"] for node in anna.list_nodes() if node["name"] == "Ops")
    revocation.grant_member(anna, client, bob.db.get_meta("user_id"), ops, "write", confirm_fingerprint=lambda _fp: True)
    bob_client.pull()
    bob.create_entry(ops, "kept", [{"key": "password", "value": "1"}])
    bob_client.push()
    client.pull()
    bob_client = _rotate(bob, bob_client, url)
    bob_client.push()
    backup = backup_of(db)
    bob_client.pull()
    lost = bob.create_entry(ops, "lost", [{"key": "password", "value": "2"}])
    assert lost in {row["id"] for row in bob_client.push()["accepted"]}
    assert _client(anna, url).pull().get("key_changes")
    assert lost in anna.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META)
    put_back(db, backup)
    assert _client(anna, url).pull().get("rollback_warning")
    return url, anna, lost


def _the_server_decides(vault, client, lost: str) -> None:
    assert not _pull_confirming(client).get("held_for_retired_key")
    assert not vault.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META)
    assert read(vault) >= {("kept", "1")} and ("lost", "2") not in read(vault)
    assert vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (lost,)) is None


def test_after_the_servers_state_nothing_comes_out_of_the_corner(held):
    url, anna, lost = held
    client = _client(anna, url)
    _confirming(lambda: client.full_resync(confirmed=True), client)
    _the_server_decides(anna, client, lost)


def test_a_saved_copy_brought_back_asks_the_server_too(held, tmp_path):
    url, anna, lost = held
    client, saved = _client(anna, url), tmp_path / "saved" / "sezam.db"
    saved.parent.mkdir()
    _confirming(lambda: client.full_resync(confirmed=True, dirty_export_path=saved), client)
    place = anna.db.path.parent
    anna.lock()
    install_staged(place, stage_file(place, saved, "copy"))
    again = Vault(place)
    again.unlock(PASSWORD)
    try:
        assert again.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META), "the copy was made before the resync"
        cli._server_connect_flow(url, again, PASSWORD)
        _the_server_decides(again, _client(again, url), lost)
    finally:
        again.lock()
