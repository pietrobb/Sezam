"""R13 int10-e2 (merge review B, B1): an item under the lost key stops no desktop.

The admin removes Carol on the page (K1 to K2), Dave writes an item under K2
and the server is restored from before the removal. Dave does what his desktop
tells him, the full resync and 'sezam restore': his item is on the server
under K2, and K2 is not (a member sends no folder key).

On 1fedb22 the admin's desktops then sent nothing any more. The re-key over
the lost key (restore-2) met the item, whose key they do not hold, and raised
'Cannot decrypt entry ...; re-key rolled back' on every sync, so their work in
other folders stayed too. The item stays on the key it names now, as any item
that cannot be sealed again (DECISIONS.md D5, item 3), and comes along when a
device that holds K2 syncs.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_lost_key import story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _grant, _key, _on_server, _pw, _reads, _restored, _resync, _revoke
from tests.test_r13_saved_copy_restores_in_one_step import _restore_with_cli
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


def _daves_item_is_back_without_its_key(story, monkeypatch, below: bool = False) -> str:  # noqa: F811
    """His item; ``below``: in a subfolder he made after the removal too."""
    team, dave = story.team, story.team.vaults["dave"]
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    lost_key = _key(team)
    _sync(dave, team.url)
    folder = dave.create_node("Sub", team.folder, create_dek=False) if below else team.folder
    item = dave.create_entry(folder, "d2", _pw("after the removal"))
    _sync(dave, team.url)
    _restored(team, backup)
    resynced = _client(dave, team.url).full_resync(confirmed=True)
    team.vaults["dave"] = _restore_with_cli(dave, Path(resynced["saved_to"]), monkeypatch)
    _sync(team.vaults["dave"], team.url)
    assert _key(team) == lost_key and _on_server(team, item) and not _on_server(team, lost_key)
    return item


def _new_laptop(team):
    new = _vault(team.tmp_path / "new-laptop", "admin")
    cli._server_connect_flow(team.url, new, PASSWORD)
    _sync(new, team.url)
    return new


@pytest.mark.parametrize("below", [False, True])
@pytest.mark.parametrize("dave_comes_back", [True, False])
@pytest.mark.parametrize("first", ["laptop", "laptop after a resync", "new laptop"])
def test_the_admins_desktops_sync_and_a_later_removal_completes(
        story, monkeypatch, first, dave_comes_back, below):  # noqa: F811
    team = story.team
    item = _daves_item_is_back_without_its_key(story, monkeypatch, below)
    if first == "new laptop":
        new = _new_laptop(team)
    elif first == "laptop after a resync":
        _resync(team, team.laptop)
    other = team.laptop.create_entry(team.laptop.create_node("Other"), "other", _pw("other"))
    _sync(team.laptop, team.url)
    assert _on_server(team, other)
    assert _on_server(team, _key(team)), "the folder has a key again"
    if first != "new laptop":
        new = _new_laptop(team)
    dave = team.vaults["dave"]
    if dave_comes_back:
        for vault in (dave, team.laptop, new):
            _sync(vault, team.url)
        for vault in (dave, team.laptop, new):
            assert _reads(vault, item) == "after the removal"

    _revoke(team, team.laptop, "dave")
    assert teamlog.may_seal(_state(team.db), team.folder) and _on_server(team, _key(team))
    for vault in (team.laptop, new):
        _sync(vault, team.url)
        assert _reads(vault, team.x) == "v1"
        if dave_comes_back:
            assert _reads(vault, item) == "after the removal"
        assert not pending_states.rekey_batch(vault.db)


def test_a_key_the_log_lists_for_another_folder_still_stops_the_re_key(story, monkeypatch):  # noqa: F811
    """What names a key that was never the folder's is no item of its re-key."""
    team = story.team
    other = team.laptop.create_node("G")
    _client(team.laptop, team.url).push()
    _grant(team, team.laptop, "carol", other)
    _sync(team.laptop, team.url)
    backup = copy.deepcopy(team.db._storage)
    story.admin.go()
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _resync(team, team.vaults["dave"])
    client = _client(team.laptop, team.url)
    client.full_resync(confirmed=True)
    log = _state(team.db)
    lost, of_g = (teamlog.current_key(log, folder) for folder in (team.folder, other))
    assert not team.laptop.opens_key(lost) and not team.laptop.opens_key(of_g)

    def names(key: str) -> None:
        row = team.laptop.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (team.x,))
        meta = bytearray(row["encrypted_meta"])
        meta[3:29] = key.encode()
        team.laptop.db.execute("UPDATE entries SET encrypted_meta = ? WHERE id = ?", (bytes(meta), team.x))
    names(of_g)
    with pytest.raises(RuntimeError, match="re-key rolled back"):
        revocation.finish_lost_key_rekeys(team.laptop, client)
    names(lost)
    assert revocation.finish_lost_key_rekeys(team.laptop, client)


def test_an_item_that_does_not_open_stays_on_the_key_it_names(story, monkeypatch):  # noqa: F811
    """A key this device holds is no key it waits for: the item keeps it by name.
    (Without the pull that ends a push, which writes the name again.)"""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _resync(team, team.vaults["dave"])
    client = _client(team.laptop, team.url)
    client.full_resync(confirmed=True)
    first_key = _state(team.db).folders[team.folder][0][0]
    team.laptop.db.execute("UPDATE entries SET encrypted_data = ? WHERE id = ?", (b"corrupt", team.x))
    monkeypatch.setattr(client, "_closing_pull", lambda _resp: False)
    assert revocation.finish_lost_key_rekeys(team.laptop, client)
    row = team.laptop.db.fetchone("SELECT dek_id FROM entries WHERE id = ?", (team.x,))
    assert row["dek_id"] == first_key != _key(team)
