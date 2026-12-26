"""R13 int10-d: restore-2 and lost grant D (grant-key) together (D4 (1), (2)).

restore-2: the page's removal goes without the envelopes of a member who has
not rejoined, and a folder whose key K2 the server lost gets K3 from K1.
Grant-key: an admin device, or the page, seals a folder's key to the member
the log lets read it and who has none, never to one a removal was made for.
"""

from __future__ import annotations

import copy

import pytest

from sezam import teamlog
from sezam.vault import trash
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_common import TofuKeyChangeError
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_lost_key import ALL, _comes, story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _grant, _key, _on_server, _pw, _reads, _resync, _restored
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join, _rotate
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


def _levels(team, name) -> list[str]:
    """Of the live envelopes on F's current key the server holds for ``name``."""
    key = _key(team)
    return sorted(o["access_level"] for o in team.db._storage["vault_objects"]
                  if o["object_type"] == "envelope" and o["target_user_id"] == team.ids[name]
                  and o["parent_ref"] == key and not o["is_deleted"])


@pytest.mark.parametrize("level", ["read", "write"])
def test_with_only_the_page_the_member_gets_the_key_after_he_rejoins(story, level):  # noqa: F811
    """The laptop reseeded the server and is gone. The page removes Carol
    before Dave's 'sezam server rejoin'; nobody but the page seals him F's new
    key, once."""
    team, dave = story.team, story.team.vaults["dave"]
    if level == "read":
        _grant(team, team.laptop, "dave", team.folder, "read")
        for vault in (team.laptop, dave):
            _sync(vault, team.url)
    _wipe(team.db)
    reseed_server(team.laptop, team.url, PASSWORD)
    story.admin.go()
    story.admin.remove("carol")
    story.admin.go()
    assert _levels(team, "dave") == []

    assert rejoin_server(dave, team.url, PASSWORD)["conflicts"] == []
    story.admin.go()
    assert _levels(team, "dave") == [level]
    story.admin.go()
    assert _levels(team, "dave") == [level] and _levels(team, "carol") == []
    _sync(dave, team.url)
    assert _reads(dave, team.x) == "v1" and dave.opens_key(_key(team))
    if level == "write":
        later = dave.create_entry(team.folder, "later", _pw("later"))
        _sync(dave, team.url)
        assert _on_server(team, later) and story.admin.go()["later"] == "later"
    assert not team.vaults["carol"].opens_key(_key(team))


@pytest.mark.parametrize("sealer", ["page", "new page", "laptop", "new laptop"])
def test_a_member_who_joined_after_the_backup_gets_the_key_made_over_the_lost_one(  # noqa: F811
        story, tmp_path, monkeypatch, sealer):
    """Erin got F after the backup; the page removed Carol (K1 to K2). The
    restored server has neither K2 nor Erin's account, so K3 goes without her
    envelope. K2's archive never comes again: it holds nobody's key back, and
    Carol, whom the log removed, gets none."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    team.ids["erin"], erin = _join(team.url, _client(team.laptop, team.url), tmp_path, monkeypatch, "erin")
    _grant(team, team.laptop, "erin", team.folder)
    for vault in (team.laptop, erin):
        _sync(vault, team.url)
    story.admin.go()
    story.admin.remove("carol")
    lost_key = _key(team)
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    story.admin.go()
    assert _key(team) != lost_key and _on_server(team, _key(team)) and _levels(team, "dave") == ["write"]
    assert _levels(team, "erin") == []

    rejoin_server(erin, team.url, PASSWORD)
    for _ in range(2):
        _comes(story, sealer)
        assert _levels(team, "erin") == ["write"]
    assert _levels(team, "carol") == []
    _resync(team, erin)
    later = erin.create_entry(team.folder, "later", _pw("later"))
    _sync(erin, team.url)
    assert _reads(erin, team.x) == "v1" and _on_server(team, later)
    assert (ALL | {"later": "later"}).items() <= story.admin.go().items()
    assert teamlog.may_seal(_state(team.db), team.folder)


@pytest.mark.parametrize("rotates", ["before", "after"])
@pytest.mark.parametrize("sealer", ["page", "laptop"])
def test_and_for_an_identity_she_rotated(story, tmp_path, monkeypatch, sealer, rotates):  # noqa: F811
    """The same after Erin rotated her identity, before K3 is sealed to her or
    after it: I7 withholds it only from who is back by a log that lost their removal."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    team.ids["erin"], erin = _join(team.url, _client(team.laptop, team.url), tmp_path, monkeypatch, "erin")
    _grant(team, team.laptop, "erin", team.folder)
    for vault in (team.laptop, erin):
        _sync(vault, team.url)
    story.admin.go()
    story.admin.remove("carol")
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    story.admin.go()
    rejoin_server(erin, team.url, PASSWORD)

    def admin_comes(name) -> None:
        if sealer == "page":  # an open one takes no pull with her new signature: the admin signs in again
            story.page(name).go()
            return
        try:
            _comes(story, "laptop")
        except TofuKeyChangeError as change:  # the admin confirms her new fingerprint
            _client(team.laptop, team.url).confirm_tofu_key_change(change, change.new_fingerprint)
            _comes(story, "laptop")

    if rotates == "after":
        admin_comes("first")
        assert _levels(team, "erin") == ["write"]
    _sync(erin, team.url)
    _rotate(erin, _client(erin, team.url), team.url).push()
    _sync(erin, team.url)
    admin_comes("then")
    assert "write" in _levels(team, "erin") and _levels(team, "carol") == []
    _resync(team, erin)
    later = erin.create_entry(team.folder, "later", _pw("later"))
    _sync(erin, team.url)
    assert _reads(erin, team.x) == "v1" and _on_server(team, later)
    assert not team.vaults["carol"].opens_key(_key(team))


@pytest.mark.parametrize("who", ["page", "laptop"])
def test_the_trash_of_a_deleted_folder_comes_back_under_the_key_made_over_the_lost_one(story, who):  # noqa: F811
    """F was in the trash when the backup was made (d26-sa); the laptop puts it back."""
    team = story.team
    for vault in (team.laptop, team.second):
        _sync(vault, team.url)
    team.laptop.delete_node(team.folder)
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        _sync(vault, team.url)
    story.admin.go()
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    lost_key = _key(team)
    _sync(team.vaults["dave"], team.url)
    _restored(team, backup)
    _comes(story, "dave")
    _comes(story, who)
    assert _key(team) != lost_key and _on_server(team, _key(team))
    for name in ("laptop", "second", "dave"):
        _comes(story, name)
    assert _server_object(team.db, team.folder)["is_deleted"]

    trash.restore_node(team.laptop, team.folder)
    assert _client(team.laptop, team.url).push()["conflicts"] == []
    for name in ("second", "dave"):
        _comes(story, name)
    for vault in (team.laptop, team.second, team.vaults["dave"]):
        assert [_reads(vault, item) for item in (team.x, team.c, team.y)] == list(ALL.values())
    assert ALL.items() <= story.page("fresh").go().items()
