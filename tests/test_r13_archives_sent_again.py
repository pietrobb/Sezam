"""R13 I11 (operator rule x1): a key sent again after a restore brings its archive.

The laptop's re-keys of folder F (K1 to K2, K2 to K3) are lost with a restored
server. Its full resync sent the folder's current key again and dropped the
archives of those re-keys and the keys between. Once somebody else was removed,
a member who had joined after the backup and was not back yet had no envelope
on the next key, and no admin device sealed her one: a re-key without its
archive may be a removal the server hides (lost grant D). She was shut out of F.

The archives go back with the keys, and say whom each re-key removed: a member
who is out, or whom only a log that lost their removal lets in, still gets none.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_grant_key_rules import TO_BOB, _seals
from tests.test_r13_removal_unnamed import _removed_and_let_in_again
from tests.test_r13_restore_lost_key import _comes, story  # noqa: F401  (fixture)
from tests.test_r13_restore_meets_grant_key import _levels
from tests.test_r13_restore_requeued_rekey import _grant, _key, _pw, _reads, _resync, _restored, _revoke
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.test_team_log_desktop import _forget_server_cache


def _keys(team) -> list[str]:
    return [key for key, _author in _state(team.db).folders[team.folder]]


def _served(team, object_type) -> list[dict]:
    return [o for o in team.db._storage["vault_objects"] if o["object_type"] == object_type and not o["is_deleted"]]


def _archived(team) -> set[str]:
    """The keys of F whose re-key's archive the server holds."""
    return {o["parent_ref"] for o in _served(team, "dek_archive")} & set(_keys(team))


def _loses(team, *keys, only_archives=False) -> None:
    """The server never got (a cut push), or lost, these keys of F with their archives."""
    team.db._storage["vault_objects"][:] = [
        o for o in team.db._storage["vault_objects"]
        if not (o["object_type"] == "dek_archive" and o["parent_ref"] in keys or o["id"] in keys and not only_archives)]


def _new_laptop(team, name="new-laptop", username="admin"):
    new = _vault(team.tmp_path / name, username)
    cli._server_connect_flow(team.url, new, PASSWORD)
    _sync(new, team.url)
    return new


def _the_log_is_lost(team) -> None:
    team.db._storage["team_log"] = copy.deepcopy(team.backup["team_log"])
    for user in team.db._storage["users"]:
        user["status"] = "active"
    _forget_server_cache()


def _erin_joins(story, tmp_path, monkeypatch):  # noqa: F811
    team = story.team
    team.ids["erin"], team.vaults["erin"] = _join(
        team.url, _client(team.laptop, team.url), tmp_path, monkeypatch, "erin")
    _grant(team, team.laptop, "erin", team.folder)
    _sync(team.laptop, team.url)


@pytest.fixture
def lost(story, tmp_path, monkeypatch):  # noqa: F811
    """Eve writes F. After the backup Erin joined it, and the laptop removed
    Carol, then Eve (K1 to K2 to K3). The server is restored; the laptop's
    full resync is the first to come, then Dave and the page."""
    team = story.team
    _grant(team, team.laptop, "eve", team.folder)
    for vault in (team.laptop, team.second):
        _sync(vault, team.url)
    team.backup = copy.deepcopy(team.db._storage)
    _erin_joins(story, tmp_path, monkeypatch)
    for name in ("carol", "eve"):
        _revoke(team, team.laptop, name)
    for vault in (team.laptop, team.vaults["dave"], team.vaults["erin"]):
        _sync(vault, team.url)
    team.keys = _keys(team)
    _restored(team, team.backup)
    for who in ("laptop", "dave", "page"):
        _comes(story, who)
    assert _keys(team) == team.keys and len(team.keys) == 3
    return story


def _erin_is_back_and_well(story) -> None:  # noqa: F811
    team, erin = story.team, story.team.vaults["erin"]
    assert _levels(team, "erin") == ["write"]
    _resync(team, erin)
    later = erin.create_entry(team.folder, "later", _pw("later"))
    _sync(erin, team.url)
    assert _reads(erin, team.x) == "v1"
    assert {"x": "v1", "later": "later"}.items() <= story.admin.go().items()
    assert later in {o["id"] for o in _served(team, "entry")}


@pytest.mark.parametrize("remover, sealer", [
    ("laptop", "page"), ("page", "laptop"), ("page", "page"), ("second", "new laptop"),
])
def test_a_member_who_joined_after_the_backup_gets_the_next_key(lost, remover, sealer):
    team = lost.team
    if remover == "page":
        lost.admin.remove("dave")
    else:
        _comes(lost, remover)
        _revoke(team, getattr(team, remover), "dave")
    assert _levels(team, "erin") == []
    rejoin_server(team.vaults["erin"], team.url, PASSWORD)
    _comes(lost, sealer)
    _erin_is_back_and_well(lost)
    for name in ("carol", "dave", "eve"):
        assert _levels(team, name) == [] and not team.vaults[name].opens_key(_key(team))
    assert _archived(team) == set(_keys(team)[1:])


@pytest.mark.parametrize("missing", ["the archives", "an earlier key", "the current key"])
@pytest.mark.parametrize("who", ["laptop", "second"])
def test_what_a_cut_push_did_not_bring_goes_with_the_next_resync(lost, who, missing):
    """A push goes in parts, archives last: one cut in between, and the same
    resync once more, or that of the admin's other device, which holds them."""
    team = lost.team
    for name in ("second", "laptop"):
        _comes(lost, name)
    if missing == "the archives":
        _loses(team, *team.keys, only_archives=True)
        assert not _archived(team)
    else:
        _loses(team, team.keys[1 if missing == "an earlier key" else 2])
    _comes(lost, who)
    assert _archived(team) == set(team.keys[1:])
    assert set(team.keys) <= {o["id"] for o in _served(team, "dek")}
    vault = getattr(team, who)
    assert _client(vault, team.url).push()["conflicts"] == []
    assert _reads(vault, team.x) == "v1"


def test_a_lowered_member_keeps_what_the_log_gives_and_nobody_is_removed(story):  # noqa: F811
    """The re-key's archive carries the tag of the member it lowered, and the
    restored server holds her envelope of the key before it live again."""
    team = story.team
    _sync(team.second, team.url)
    backup = copy.deepcopy(team.db._storage)
    _grant(team, team.laptop, "carol", team.folder, "read")
    _sync(team.laptop, team.url)
    keys = _keys(team)
    _restored(team, backup)
    for who in ("laptop", "new laptop", "second", "page", "laptop"):
        _comes(story, who)
    assert _keys(team) == keys and len(keys) == 2 and _archived(team) == {keys[1]}
    assert _levels(team, "carol") == ["read"] and _levels(team, "dave") == ["write"]
    assert all(_state(team.db).members[team.ids[name]].active for name in ("carol", "dave"))
    assert [pending_states.revocation_queue(v.db) for v in (team.laptop, team.second)] == [[], []]


@pytest.mark.parametrize("who", ["new page", "new laptop"])
def test_the_archives_name_the_removed_after_the_log_is_lost_too(lost, who):
    """Later the server loses its team log alone: Carol and Eve are back in
    it. The next re-key would seal to them; rule P asks for their removal
    first, by the archives, whose keys the log does not name (K2 was sent
    again without its folder: it is no longer the folder's key)."""
    team = lost.team
    _the_log_is_lost(team)
    if who == "new page":
        page = lost.page("new-page")
        said = page.tab.do("revoke", user_id=team.ids["dave"], confirm=True)["error"]
        assert "rekey_removed_is_back" in said
    else:
        new = _new_laptop(team)
        with pytest.raises(revocation.RekeyPending, match="again first"):
            _revoke(team, new, "dave")
    assert set(_keys(team)) <= set(team.keys)  # no key was made for them


@pytest.mark.parametrize("server_lost", ["everything", "what is after the backup"])
def test_a_replaced_key_is_nobodys_audit_key(lost, server_lost):
    """A replaced key goes again without its folder. A new desktop took it for
    an audit key: a removed member may hold it."""
    team = lost.team
    if server_lost == "everything":
        _wipe(team.db)
        reseed_server(team.laptop, team.url, PASSWORD)
        _sync(team.laptop, team.url)
        assert _archived(team) == set(team.keys[1:])
    new = _new_laptop(team)

    def labels() -> list[str]:
        return [new.db.fetchone("SELECT scope FROM deks WHERE id = ?", (key,))["scope"] for key in team.keys]

    assert labels() == ["folder"] * 3
    new.db.execute("UPDATE deks SET scope = 'audit' WHERE id = ?", (team.keys[1],))  # by a desktop before I11
    _resync(team, new)
    assert labels() == ["folder"] * 3


def test_the_admin_is_told_why_no_key_went(lost, caplog):
    """The archive is nowhere: she may have been removed, and nobody says she was."""
    team = lost.team
    _revoke(team, team.laptop, "dave")
    _loses(team, team.keys[1], only_archives=True)
    rejoin_server(team.vaults["erin"], team.url, PASSWORD)
    caplog.clear()
    _new_laptop(team)
    assert _levels(team, "erin") == []
    line = next(r.getMessage() for r in caplog.records if r.getMessage().startswith(team.ids["erin"]))
    assert "may have been them" in line and "was removed" not in line
    assert f"'sezam grant-access {team.ids['erin']} {team.folder} --write'" in line
    _grant(team, team.laptop, "erin", team.folder)
    _sync(team.laptop, team.url)
    _erin_is_back_and_well(lost)


def test_the_admin_is_told_of_a_removal_that_is_known(lost, caplog):
    """The log records that Dave was removed, and let in again since."""
    team = lost.team
    _removed_and_let_in_again(team)
    team.db._storage["vault_objects"][:] = [
        o for o in team.db._storage["vault_objects"]
        if not (o["object_type"] == "envelope" and o["target_user_id"] == team.ids["dave"])]
    caplog.clear()
    _new_laptop(team)
    line = next(r.getMessage() for r in caplog.records if r.getMessage().startswith(team.ids["dave"]))
    assert "was removed from the team before" in line and _levels(team, "dave") == []
    assert f"'sezam grant-access {team.ids['dave']} {team.folder} --write'" in line


NOWHERE = """
    unwrapDEK = bytes => Uint8Array.from(bytes);
    state.kekDekIds = [ids.K1, K2, K3, K4];
    const sentAgain = (id, made, ofUser) => {  // `id` names no folder; its archive opens to the key `made` fills
        put(rec(id, 'dek', null, ids.A, null));
        put(rec(removalArchiveId(id, key(id === K2 ? 2 : 4), ofUser, sodium), 'dek_archive', id, ids.A, null,
            { payload: Buffer.from(key(made)).toString('base64') }));
    };
"""


@pytest.mark.parametrize("case, sealed", [
    ("sentAgain(K2, 1, ids.C)", True),
    ("sentAgain(K2, 1, ids.B)", False),
    # K4: a key the log does not name (it was lost since). It replaced K3 here, or a key of some other folder.
    ("sentAgain(K4, 3, ids.B)", False),
    ("sentAgain(K4, 9, ids.B)", True),
])
def test_the_page_reads_the_archive_of_a_key_that_names_no_folder(case, sealed):
    assert _seals(NOWHERE + case) == (TO_BOB if sealed else [])


def test_an_interim_admins_resync_sends_no_archive(story):  # noqa: F811
    """Dave was the admin, re-keyed F and handed the role back; the server
    takes archives from the admin only, and his push says nothing of them."""
    team, dave = story.team, story.team.vaults["dave"]
    backup = copy.deepcopy(team.db._storage)
    hand_over_admin(team.laptop, _client(team.laptop, team.url), team.ids["dave"], lambda _f: True)
    _sync(dave, team.url)
    _revoke(team, dave, "carol")
    hand_over_admin(dave, _client(dave, team.url), team.laptop.db.get_meta("user_id"), lambda _f: True)
    _sync(dave, team.url)
    assert teamlog.may_hold_key(_state(team.db), team.ids["dave"], _key(team))
    _restored(team, backup)
    _comes(story, "dave")
    sent = _client(dave, team.url).push()
    assert not [c for c in sent["conflicts"] if c.get("error") == "admin only"], sent


def test_the_way_out_where_a_new_admin_has_only_the_page(story, tmp_path, monkeypatch, caplog):  # noqa: F811
    """A limit (docs/ZNAME_OBMEDZENIA.md). The former admin made the lost K2,
    and may send no archive any more. No device of the new admin has it (I15:
    one that had it would send it): their page cannot tell whom that re-key
    removed, and gives Erin nothing. A desktop of theirs says how."""
    team, dave = story.team, story.team.vaults["dave"]
    backup = copy.deepcopy(team.db._storage)
    _erin_joins(story, tmp_path, monkeypatch)
    _revoke(team, team.laptop, "carol")
    _sync(dave, team.url)
    hand_over_admin(team.laptop, _client(team.laptop, team.url), team.ids["dave"], lambda _f: True)
    for vault in (dave, team.vaults["erin"]):
        _sync(vault, team.url)
    dave.db.execute("DELETE FROM dek_archive")
    _restored(team, backup)
    for vault in (dave, team.laptop, dave):
        _resync(team, vault)
        _sync(vault, team.url)
    rejoin_server(team.vaults["erin"], team.url, PASSWORD)
    page = story.page("dave-page", "dave")
    page.step("founder", open=True, fingerprint=team.laptop.keypair.fingerprint)
    for _ in range(2):
        page.go()
    assert _levels(team, "erin") == []
    new = _new_laptop(team, "daves-new-desktop", "dave")
    assert f"'sezam grant-access {team.ids['erin']} {team.folder} --write'" in caplog.text
    _grant(team, new, "erin", team.folder)
    _sync(new, team.url)
    assert _levels(team, "erin") == ["write"]
    _resync(team, team.vaults["erin"])
    assert _reads(team.vaults["erin"], team.x) == "v1"
