"""R13 I15 (operator rule x1): the archives of a former admin's re-keys come back too.

Dave is the admin for a while, removes Carol and re-keys folder F (K1 to K2),
hands the role back, and the laptop re-keys F again (K2 to K3). The server
takes archives from the log's admin only, and the admin's desktops sent only
those of their own re-keys (I11): after a reseed or a restore the archive under
K2 was on no server, and each full resync dropped it from one more device.
Then nobody could tell whom K2 removed, so a member the log lets read F and who
had no envelope of its key never got one. Dave could not help: he is no admin.

An admin device that opens K2 now sends it again as a key of its account, with
its archive, as it already did for a key its own writes are sealed with.
"""

from __future__ import annotations

import copy

import pytest

from sezam import teamlog
from sezam.vault import key_resend, revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.team_migration import hand_over_admin
from tests.key_changes import change_keys
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_archives_sent_again import (
    _archived, _erin_is_back_and_well, _erin_joins, _keys, _new_laptop, _served, _the_log_is_lost,
)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_lost_key import _comes, story  # noqa: F401  (fixture)
from tests.test_r13_restore_meets_grant_key import _levels
from tests.test_r13_restore_requeued_rekey import _grant, _key, _reads, _resync, _restored, _revoke
from tests.test_restore_resends_lost_keys import _restore_the_saved_copy
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


def _hands_over(team, giver, taker) -> None:
    hand_over_admin(giver, _client(giver, team.url), taker.db.get_meta("user_id"), lambda _f: True)
    _sync(taker, team.url)


@pytest.fixture
def interim(story, tmp_path, monkeypatch):  # noqa: F811
    """Eve writes F. After the backup Erin joined it, and Dave was the admin."""
    team, dave = story.team, story.team.vaults["dave"]
    _grant(team, team.laptop, "eve", team.folder)
    for vault in (team.laptop, team.second, dave):
        _sync(vault, team.url)
    team.backup = copy.deepcopy(team.db._storage)
    _erin_joins(story, tmp_path, monkeypatch)
    _hands_over(team, team.laptop, dave)
    _revoke(team, dave, "carol")
    _hands_over(team, dave, team.laptop)
    assert revocation.push_with_queued_revocations(team.laptop, _client(team.laptop, team.url))["conflicts"] == []
    for vault in (team.laptop, team.second, dave, team.vaults["erin"], team.vaults["eve"]):
        _sync(vault, team.url)
    team.keys = _keys(team)
    by = [author for _key, author in _state(team.db).folders[team.folder]]
    assert team.ids["dave"] in by and by[-1] != team.ids["dave"]
    assert _archived(team) == set(team.keys[1:])
    return story


def _erin_has_no_envelope(team) -> None:
    """The restore that lost it, or a push cut before it, left the key and the log."""
    team.db._storage["vault_objects"][:] = [
        o for o in team.db._storage["vault_objects"]
        if not (o["object_type"] == "envelope" and o["target_user_id"] == team.ids["erin"])]


def _nobody_else(team, *names) -> None:
    for name in names:
        assert _levels(team, name) == [] and not team.vaults[name].opens_key(_key(team))


@pytest.mark.parametrize("sealer", ["laptop", "page", "new laptop"])
def test_a_member_who_is_back_after_a_restore_gets_the_next_key(interim, sealer):
    """The restore is the only failure. Eve is removed before Erin is back."""
    team = interim.team
    _restored(team, team.backup)
    for who in ("laptop", "dave", "page", "second"):
        _comes(interim, who)
    assert _keys(team)[:len(team.keys)] == team.keys
    _revoke(team, team.laptop, "eve")
    rejoin_server(team.vaults["erin"], team.url, PASSWORD)
    _comes(interim, sealer)
    _erin_is_back_and_well(interim)
    _nobody_else(team, "carol", "eve")
    assert _reads(team.vaults["dave"], team.x) == "v1"
    assert _archived(team) == set(_keys(team)[1:])


@pytest.mark.parametrize("reseeder", ["laptop", "second", "second without archives"])
def test_after_a_reseed_any_admin_device_can_tell_whom_the_re_keys_removed(interim, reseeder):
    team = interim.team
    _wipe(team.db)
    vault = getattr(team, reseeder.split()[0])
    if "without" in reseeder:  # the laptop's full resync sends them
        vault.db.execute("DELETE FROM dek_archive")
    assert reseed_server(vault, team.url, PASSWORD)["conflicts"] == []
    for who in ("laptop", "second"):
        _comes(interim, who)
    for name in ("dave", "erin", "eve"):
        rejoin_server(team.vaults[name], team.url, PASSWORD)
        _sync(team.vaults[name], team.url)
    # A second loss, and only a new laptop is there.
    _erin_has_no_envelope(team)
    _new_laptop(team)
    interim.admin = interim.page("signed-in-again")
    _erin_is_back_and_well(interim)
    _nobody_else(team, "carol")
    assert _reads(team.vaults["dave"], team.x) == "v1"
    assert _client(team.vaults["dave"], team.url).push()["conflicts"] == []
    assert _archived(team) == set(_keys(team)[1:]) and set(team.keys) <= {o["id"] for o in _served(team, "dek")}


def test_two_admin_devices_send_the_same_key(interim):
    """Both took the restored server's state before either had pushed: each
    sealed K2 again for the account, and the two objects differ."""
    team = interim.team
    _restored(team, team.backup)
    for vault in (team.laptop, team.second):
        _resync(team, vault)
    for vault in (team.laptop, team.second):
        _client(vault, team.url).push()  # the second one's key is a conflict until its next pull
    for vault in (team.laptop, team.second, team.laptop):
        _sync(vault, team.url)
    for vault in (team.laptop, team.second):
        assert _client(vault, team.url).push()["conflicts"] == []
        _client(vault, team.url).pull()
        assert _reads(vault, team.x) == "v1" and all(vault.opens_key(key) for key in team.keys)
    assert _archived(team) == set(_keys(team)[1:])


def test_a_reseed_before_the_re_key_the_handover_owes(story, tmp_path, monkeypatch):  # noqa: F811
    """Dave's K2 is current when the server is lost: the reseed makes the owed
    re-key, and only then is K2 a replaced key."""
    team, dave = story.team, story.team.vaults["dave"]
    _erin_joins(story, tmp_path, monkeypatch)
    _hands_over(team, team.laptop, dave)
    _revoke(team, dave, "carol")
    hand_over_admin(dave, _client(dave, team.url), team.laptop.db.get_meta("user_id"), lambda _f: True)
    for vault in (dave, team.vaults["erin"]):
        _sync(vault, team.url)
    _client(team.laptop, team.url).pull()
    daves = _key(team)
    assert _state(team.db).folders[team.folder][-1] == (daves, team.ids["dave"])
    _wipe(team.db)
    assert reseed_server(team.laptop, team.url, PASSWORD)["conflicts"] == []
    assert _archived(team) == set(_keys(team)[1:]) and daves in _archived(team)
    _sync(team.laptop, team.url)
    for name in ("dave", "erin"):
        rejoin_server(team.vaults[name], team.url, PASSWORD)
    _comes(story, "second")
    assert _archived(team) == set(_keys(team)[1:]) and daves in _archived(team)


def test_a_saved_copy_brings_them_too(interim, tmp_path):
    """'sezam restore' of the copy the full resync saved."""
    team = interim.team
    _restored(team, team.backup)
    team.laptop = _restore_the_saved_copy(team.laptop, _client(team.laptop, team.url), team.url, tmp_path)
    _sync(team.laptop, team.url)
    assert _archived(team) == set(_keys(team)[1:]) and set(team.keys) <= set(_keys(team))


def test_the_archive_names_whom_the_former_admin_removed(interim):
    """The log is lost later and lets Carol in again: a new laptop gives her
    nothing, and no key is made for her before she is removed again."""
    team = interim.team
    _restored(team, team.backup)
    for who in ("laptop", "second"):
        _comes(interim, who)
    _the_log_is_lost(team)
    new = _new_laptop(team)
    with pytest.raises(revocation.RekeyPending, match="again first"):
        _revoke(team, new, "eve")
    assert _key(team) == team.keys[0]
    assert not any(team.vaults["carol"].opens_key(key) for key in team.keys[1:])


def test_a_former_admins_resync_takes_no_key_over(interim):
    """Dave is no admin any more: the laptop's K3, a replaced key now, whose
    archive he holds, stays another account's to him."""
    team, dave = interim.team, interim.team.vaults["dave"]
    _revoke(team, team.laptop, "eve")
    _sync(dave, team.url)
    k3 = team.keys[-1]
    assert _key(team) != k3 and dict(_state_of(dave).folders[team.folder])[k3] != team.ids["dave"]
    assert dave.db.fetchone("SELECT 1 FROM dek_archive WHERE replaced_by = ?", (k3,)) and dave.opens_key(k3)
    served = {o["id"] for o in _served(team, "dek") + _served(team, "dek_archive")}
    before = _wraps(dave)
    key_resend.take_over_archived_keys(dave.db, dave.dek_mgr, served - {k3})
    assert _wraps(dave) == before
    # As a whole: the restored server lacks K3 and its re-key.
    _restored(team, team.backup)
    _resync(team, dave)
    _client(dave, team.url).push()
    assert k3 not in {o["id"] for o in _served(team, "dek")}


def _taken_over(interim, how):
    """The laptop sent Dave's K2 as its own; his device still has his copy."""
    team, dave = interim.team, interim.team.vaults["dave"]
    _revoke(team, team.laptop, "eve")
    _sync(dave, team.url)
    mine = [key for key, author in _state_of(dave).folders[team.folder] if author == team.ids["dave"]]
    if how == "reseed":
        _wipe(team.db)
        reseed_server(team.laptop, team.url, PASSWORD)
    else:
        _restored(team, team.backup)
        if how == "restore, he was first":
            _resync(team, dave)  # and has not pushed yet
        _resync(team, team.laptop)
        _sync(team.laptop, team.url)
    owners = {o["id"]: o["owner_id"] for o in _served(team, "dek")}
    assert mine and all(owners[key] == team.laptop.db.get_meta("user_id") for key in mine)
    return team, dave, mine


@pytest.mark.parametrize("how, step", [
    ("reseed", "rejoin"), ("restore", "full resync"), ("restore, he was first", "push"),
    ("restore, he was first", "password"),
])
def test_the_former_admin_goes_on_after_the_admin_sent_his_key(interim, how, step):
    team, dave, mine = _taken_over(interim, how)
    if step == "rejoin":
        result = rejoin_server(dave, team.url, PASSWORD)
        assert result["conflicts"] == [] and not dave.db.get_meta("server_reseed")
    elif step == "full resync":
        _resync(team, dave)
    elif step == "push":
        _client(dave, team.url).push()
    elif step == "password":
        change_keys(dave, PASSWORD, "dave-new-password-1")
        assert _client(dave, team.url).push()["conflicts"] == []
    _sync(dave, team.url)
    assert _client(dave, team.url).push()["conflicts"] == []
    assert _reads(dave, team.x) == "v1" and all(dave.opens_key(key) for key in mine)


@pytest.mark.parametrize("step, identity", [("full resync", False), ("full resync", True), ("rejoin", False)])
def test_a_former_admin_changes_the_password_after_the_admin_sent_his_key(interim, step, identity):
    """The recovery in its order: the laptop first, then Dave. His copy of K2
    counted as sent, no push took it, and the change waited for it for good
    ("Atomic re-key batch is missing 2 local object(s)"), his edits with it."""
    team, dave, mine = _taken_over(interim, "reseed" if step == "rejoin" else "restore")
    if step == "rejoin":
        rejoin_server(dave, team.url, PASSWORD)
    else:
        _resync(team, dave)
    _sync(dave, team.url)
    change_keys(dave, PASSWORD, "dave-new-password-1", rotate_identity=identity)
    assert _client(dave, team.url).push()["conflicts"] == []
    _sync(dave, team.url)
    # The server's copies, from the laptop: his device opens the keys without the archives too.
    dave.db.execute("DELETE FROM dek_archive")
    for key in mine:
        dave.dek_mgr._forget_cached(key)
    assert _reads(dave, team.x) == "v1" and all(dave.opens_key(key) for key in mine)


@pytest.mark.parametrize("signer, which, stays_ours", [
    ("dave", "replaced", False), ("own", "replaced", True), ("dave", "current", True),
])
def test_which_copy_a_full_resync_leaves_to_the_other_account(interim, signer, which, stays_ours):
    """Only a replaced key another account signed. Any other copy this
    account's KEK does not open gives way to its own wrap, as before."""
    team, vault = interim.team, interim.team.laptop
    _revoke(team, vault, "eve")
    chain = _state(team.db).folders[team.folder]
    key, author = chain[-2 if which == "replaced" else -1]
    own = vault.db.get_meta("user_id")
    assert author == own
    wrap, version = _wraps(vault)[key]
    vault.db.execute("UPDATE deks SET encrypted_dek = ? WHERE id = ?", (wrap[:-1] + bytes([wrap[-1] ^ 1]), key))
    served = {"id": key, "object_type": "dek", "version": version,
              "signature_user_id": own if signer == "own" else team.ids[signer]}
    _client(vault, team.url)._restore_own_dek_wraps({key: (wrap, version)}, [served])
    left, at = _wraps(vault)[key]
    assert vault.dek_mgr.can_unwrap(key, left, at) is stays_ours
    # SPEC G4: this account's own copy on the server opens nowhere, so ours goes back above it.
    assert at == version + (signer == "own")


def _wraps(vault) -> dict:
    return {row["id"]: (bytes(row["encrypted_dek"]), row["version"])
            for row in vault.db.fetchall("SELECT id, encrypted_dek, version FROM deks")}


def _state_of(vault):
    return teamlog.replay([{"body": r["body"], "sig": r["sig"]}
                           for r in vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")])
