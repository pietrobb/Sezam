"""I23 (TeamLogMachine, seed 190002): the level of a grant is changed before
the grant went out.

The desktop shares a folder while its push cannot get out ("it goes with the
next push"), and the admin then gives the same member another level. The
envelope was replaced as one the server holds: in an atomic batch that
withdraws the old one, while the old grant's access.set stayed queued. That
record decided the level the new envelope was sent at, so the server refused
the batch ('envelope access differs from the team log') and with it every
push of this device. No server fault is needed, one cut is enough. The way
out the refusal names ('sezam abandon-rekey'), and the one a full resync asks
for after a restore, took the new access.set along: nobody got the folder.

The server never had the earlier grant, so nothing has to be withdrawn: the
new one takes its place in the queue. Against the real server, with the reply
of the first grant lost as well.
"""

from __future__ import annotations

import copy

import pytest

from sezam import teamlog
from sezam.vault import outbox, pending_states, revocation
from sezam.vault.dek import TeamKeyRefused
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r13_archives_sent_again import _new_laptop
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_requeued_rekey import (
    _grant, _key, _pw, _reads, _resync, _restored, _revoke, _team, _yes,
)
from tests.test_review9_team_identity import _rotate
from tests.test_sync_state_machine import Injected

LEVELS = [("write", "read"), ("read", "write")]


@pytest.fixture
def shared(server, tmp_path, monkeypatch):  # noqa: F811
    """The team, with a folder G of the admin's (item g) nobody else has."""
    team = _team(server, tmp_path, monkeypatch)
    team.g = team.laptop.create_node("G")
    team.item = team.laptop.create_entry(team.g, "g", _pw("in G"))
    _sync(team.laptop, team.url)
    return team


def _share_unsent(team, level, name="eve", how="cut") -> None:
    """'sezam grant-access' whose push does not get out (``how`` "cut"), whose
    envelope lands and the reply is lost ("landed"), or with no network at all
    ("offline")."""
    client = _client(team.laptop, team.url)
    send = client._request

    def request(method, path, body=None, *args, **kwargs):
        push = method == "POST" and path == "/api/sync"
        if how == "offline" or (how == "cut" and push):
            raise Injected("network down (injected)")
        reply = send(method, path, body, *args, **kwargs)
        if push and any(o["object_type"] == "envelope" for o in body["objects"]):
            raise Injected("reply lost (injected)")
        return reply

    client._request = request
    with pytest.raises(RuntimeError, match="it goes with the next push"):
        revocation.grant_member(team.laptop, client, team.ids[name], team.g, level, confirm_fingerprint=_yes)
    assert _live(team, name) if how == "landed" else True


def _live(team, name) -> list[dict]:
    return [o for o in team.db._storage["vault_objects"]
            if o["object_type"] == "envelope" and o["target_user_id"] == team.ids[name]
            and o["parent_ref"] == _key(team, team.g) and not o["is_deleted"]]


def _has_the_folder_at(team, level, name="eve") -> None:
    """One envelope at ``level``, the log says the same, the member reads the
    folder and writes in it just when the level lets them; nothing waits."""
    assert [o["access_level"] for o in _live(team, name)] == [level]
    assert _state(team.db).access[team.g][team.ids[name]] == level
    client = _client(team.laptop, team.url)
    assert not client.pending_team_grants() and not pending_states.rekey_batch(team.laptop.db)
    assert not outbox.items(team.laptop.db, outbox.ENVELOPE)
    member = team.vaults[name]
    _sync(member, team.url)
    assert _reads(member, team.item) == "in G"
    if level == "write":
        made = member.create_entry(team.g, "theirs", _pw("theirs"))
        assert not _sync(member, team.url)["conflicts"]
        _sync(team.laptop, team.url)
        assert _reads(team.laptop, made) == "theirs"
    else:
        with pytest.raises(RuntimeError, match="no write access"):
            member.create_entry(team.g, "theirs", _pw("theirs"))


@pytest.mark.parametrize("first, second", LEVELS)
def test_the_changed_grant_and_everything_else_go_out(shared, first, second):
    _share_unsent(shared, first)
    _share_unsent(shared, second)
    other = shared.laptop.create_entry(shared.folder, "other work", _pw("other work"))

    assert not _client(shared.laptop, shared.url).push()["conflicts"]
    _has_the_folder_at(shared, second)
    _sync(shared.second, shared.url)
    assert _reads(shared.second, other) == "other work"


@pytest.mark.parametrize("first, second", LEVELS)
def test_it_goes_out_after_the_full_resync_a_restore_asks_for(shared, first, second):
    backup = copy.deepcopy(shared.db._storage)
    shared.laptop.create_entry(shared.folder, "after the backup", _pw("after the backup"))
    _sync(shared.laptop, shared.url)
    _share_unsent(shared, first)
    _share_unsent(shared, second)
    _restored(shared, backup)
    assert _client(shared.laptop, shared.url).pull().get("rollback_warning")

    _resync(shared, shared.laptop)
    assert _client(shared.laptop, shared.url).pending_team_grants()
    assert not _client(shared.laptop, shared.url).push()["conflicts"]
    _has_the_folder_at(shared, second)


def test_changed_twice_only_the_last_level_counts(shared):
    for level in ("write", "read", "write", "read"):
        _share_unsent(shared, level)
    assert len(_client(shared.laptop, shared.url).pending_team_grants()) == 1
    assert not _sync(shared.laptop, shared.url)["conflicts"]
    _has_the_folder_at(shared, "read")


def test_another_members_waiting_grant_of_the_folder_stays(shared):
    _share_unsent(shared, "write", "dave")
    _share_unsent(shared, "write", "eve")
    _share_unsent(shared, "read", "dave")
    assert not _sync(shared.laptop, shared.url)["conflicts"]
    _has_the_folder_at(shared, "read", "dave")
    _has_the_folder_at(shared, "write", "eve")


@pytest.mark.parametrize("grants", [
    [("eve", "write"), ("eve", "read")],
    [("eve", "write"), ("dave", "read"), ("eve", "read")],
], ids=["same member", "another member's in between"])
def test_a_private_subfolder_stays_closed(shared, grants):
    """A subfolder with a key of its own that nobody was given goes into the
    log with every grant of the folder. The changed one left its key to the
    grant it replaces, and the next push sealed the subfolder under G's key."""
    laptop = shared.laptop
    board = laptop.create_node("Board, private", parent_id=shared.g)
    secret = laptop.create_entry(board, "secret", _pw("secret"))
    _sync(laptop, shared.url)
    key = laptop.dek_mgr.get_dek_for_node(board)[0]
    for name, level in grants:
        _share_unsent(shared, level, name)
    for _ in range(2):
        assert not _sync(laptop, shared.url)["conflicts"]

    assert _key(shared, board) == key
    for name in {name for name, _ in grants}:
        device = _new_laptop(shared, f"new-{name}", name)
        assert _reads(device, shared.item) == "in G"
        with pytest.raises(TeamKeyRefused):
            _reads(device, secret)
    assert _reads(_new_laptop(shared), secret) == "secret"


@pytest.mark.parametrize("second", ["write", "read"])
def test_the_member_changed_her_keys_before_it_went_out(shared, second):
    """The waiting envelope is sealed for a key she no longer has."""
    _share_unsent(shared, "write")
    eve = shared.vaults["eve"]
    _rotate(eve, _client(eve, shared.url), shared.url).push()
    _client(shared.laptop, shared.url).pull()
    _share_unsent(shared, second, how="offline")
    assert not _sync(shared.laptop, shared.url)["conflicts"]
    assert [o["access_level"] for o in _live(shared, "eve")] == [second]
    assert _state(shared.db).access[shared.g][shared.ids["eve"]] == second
    _sync(eve, shared.url)
    assert _reads(eve, shared.item) == "in G"


def test_the_first_grant_landed_unseen_and_is_raised_offline(shared):
    """Its reply was lost and the admin raised it with no network: the raise
    lands, and a later removal leaves the member no envelope at all."""
    _share_unsent(shared, "read", how="landed")
    _share_unsent(shared, "write", how="offline")
    for _ in range(2):
        assert not _sync(shared.laptop, shared.url)["conflicts"]
    assert _state(shared.db).access[shared.g][shared.ids["eve"]] == "write"
    eve = shared.vaults["eve"]
    _sync(eve, shared.url)
    eve.create_entry(shared.g, "theirs", _pw("theirs"))
    assert not _sync(eve, shared.url)["conflicts"]

    key = _key(shared, shared.g)
    _revoke(shared, shared.laptop, "eve")
    _sync(shared.laptop, shared.url)
    assert _key(shared, shared.g) != key and not _live(shared, "eve")
    assert not teamlog.may_hold_key(_state(shared.db), shared.ids["eve"], _key(shared, shared.g))


def test_the_first_grant_landed_unseen_and_is_lowered_offline(shared):
    """The log already gives her write, and a lowering needs a new key: the
    server refuses the waiting grant, the push says so, and lowering her again
    with the network back works."""
    _share_unsent(shared, "write", how="landed")
    _share_unsent(shared, "read", how="offline")
    refused = _sync(shared.laptop, shared.url)["conflicts"]
    assert len(refused) == 1 and "Server error 409" in refused[0]["error"], refused
    assert not _client(shared.laptop, shared.url).pending_team_grants()
    assert not pending_states.rekey_batch(shared.laptop.db)

    _grant(shared, shared.laptop, "eve", shared.g, "read")
    for _ in range(2):
        assert not _sync(shared.laptop, shared.url)["conflicts"]
    _has_the_folder_at(shared, "read")


def _batch(team) -> list[str]:
    return [t["id"] for t in pending_states.rekey_batch(team.laptop.db).get("envelope_tombstones") or []]


def test_an_envelope_the_server_has_is_still_withdrawn(shared):
    """Its records alone wait (the server took the envelope without them,
    R16-N19): the change withdraws it, as before."""
    _grant(shared, shared.laptop, "eve", shared.g, "read")
    [held] = _live(shared, "eve")
    outbox.put(shared.laptop.db, outbox.TEAM_GRANT, [
        ["access.set", {"folder": shared.g, "user_id": shared.ids["eve"], "level": "read"}]], held["id"])
    _share_unsent(shared, "write", how="offline")
    assert _batch(shared) == [held["id"]]


def test_an_unsent_envelope_without_log_records_is_still_withdrawn(shared):
    """The records landed and the envelope is sent again (a restore took it):
    the server may have it, so the change withdraws it, as before."""
    _grant(shared, shared.laptop, "eve", shared.g, "read")
    [held] = _live(shared, "eve")
    outbox.requeue(shared.laptop.db, outbox.ENVELOPE, held["id"])
    _share_unsent(shared, "write", how="offline")
    assert _batch(shared) == [held["id"]]
    assert not _sync(shared.laptop, shared.url)["conflicts"]
    _has_the_folder_at(shared, "write")
