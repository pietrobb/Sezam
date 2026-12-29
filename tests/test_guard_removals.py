"""Who is out stays out, who is in keeps what is his: removals without any loss.

Guards for the simplification (docs/SIMPLIFICATION.md, step 4): green before
and after the old recovery after a loss (X) is taken out. Part of the code that
goes with it also serves days on which nothing was lost: two devices of one
admin, a removal while somebody writes, somebody let in again.
"""

from __future__ import annotations

from contextlib import closing

import pytest

from sezam import cli, teamlog
from sezam.vault import revocation
from sezam.vault.crud import Vault
from sezam.vault.sync_writers import LOG_REFUSED_ENVELOPES_META
from sezam.vault.team_migration import add_member, hand_over_admin
from tests.test_guard_after_a_backup import _keys_of, nothing_goes_out
from tests.test_guard_held_back import _id_of, anna  # noqa: F401  (fixture)
from tests.test_guard_server_put_back import server, team  # noqa: F401  (fixtures)
from tests.test_integration_client_server import (
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.three_programs import leaving_out, secret


def _log(db):
    records = sorted(db._storage["team_log"], key=lambda record: record["seq"])
    return teamlog.replay([{"body": record["body"], "sig": record["sig"]} for record in records])


def _in_the_log(db, user_id: str):
    """Whether the team's log has them as a member, or None if it never named them."""
    member = _log(db).members.get(user_id)
    return None if member is None else member.active


@pytest.mark.parametrize("kind", ["desktop", "page"])
def test_an_account_the_log_never_named_stays_out(team, monkeypatch, kind):  # noqa: F811
    """Eve has an account, and the network goes before Anna's office computer
    can enter her into the team's log. Anna removes her at home. What the office
    computer sends later does not bring her back."""
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *_a, **_k: None)
    with closing(team.device("desktop", name="office")) as office, closing(team.device(kind, name="home")) as home:
        office.sign_in()
        admin = _client(office.vault, team.url)
        invitation, eve = admin.create_invitation(), _vault(team.tmp_path / "eve", "eve")
        cli._server_register_and_upload(
            team.url, eve, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
            genesis_hash=invitation.get("genesis_hash"))
        eve_id = eve.db.get_meta("user_id")
        admin.approve_user(eve_id)
        with monkeypatch.context() as offline, pytest.raises(OSError, match="no network"):
            nothing_goes_out(offline, "/api/team-log")
            add_member(office.vault, admin, eve_id, lambda _fp: True)
        assert _in_the_log(team.db, eve_id) is None and admin.pending_team_changes()

        home.sign_in()
        if kind == "page":
            assert home.do("revoke", user_id=eve_id, confirm=True) is None, home.last
        else:
            revocation.revoke_member(home.vault, _client(home.vault, team.url), eve_id)
        assert _in_the_log(team.db, eve_id) is False, "the log does not say that she was removed"
        for device in (office, home, office):
            assert device.sync() is None
        assert _in_the_log(team.db, eve_id) is False and not admin.pending_team_changes()
        with pytest.raises(RuntimeError):
            _client(eve, team.url)
        eve.lock()


def _shares_with(db, user_id: str) -> dict[str, str]:
    """The live envelopes to them on the server: id -> the key inside."""
    return {row["id"]: row["parent_ref"] for row in db._storage["vault_objects"]
            if row["object_type"] == "envelope" and not row["is_deleted"] and row["target_user_id"] == user_id}


@pytest.fixture
def two_devices(team, anna):  # noqa: F811
    """Dana is in the team; Anna's laptop makes the folder Projects and shares
    it with Bob. Her office computer has seen that and is then switched off."""
    dana, vault = _logged_member(team.url, team.tmp_path, anna.vault, "dana", keep=True)
    vault.lock()
    projects = anna.vault.create_node("Projects")
    anna.write("plan", "p1", projects)
    assert anna.sync() is None
    _share_with_logged_member(team.url, anna.vault, _id_of(team, "bob"), projects)
    with closing(team.device("desktop", name="office")) as office:
        office.sign_in()
        yield office, dana, projects


def _gets_the_share_before_the_log_names_it(team, office, share) -> None:  # noqa: F811
    """The server hides the end of the log from the office computer for one
    pull: it is sent the share and does not take it."""
    from server.app import team_log

    before = list(team.db._storage["team_log"])
    share()
    whole = team.db._storage["team_log"]
    team.db._storage["team_log"] = before
    team_log.forget_cache()
    assert not _client(office.vault, team.url).pull().get("rollback_warning")
    assert office.vault.db.get_meta_json(LOG_REFUSED_ENVELOPES_META), "the share was not refused"
    team.db._storage["team_log"] = whole
    team_log.forget_cache()


@pytest.mark.parametrize("office_saw", ["nothing", "the share"])
def test_her_other_computer_finishes_the_removal(team, anna, two_devices, monkeypatch, office_saw):  # noqa: F811
    """Her laptop shares Projects with Dana and removes her; its battery dies
    before the folder has a new key. The office computer never took the share
    (it was off, or the server hid the end of the log from it). It takes the
    share back all the same and gives the folder a new key."""
    office, dana, projects = two_devices

    def share():
        _share_with_logged_member(team.url, anna.vault, dana, projects, "write")

    share() if office_saw == "nothing" else _gets_the_share_before_the_log_names_it(team, office, share)
    with monkeypatch.context() as offline, pytest.raises(revocation.RekeyPending):
        nothing_goes_out(offline, "/api/sync")
        revocation.revoke_member(anna.vault, _client(anna.vault, team.url), dana)
    for _twice in range(2):
        assert office.sync() is None
    assert not _shares_with(team.db, dana)
    assert _keys_of(team.db, projects) == (2, {_id_of(team, "bob")})
    assert anna.sync() is None
    assert _keys_of(team.db, projects) == (2, {_id_of(team, "bob")})


def test_a_share_a_stand_in_never_saw_is_taken_back(team, anna, two_devices):  # noqa: F811
    """Bob is the admin for a day and removes Dana. The server never showed him
    her share, so it is still there. Anna's office computer takes it back."""
    office, dana, projects = two_devices
    _gets_the_share_before_the_log_names_it(
        team, office, lambda: _share_with_logged_member(team.url, anna.vault, dana, projects, "write"))
    hand_over_admin(anna.vault, _client(anna.vault, team.url), _id_of(team, "bob"), lambda _fp: True)
    with leaving_out(team.db, set(_shares_with(team.db, dana))), \
            closing(team.device("desktop", "bob", name="bobs")) as bobs:
        bobs.sign_in()
        assert bobs.sync() is None
        revocation.revoke_member(bobs.vault, _client(bobs.vault, team.url), dana)
        assert bobs.sync() is None
        hand_over_admin(bobs.vault, _client(bobs.vault, team.url), anna.vault.db.get_meta("user_id"), lambda _fp: True)
    assert _shares_with(team.db, dana)
    for _twice in range(2):
        assert office.sync() is None
    assert not _shares_with(team.db, dana)
    keys, holders = _keys_of(team.db, projects)
    assert keys > 1 and holders == {_id_of(team, "bob")}


@pytest.mark.parametrize("kind", ["desktop", "page"])
def test_what_a_removed_writer_sent_last_stays_with_whoever_took_it(team, anna, two_devices, kind):  # noqa: F811
    """Anna's office computer removes Dana. In the second between its last look
    at the server and the removal, Dana sends an item, and another device of
    Anna's takes it. The office computer gives the folder a new key without that
    item. The other device downloads everything again: it keeps the item and
    brings it back for everybody."""
    office, dana, projects = two_devices
    vault = Vault(team.tmp_path / "dana")
    vault.unlock(PASSWORD)
    _share_with_logged_member(team.url, anna.vault, dana, projects, "write")
    danas, removing = _client(vault, team.url), _client(office.vault, team.url)
    danas.pull()
    looks_at_the_server = removing.pull
    with closing(team.device(kind, name="taker")) as taker, closing(team.device("desktop", "bob", name="bobs")) as bobs:
        for device in (taker, bobs):
            device.sign_in()

        def last_look(*args, **kwargs):
            removing.pull = looks_at_the_server
            answer = looks_at_the_server(*args, **kwargs)
            vault.create_entry(projects, "late", secret("l1"))
            assert danas.push()["conflicts"] == []
            assert taker.sync() is None
            return answer

        removing.pull = last_look
        revocation.revoke_member(office.vault, removing, dana)
        vault.lock()
        assert _keys_of(team.db, projects)[0] == 2
        assert ("late", "l1") in taker.shown() - office.shown()
        assert taker.take_the_servers_state() is None
        for device in (taker, office, bobs):
            assert device.sync() is None
            assert ("late", "l1") in device.shown()
