"""The server keeps something back for a moment, and nothing is lost by it.

What a device is told may lack something: a key, the end of the team's log, or
a folder it holds for a long time. None of that needs a loss of server data.
Each time the device goes on, and has it all once the server sends the rest.

Guards for the simplification (docs/SIMPLIFICATION.md): green before and after
the packages that take out the clearing of delete marks (L1) and the old
recovery after a loss (X). The stories come from two saved programs and two
saved seeds of the random test that go with that code.
"""

from __future__ import annotations

from contextlib import closing, contextmanager

import pytest

from sezam.vault import pending_states, revocation
from sezam.vault.team_migration import hand_over_admin
from tests.test_guard_server_put_back import server, team  # noqa: F401  (fixtures)
from tests.test_integration_client_server import _client, _share_with_logged_member
from tests.test_r13_x2_push_conflict_no_pull_explains import FROM_ZERO, _leave_out_once
from tests.test_review_web import pytestmark  # noqa: F401
from tests.three_programs import PROGRAMS, Desktop, backup_of, items_on, leaving_out, put_back


@pytest.fixture
def anna(team):  # noqa: F811
    with closing(Desktop(team.url, team.tmp_path / "anna", "anna", team.anna)) as laptop:
        yield laptop


@pytest.fixture
def lists_sent(monkeypatch) -> list[set]:
    """The ids in each list the server sent, one set for each answer."""
    from server.app.routers import sync

    real, sent = sync.PullResponse, []

    def answer(**fields):
        sent.append({row.id for row in fields["objects"]})
        return real(**fields)

    monkeypatch.setattr(sync, "PullResponse", answer)
    return sent


def _id_of(team, name: str) -> str:  # noqa: F811
    return next(user["id"] for user in team.db._storage["users"] if user["username"] == name)


@contextmanager
def _the_share_comes_before_its_key(db, before: dict):
    """For a while the server answers with what it had ``before`` a folder was
    made, and with the share of that folder already in it. Its key is not."""
    from server.app import team_log

    after = backup_of(db)
    put_back(db, before)
    db._storage["team_log"] = after["team_log"]
    team_log.forget_cache()
    known, now = {row["id"] for row in before["vault_objects"]}, before["commit_counter"][0]["next_seq"] - 1
    shares = [row for row in after["vault_objects"] if row["object_type"] == "envelope" and row["id"] not in known]
    db._storage["vault_objects"] += [{**row, "commit_seq": now} for row in shares]
    try:
        yield {row["parent_ref"] for row in shares}
    finally:
        put_back(db, after)


def _sealed(vault, folder: str) -> list[tuple]:
    """The folder and its items as the vault keeps them: a new seal changes it."""
    return [tuple(row) for row in vault.db.fetchall(
        "SELECT encrypted_meta, NULL FROM nodes WHERE id = ? UNION ALL "
        "SELECT encrypted_meta, encrypted_data FROM entries WHERE node_id = ?", (folder, folder))]


def _requests_of(client) -> list[tuple]:
    """(path, body) of each request this client makes from now on."""
    real, made = client._request, []

    def request(method, path, body=None, *args, **kwargs):
        made.append((path, body or {}))
        return real(method, path, body, *args, **kwargs)

    client._request = request
    return made


def test_a_share_whose_key_is_kept_back_stops_no_pull(team, anna, caplog):  # noqa: F811
    """What else came with it is there, and the next pull brings the share."""
    with closing(team.device("desktop", "bob", name="bobs")) as bob:
        bob.sign_in()
        anna.write("came with it", "1", team.servers)
        assert anna.sync() is None
        before = backup_of(team.db)
        projects = anna.vault.create_node("Projects")
        anna.write("plan", "p1", projects)
        assert anna.sync() is None
        _share_with_logged_member(team.url, anna.vault, _id_of(team, "bob"), projects)

        client = _client(bob.vault, team.url)
        with _the_share_comes_before_its_key(team.db, before) as keys:
            assert not client.pull().get("rollback_warning")
        assert keys and "does not hold; not stored" in caplog.text, "no share came without its key"
        assert not bob.vault.db.fetchall("SELECT id FROM access_envelopes WHERE dek_id = ?", tuple(keys))
        assert bob.shown() == {("db01", "old"), ("came with it", "1")}

        assert bob.sync() is None
        assert bob.shown() == {("db01", "old"), ("came with it", "1"), ("plan", "p1")}


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_folder_that_comes_before_the_log_names_its_key_shows_by_itself(team, anna, lists_sent, kind):  # noqa: F811
    """Dana is removed, so Servers has a new key, and Anna goes on under it.
    Bob gets the items first and the end of the team's log only later."""
    from server.app import team_log

    team.joins("dana")
    with closing(team.device(kind, "bob", name="bobs")) as bob:
        bob.sign_in()
        log_before = list(team.db._storage["team_log"])
        revocation.revoke_member(anna.vault, _client(anna.vault, team.url), _id_of(team, "dana"))
        racks = anna.vault.create_node("Racks", parent_id=team.servers)
        anna.write("rack 1", "r1", racks)
        anna.write("db02", "2", team.servers)
        assert anna.sync() is None

        log = team.db._storage["team_log"]
        assert len(log) > len(log_before)
        team.db._storage["team_log"] = log_before
        team_log.forget_cache()
        assert bob.sync() is None
        assert bob.shown() == {("db01", "old")}
        lists_sent.clear()
        team.db._storage["team_log"] = log
        team_log.forget_cache()
        assert bob.sync() is None
        assert bob.shown() == {("db01", "old"), ("rack 1", "r1"), ("db02", "2")}
        # The server was not asked for everything it has.
        oldest = min(team.db._storage["vault_objects"], key=lambda row: row["commit_seq"])["id"]
        assert lists_sent and not any(oldest in ids for ids in lists_sent)


def test_a_folder_left_out_of_the_whole_list_starts_nothing(team, anna):  # noqa: F811
    """Bob was the admin for a week and gave Racks a new key; now he may only
    read it. The server sends his laptop its whole list without Racks. It keeps
    the folder and says so; it seals nothing in it again and sends nothing of it."""
    bob_id, url = _id_of(team, "bob"), team.url
    racks = anna.vault.create_node("Racks")
    anna.write("rack 1", "r1", racks)
    assert anna.sync() is None
    _share_with_logged_member(url, anna.vault, bob_id, racks, "write")
    team.joins("dana")
    _share_with_logged_member(url, anna.vault, _id_of(team, "dana"), racks, "write")
    with closing(team.device("desktop", "bob", name="bobs")) as bob, \
            closing(team.device("desktop", "bob", name="bobs-other")) as other, \
            closing(team.device("page", "bob", name="bobs-page")) as page:
        bob.sign_in()
        notes = bob.vault.create_node("Notes")
        bob.write("note", "1", notes)
        assert bob.sync() is None
        other.sign_in()
        hand_over_admin(anna.vault, _client(anna.vault, url), bob_id, lambda _fingerprint: True)
        assert bob.sync() is None
        revocation.revoke_member(bob.vault, _client(bob.vault, url), _id_of(team, "dana"))
        assert bob.sync() is None
        assert other.sync() is None

        # The laptop holds an older note than the server, and no list brought it
        # the newer one: so its next pull asks for the whole list.
        other.edit("note", "2")
        assert other.sync() is None
        client = _client(bob.vault, url)
        _leave_out_once(client, bob.find("note"))
        client.pull()
        bob.edit("note", "3")
        # Only the sending: from step 3.2 on push() pulls by itself afterwards,
        # and the laptop would ask for the whole list here, before the hiding.
        assert client._push()["conflicts"]

        hand_over_admin(other.vault, _client(other.vault, url), anna.vault.db.get_meta("user_id"), lambda _fp: True)
        assert anna.sync() is None
        _share_with_logged_member(url, anna.vault, bob_id, racks, "read")
        assert anna.sync() is None  # she gives the folders the week had in it new keys

        sealed, on_the_server = _sealed(bob.vault, racks), items_on(team.db)
        hidden, made = {racks, bob.find("rack 1")}, _requests_of(client)
        with leaving_out(team.db, hidden):
            for _ in range(3):
                assert not client.pull().get("rollback_warning")
                client.push()
        assert any(FROM_ZERO in path for path, _body in made), "the laptop asked for no whole list"

        in_both = {("db01", "old"), ("rack 1", "r1")}
        assert bob.shown() == in_both | {("note", "3")}
        assert pending_states.NOT_SERVED_META in {state.key for state in pending_states.pending_states(bob.vault)}
        assert _sealed(bob.vault, racks) == sealed, "the laptop sealed the folder it may only read again"
        assert not hidden & {row["id"] for _path, body in made for row in body.get("objects", [])}
        assert items_on(team.db) == on_the_server
        page.sign_in()
        assert page.shown() == in_both | {("note", "2")}


def test_a_whole_list_without_his_newest_key_takes_nothing_from_a_reader(team, anna):  # noqa: F811
    """Dana is removed, so Servers has a new key, and Bob has it. Then the server
    shows what it had before that, beside today's log of the team: the items
    under the old key, and no new key for Bob. He takes this state, once and
    again. He still holds both keys, so he goes on seeing what is in Servers."""
    from server.app import team_log

    team.joins("dana")
    with closing(team.device("desktop", "bob", name="bobs")) as bob:
        bob.sign_in()
        before = backup_of(team.db)
        revocation.revoke_member(anna.vault, _client(anna.vault, team.url), _id_of(team, "dana"))
        assert anna.sync() is None
        assert bob.sync() is None
        assert bob.shown() == {("db01", "old")}
        log = team.db._storage["team_log"]
        put_back(team.db, before)
        team.db._storage["team_log"] = log
        team_log.forget_cache()

        assert bob.sync() is not None, "the laptop noticed nothing"
        for _again in range(2):  # the first time drops the note of the new key, the second reads without it
            assert bob.take_the_servers_state() is None
            assert bob.shown() == {("db01", "old")}
