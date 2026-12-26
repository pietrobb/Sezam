"""R13 log-repair (docs/DECISIONS D5 item 4): the honest server repairs its own team log.

An operator deletes rows of ``team_log``, or pours that one table back. Every
write made under a lost record was then lost with it once a device that knew
only the shorter log changed the team (R1, R3, R4, R5, N3), or the team had no
admin any more. The server keeps every record a second time, in the same
transaction, and puts the missing ones back before anybody reads the log.

The copy only gives back: whatever it holds, no request fails or is refused
because of it, and what does not continue the stored log is made again from it.
"""

from __future__ import annotations

import copy
import pathlib
import re

import pymysql
import pytest

from server.app import team_log
from server.app.database import SCHEMA_SQL
from sezam import teamlog as tl
from sezam.vault import revocation
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r12_one_current_schema import _Cursor, _current, _db, _without_tables
from tests.test_r12_write_acl_only_from_log import _start_the_server
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    MockCursor,
    _create_jwt,
    app_client,
    delete_only_the_log,
    mock_db,
)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, K2, Team, _append, _auth, _row
from tests.test_team_log_server_push import _acl, _entry, _errors, _obj, _push, _sealed, _team_folder

ROOT = pathlib.Path(__file__).resolve().parent.parent
COPY = "vault_team_log_copy"


def _log(db) -> list[tuple]:
    return sorted((r["seq"], r["prev"], r["hash"], r["body"], r["sig"], r["author"]) for r in db._storage["team_log"])


def _copied(db) -> list[tuple]:
    return sorted((r["seq"], r["hash"], r["body"], r["sig"]) for r in db._storage[COPY])


def _in_step(db) -> bool:
    return _copied(db) == [(seq, digest, body, sig) for seq, _, digest, body, sig, _ in _log(db)]


async def _team(client, db) -> Team:
    """FOLDER on K1, Bob writes, Carol reads; an item of Bob's."""
    team = Team(db)
    await _team_folder(client, team)
    resp = await _push(client, team, BOB, [_entry(team, BOB, K1, "01JE00000000000000000000B1")])
    assert resp.status_code == 200, resp.text
    team_log.forget_cache()
    return team


async def _remove_carol(client, team: Team) -> None:
    """The record alone, as a page or a desktop sends it before its re-key."""
    record = team.record("member.remove", ADMIN, {"user_id": CAROL})
    team.accept(record)
    assert (await _append(client, team, ADMIN, record)).status_code == 200


# -- The log alone is lost: it is whole before anybody reads it ---------------

FIRST_REQUESTS = {
    "pull": lambda c, t: c.get("/api/sync?since_commit_seq=0", headers=_auth(t.token[BOB])),
    "team log": lambda c, t: c.get("/api/team-log?since=-1", headers=_auth(t.token[BOB])),
    "sign-in": lambda c, t: c.post("/api/auth/challenge", json={"username": "bob"}),
    "push": lambda c, t: _push(c, t, BOB, [_entry(t, BOB, K1, "01JE00000000000000000000B2")]),
    "append": lambda c, t: _append(c, t, ADMIN, t.record("access.set", ADMIN, {
        "folder": FOLDER, "user_id": BOB, "level": "read"})),
}


@pytest.mark.parametrize("keep", [0, 1, 4])
@pytest.mark.parametrize("first", sorted(FIRST_REQUESTS))
@pytest.mark.asyncio
async def test_the_first_request_meets_the_whole_log(app_client, mock_db, first, keep):  # noqa: F811
    team = await _team(app_client, mock_db)
    await _remove_carol(app_client, team)
    whole, acl = _log(mock_db), _acl(mock_db)
    delete_only_the_log(mock_db, keep)
    resp = await FIRST_REQUESTS[first](app_client, team)
    if first == "push":  # the removal is back: the folder waits for its re-key
        assert _errors(resp) == ["folder waits for a re-key"]
    else:
        assert resp.status_code == 200, resp.text
    assert _log(mock_db)[:len(whole)] == whole
    assert _in_step(mock_db)
    if first == "pull":
        assert resp.json()["team_log_head"]["hash"] == team.state.head_hash
    if first == "team log":
        assert len(resp.json()["records"]) == len(whole)
    if first != "append":
        assert _acl(mock_db) == acl == [(BOB, FOLDER)]
    assert _row(mock_db, CAROL)["status"] == "revoked"


@pytest.mark.asyncio
async def test_a_refused_append_does_not_take_the_repair_back(app_client, mock_db):  # noqa: F811
    """The admin's device was served the short log just before: its record
    builds on that head, is refused, and must not undo the repair."""
    team = await _team(app_client, mock_db)
    whole = _log(mock_db)
    short = tl.replay([{"body": r[3], "sig": r[4]} for r in whole[:4]])
    delete_only_the_log(mock_db, 4)
    late = team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": "read"}, state=short)
    resp = await _append(app_client, team, ADMIN, late)
    assert resp.status_code == 409 and resp.json()["code"] == "team_log_head_moved", resp.text
    assert _log(mock_db) == whole


@pytest.mark.asyncio
async def test_the_start_of_the_server_repairs_before_it_reads_the_log(
        app_client, mock_db, monkeypatch, tmp_path):  # noqa: F811
    """write_acl is made from the log at start: from the short one, Bob's
    write access was gone."""
    team = await _team(app_client, mock_db)
    whole = _log(mock_db)
    delete_only_the_log(mock_db, 4)
    await _start_the_server(mock_db, monkeypatch, tmp_path)
    assert _log(mock_db) == whole and _acl(mock_db) == [(BOB, FOLDER)]
    assert (await _push(app_client, team, BOB, [_entry(team, BOB, K1, "01JE00000000000000000000B2")])).status_code == 200


def test_a_write_under_a_lost_grant_is_kept_and_nobody_waits(server, tmp_path, monkeypatch):  # noqa: F811
    """R3 with real devices: the grant Dave wrote under is deleted on the
    server, the admin's second desktop, which never saw it, removes Carol."""
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    ids, vaults = {}, {}
    for name, level in (("dave", "read"), ("carol", "write")):
        ids[name], vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
        revocation.grant_member(laptop, client, ids[name], folder, level, confirm_fingerprint=lambda _: True)
    x = laptop.create_entry(folder, "x", [{"key": "password", "value": "v1", "sensitive": True}])
    client.push()
    next(o for o in db._storage["vault_objects"] if o["id"] == x)["write_policy"] = "shared"
    for vault in (laptop, vaults["dave"], short):
        _sync(vault, url)
    before = len(db._storage["team_log"])
    revocation.grant_member(laptop, client, ids["dave"], folder, "write", confirm_fingerprint=lambda _: True)
    dave = vaults["dave"]
    _sync(dave, url)
    dave.update_entry(x, fields=[{"key": "password", "value": "dave-edit", "sensitive": True}])
    made = dave.create_entry(folder, "made", [{"key": "password", "value": "dave-made", "sensitive": True}])
    _sync(dave, url)
    assert len(db._storage["team_log"]) > before
    delete_only_the_log(db, before)
    team_log.forget_cache()

    revocation.revoke_member(short, _client(short, url), ids["carol"])
    for vault in (short, laptop, dave):
        _sync(vault, url)
    assert not _state(db).members[ids["carol"]].active
    for vault in (short, laptop, dave):
        assert (vault.get_field_value(x, "password"), vault.get_field_value(made, "password")) == (
            "dave-edit", "dave-made")


# -- The users table follows the records that come back ----------------------

@pytest.mark.asyncio
async def test_a_users_table_older_than_the_copy_follows_too(app_client, mock_db):  # noqa: F811
    """``team_log`` and ``users`` poured back from before Carol's removal: she
    is refused at her very next request, and her share links are gone."""
    team = await _team(app_client, mock_db)
    link = {"id": "L1", "created_by": CAROL}
    mock_db._storage["shared_links"].append(link)
    users, kept = copy.deepcopy(mock_db._storage["users"]), len(_log(mock_db))
    await _remove_carol(app_client, team)
    mock_db._storage["users"][:] = users
    mock_db._storage["shared_links"][:] = [link]
    delete_only_the_log(mock_db, kept)
    assert _row(mock_db, CAROL)["status"] == "active"
    resp = await app_client.get("/api/sync?since_commit_seq=0", headers=_auth(team.token[CAROL]))
    assert resp.status_code == 401, resp.text
    assert _row(mock_db, CAROL)["status"] == "revoked"
    assert mock_db._storage["shared_links"] == []


@pytest.mark.asyncio
async def test_a_member_let_in_again_keeps_the_links_made_since(app_client, mock_db):  # noqa: F811
    """Removed by the admin, let in again by the next one: the removal among
    the records put back takes nothing from the member who is one now."""
    team = await _team(app_client, mock_db)
    await _remove_carol(app_client, team)
    handover = []
    for user_id, role in ((BOB, "admin"), (ADMIN, "member")):
        handover.append(team.record("member.role", ADMIN, {"user_id": user_id, "role": role}))
        team.accept(handover[-1])
    assert (await _append(app_client, team, ADMIN, *handover)).status_code == 200
    _row(mock_db, CAROL)["encrypted_keypair"] = b"k"
    team.token[BOB] = _create_jwt(BOB, "bob", True, token_epoch=_row(mock_db, BOB).get("token_epoch") or 0)
    again = team.record("member.add", BOB, {"user_id": CAROL, **team.keys(CAROL), "role": "member"})
    team.accept(again)
    resp = await _append(app_client, team, BOB, again)
    assert resp.status_code == 200, resp.text
    link = {"id": "L2", "created_by": CAROL}
    mock_db._storage["shared_links"].append(link)
    whole = _log(mock_db)
    delete_only_the_log(mock_db, 3)
    await app_client.get("/api/bootstrap-status")
    assert _log(mock_db) == whole
    assert mock_db._storage["shared_links"] == [link]
    assert [(_row(mock_db, u)["status"], _row(mock_db, u)["is_admin"]) for u in (ADMIN, BOB, CAROL)] == [
        ("active", 0), ("active", 1), ("active", 0)]


# -- What the copy must never do ----------------------------------------------

def _junk_body(rows):
    rows[-1]["body"] = "not json"


def _junk_sig(rows):
    rows[-1]["sig"] = "zz"


def _junk_json(rows):
    rows[-1]["body"] = "[1]"


def _mixed(rows):
    """The middle is of another log; its end is this one's."""
    rows[4]["body"], rows[4]["sig"], rows[4]["hash"] = rows[1]["body"], rows[1]["sig"], rows[1]["hash"]


def _far_away(rows):
    rows.append({**rows[-1], "seq": 10 ** 12, "hash": "f" * 64})


def _a_hole(rows):
    del rows[4]


def _no_push_named(rows):
    rows[-1]["commit_token"] = None


@pytest.mark.parametrize("keep", [0, 3, None])
@pytest.mark.parametrize("damage", [_junk_body, _junk_sig, _junk_json, _mixed, _far_away, _a_hole, _no_push_named])
@pytest.mark.asyncio
async def test_a_copy_that_does_not_continue_the_log_loses(app_client, mock_db, damage, keep, caplog):  # noqa: F811
    """No 500, no refusal: the stored log is served as it is. Where it was
    compared, the copy is made again and the server's log says so."""
    team = await _team(app_client, mock_db)
    damage(mock_db._storage[COPY])
    if keep is not None:
        delete_only_the_log(mock_db, keep)
    stored = _log(mock_db)
    resp = await app_client.get("/api/team-log?since=-1", headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 200, resp.text
    assert len(resp.json()["records"]) == len(stored) and _log(mock_db) == stored
    if keep is not None or damage is _far_away:
        assert _in_step(mock_db)
        assert "made again" in caplog.text


@pytest.mark.asyncio
async def test_a_wrong_hash_in_the_copy_is_neither_stored_nor_kept(app_client, mock_db):  # noqa: F811
    """The records are good, the hash beside the last one is not: they come
    back under their own hashes."""
    team = await _team(app_client, mock_db)
    whole = _log(mock_db)
    mock_db._storage[COPY][-1]["hash"] = "0" * 64
    delete_only_the_log(mock_db, 3)
    assert (await app_client.get("/api/team-log", headers=_auth(team.token[BOB]))).status_code == 200
    assert _log(mock_db) == whole and _in_step(mock_db)


@pytest.mark.parametrize("longer", [False, True], ids=["shorter than the copy", "longer than the copy"])
@pytest.mark.asyncio
async def test_a_log_that_went_another_way_wins(app_client, mock_db, longer):  # noqa: F811
    """An older server ran on the short log and took other records (M2)."""
    team = await _team(app_client, mock_db)
    theirs = copy.deepcopy(mock_db._storage[COPY])
    kept = _log(mock_db)[:4]
    mock_db._storage["team_log"] = [r for r in mock_db._storage["team_log"] if r["seq"] < 4]  # the copy too
    team.state = tl.replay([{"body": r[3], "sig": r[4]} for r in kept])
    for level in ["read", "write", "read"][:3 if longer else 1]:
        record = team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": level})
        team.accept(record)
        assert (await _append(app_client, team, ADMIN, record)).status_code == 200
    mock_db._storage[COPY][:] = theirs
    stored = _log(mock_db)
    assert (len(stored) > len(theirs)) is longer
    removal = team.record("member.remove", ADMIN, {"user_id": BOB})
    assert (await _append(app_client, team, ADMIN, removal)).status_code == 200, "the copy refused a removal"
    assert _log(mock_db)[:-1] == stored and _in_step(mock_db)


@pytest.mark.asyncio
async def test_a_log_an_older_server_went_on_with_is_taken_over(app_client, mock_db):  # noqa: F811
    team = await _team(app_client, mock_db)
    del mock_db._storage[COPY][3:]  # the older server wrote no copy
    await _remove_carol(app_client, team)
    assert _in_step(mock_db)


@pytest.mark.asyncio
async def test_a_database_that_went_back_as_a_whole_keeps_its_own_log(app_client, mock_db, caplog):  # noqa: F811
    """M1: a dump from before the upgrade, which does not name the copy,
    poured over the database. The removal's re-key is in the copy, its key is
    on no server any more: put back, that log locked every device but the one
    that made the key out of the folder, for good when that one was gone. As
    after any restore, the log comes back from a device that holds it."""
    team = await _team(app_client, mock_db)
    backup = copy.deepcopy({k: v for k, v in mock_db._storage.items() if k != COPY})
    records = [team.record("member.remove", ADMIN, {"user_id": CAROL})]
    team.accept(records[0])
    records.append(team.record("folder.key", ADMIN, {"folder": FOLDER, "gen": 1, "dek_id": K2, "prev_dek_id": K1}))
    team.accept(records[1])
    resp = await _push(app_client, team, ADMIN, [
        _obj(team.sk[ADMIN], K2, "dek", b"wrapped k2" * 8, parent=FOLDER),
        _obj(team.sk[ADMIN], FOLDER, "node", _sealed(K2), version=2),
    ], records)
    assert resp.status_code == 200, resp.text
    longer = _log(mock_db)
    dict.update(mock_db._storage, copy.deepcopy(backup))
    pulled = await app_client.get("/api/sync?since_commit_seq=0", headers=_auth(team.token[ADMIN]))
    assert pulled.status_code == 200
    assert len(_log(mock_db)) == len(longer) - 2 and _in_step(mock_db)
    assert "went back" in caplog.text
    resp = await app_client.post("/api/team-log/restore", json={"records": records}, headers=_auth(team.token[ADMIN]))
    assert resp.status_code == 200, resp.text
    assert _log(mock_db) == longer and _in_step(mock_db)
    assert _row(mock_db, CAROL)["status"] == "revoked"


@pytest.mark.asyncio
async def test_a_database_emptied_for_a_new_team_does_not_get_the_old_log(app_client, mock_db):  # noqa: F811
    """An operator who empties the accounts and the log by hand and forgets
    the copy: the next admin founds a team as on a new server."""
    await _team(app_client, mock_db)
    delete_only_the_log(mock_db)
    mock_db._storage["users"][:] = []
    mock_db._storage["vault_objects"][:] = []
    assert (await app_client.get("/api/bootstrap-status")).json()["needs_setup"] is True
    assert _log(mock_db) == _copied(mock_db) == []
    team = Team(mock_db)
    assert (await _append(app_client, team, ADMIN, team.genesis())).status_code == 200
    assert _in_step(mock_db)


@pytest.mark.asyncio
async def test_a_stored_log_that_does_not_replay_keeps_its_copy(app_client, mock_db):  # noqa: F811
    """The damaged log answers 503 as it did; the good copy is not made again
    from it, and what needs no log goes on."""
    team = await _team(app_client, mock_db)
    copied = _copied(mock_db)
    delete_only_the_log(mock_db, 4)
    mock_db._storage["team_log"][2]["sig"] = "0" * 128
    resp = await app_client.get("/api/team-log", headers=_auth(team.token[BOB]))
    assert resp.status_code == 503 and resp.json()["code"] == "team_log_unreadable", resp.text
    assert (await app_client.get("/api/bootstrap-status")).status_code == 200
    assert _copied(mock_db) == copied


@pytest.mark.asyncio
async def test_a_copy_table_that_is_gone_stops_nothing(app_client, mock_db, monkeypatch):  # noqa: F811
    team = await _team(app_client, mock_db)
    execute = MockCursor.execute

    async def without_the_table(self, query, args=()):
        if COPY in query:
            raise pymysql.err.ProgrammingError(1146, f"Table 'sezam.{COPY}' doesn't exist")
        return await execute(self, query, args)

    monkeypatch.setattr(MockCursor, "execute", without_the_table)
    resp = await _push(app_client, team, BOB, [_entry(team, BOB, K1, "01JE00000000000000000000B2")])
    assert resp.status_code == 200, resp.text
    await _remove_carol(app_client, team)
    pulled = await app_client.get("/api/sync?since_commit_seq=0", headers=_auth(team.token[BOB]))
    assert pulled.json()["team_log_head"]["hash"] == team.state.head_hash


@pytest.mark.parametrize("error", [(1213, "Deadlock found"), (1205, "Lock wait timeout exceeded")])
@pytest.mark.asyncio
async def test_a_lock_error_on_the_copy_still_runs_the_append_again(
        app_client, mock_db, monkeypatch, error):  # noqa: F811
    """InnoDB rolled the whole append back: going on would answer 200 for a
    record that is not there."""
    team = await _team(app_client, mock_db)
    execute, raised = MockCursor.execute, []

    async def once(self, query, args=()):
        if query.startswith(f"INSERT INTO {COPY}") and not raised:
            raised.append(1)
            raise pymysql.err.OperationalError(*error)
        return await execute(self, query, args)

    monkeypatch.setattr(MockCursor, "execute", once)
    await _remove_carol(app_client, team)
    assert raised and _log(mock_db)[-1][2] == team.state.head_hash and _in_step(mock_db)


# -- One transaction, one lock, no false alarm -------------------------------

@pytest.mark.asyncio
async def test_a_record_and_its_copy_land_or_fail_together(app_client, mock_db):  # noqa: F811
    team = await _team(app_client, mock_db)
    assert _in_step(mock_db)
    before = _copied(mock_db)
    record = team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": "write"})
    refused = await _push(app_client, team, ADMIN, [_obj(team.sk[BOB], K2, "dek", b"not hers" * 8)], [record])
    assert refused.status_code in (400, 409), refused.text
    assert _copied(mock_db) == before and _in_step(mock_db)
    landed = await _push(app_client, team, ADMIN, [
        _obj(team.sk[ADMIN], "01JN00000000000000000000N1", "node", _sealed(K1), parent=FOLDER)], [record])
    assert landed.status_code == 200, landed.text
    assert len(_copied(mock_db)) == len(before) + 1 and _in_step(mock_db)
    newest = max(mock_db._storage["commit_log"], key=lambda row: row["last_seq"])["token"]
    assert max(mock_db._storage[COPY], key=lambda row: row["seq"])["commit_token"] == newest


@pytest.mark.asyncio
async def test_the_repair_holds_the_push_lock_from_its_first_read(app_client, mock_db, monkeypatch):  # noqa: F811
    from server.app import log_copy

    await _team(app_client, mock_db)
    delete_only_the_log(mock_db, 3)
    execute, seen = MockCursor.execute, []

    async def noted(self, query, args=()):
        seen.append(query)
        return await execute(self, query, args)

    monkeypatch.setattr(MockCursor, "execute", noted)
    await log_copy.repair(mock_db)
    assert "commit_counter" in seen[0] and "FOR UPDATE" in seen[0]
    assert sum(q.startswith("INSERT INTO team_log ") for q in seen) == 3


@pytest.mark.asyncio
async def test_a_record_stored_between_the_two_reads_is_no_loss(app_client, mock_db, monkeypatch):  # noqa: F811
    """The comparison before a request takes no lock (M3)."""
    from server.app import log_copy

    team = await _team(app_client, mock_db)
    record = team.record("member.remove", ADMIN, {"user_id": CAROL})
    execute, stored = MockCursor.execute, []

    async def an_append_after_the_first_read(self, query, args=()):
        await execute(self, query, args)
        if not stored and query.startswith("SELECT"):
            stored.append(1)
            answer = self._results
            async with mock_db.transaction() as conn:
                async with conn.cursor() as cur:
                    await team_log.append(cur, [record], ADMIN)
            self._results = answer

    async with mock_db.acquire() as conn:
        async with conn.cursor() as cur:
            monkeypatch.setattr(MockCursor, "execute", an_append_after_the_first_read)
            assert await log_copy._reaches_further(cur) is False
    assert stored and _in_step(mock_db)


# -- Where it is called, the table, the tools --------------------------------

def test_every_api_request_first_meets_the_repair():
    from fastapi.routing import APIRoute
    from server.app.dependencies import whole_team_log
    from server.app.main import app

    routes = [r for r in app.routes if isinstance(r, APIRoute) and r.path.startswith("/api/")]
    assert len(routes) > 40
    assert [r.path for r in routes if r.dependant.dependencies[0].call is not whole_team_log] == []


@pytest.mark.asyncio
async def test_only_the_copy_s_table_may_be_missing_from_an_existing_database():
    """The owner's one exception (D5) to "this version migrates nothing"."""
    cursor = _Cursor(*_without_tables((COPY,), *_current()))
    await _db(cursor).create_schema()
    assert any(f"CREATE TABLE IF NOT EXISTS {COPY}" in sql for sql in cursor.sql)
    cursor = _Cursor(*_without_tables((COPY, "team_log"), *_current()))
    with pytest.raises(RuntimeError, match="lacks table team_log. "):
        await _db(cursor).create_schema()


def test_a_tool_that_empties_the_accounts_empties_the_log_and_its_copy():
    """Else the next team founded on that database meets the old one's log."""
    tools = [p for p in (ROOT / "scripts").glob("*.py") if "DELETE FROM users" in p.read_text(encoding="utf-8")
             and p.name != "mutants.py"]
    assert len(tools) == 4
    for tool in tools:
        text = tool.read_text(encoding="utf-8")
        assert "DELETE FROM team_log;" in text and f"DELETE FROM {COPY};" in text, tool.name


def test_a_dump_that_is_no_snapshot_reads_the_copy_last():
    """mariadb-dump goes by name. Read before the log, the copy would lack its
    last records; read before commit_log, it could name a push that is not there."""
    tables = sorted(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA_SQL))
    assert {"commit_log", "team_log", "users", "vault_objects"} <= set(tables[:tables.index(COPY)])
