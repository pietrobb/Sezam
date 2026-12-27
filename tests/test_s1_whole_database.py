"""Rule R1: the database is whole, or the server does not serve.

An operator deletes a table, or restores one alone. The server of 16893f6
served what was left: the next device took the shorter truth for the real one,
and years of repairs on every device came from there. Now it refuses at its
start and on every new connection to MariaDB, and says how to restore the whole
backup (server/app/whole.py). No device is told anything else than 503.

The real ``Database`` runs on tests/schema_double.py here; on a real MariaDB in
tests/test_s1_upgrade_mariadb.py.
"""

from __future__ import annotations

import asyncio
import copy

import pytest
import pytest_asyncio

pytest.importorskip("aiomysql")

from fastapi import HTTPException  # noqa: E402

from server.app import dependencies, main, team_log  # noqa: E402
from server.app.config import ServerConfig  # noqa: E402
from server.app.database import Database  # noqa: E402
from tests.schema_double import Maria  # noqa: E402
from tests.test_server_spec import app_client, mock_db  # noqa: E402,F401  (fixtures)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, K2, Team, _append, _auth  # noqa: E402
from tests.test_team_log_server_push import _entry, _obj, _push, _sealed, _team_folder  # noqa: E402

ITEMS = [f"01JE00000000000000000000B{n}" for n in range(1, 9)]


class Running:
    """A team's database and the worker the client talks to."""

    def __init__(self, client):
        self.client, self.maria = client, Maria()
        self.config, self.jwt = dependencies.get_config(), dependencies.get_jwt_manager()

    async def start(self) -> Database:
        """A fresh worker: nothing remembered. Raises when it refuses to serve."""
        team_log.forget_cache()
        db = self.maria.server()
        dependencies.set_globals(self.config, db, self.jwt)
        await db.create_schema()
        return db

    async def pull(self):
        return await self.client.get("/api/sync?since_commit_seq=0", headers=_auth(self.team.token[BOB]))

    async def push(self, item: str):
        return await _push(self.client, self.team, BOB, [_entry(self.team, BOB, K1, item)])


@pytest_asyncio.fixture
async def running(app_client):  # noqa: F811
    """FOLDER with Bob writing, Carol reading; two items of Bob's."""
    server = Running(app_client)
    db = await server.start()
    server.team = Team(db)
    await _team_folder(app_client, server.team)
    for item in ITEMS[:2]:
        resp = await server.push(item)
        assert resp.status_code == 200, resp.text
    yield server
    team_log.forget_cache()


def _cut_log(maria: Maria, keep: int) -> None:
    """In place: rows deleted by hand, nothing else moves with them."""
    maria.storage["team_log"][:] = sorted(maria.storage["team_log"], key=lambda r: r["seq"])[:keep]


def _empty(table: str):
    return lambda maria: maria.storage[table].clear()


def _hole(maria: Maria) -> None:
    del maria.storage["team_log"][2]


def _changed(maria: Maria) -> None:
    maria.storage["team_log"][1]["body"] = maria.storage["team_log"][2]["body"]


def _another_log(maria: Maria) -> None:
    maria.storage["team_log"][-1]["hash"] = "0" * 64


def _without_bob(maria: Maria) -> None:
    maria.storage["users"][:] = [u for u in maria.storage["users"] if u["id"] != BOB]


def _older_items(maria: Maria) -> None:
    last = maria.storage["commit_log"][-1]["first_seq"]
    maria.storage["vault_objects"][:] = [o for o in maria.storage["vault_objects"] if o["commit_seq"] < last]


def _older_pushes(maria: Maria) -> None:
    maria.storage["commit_log"].pop()


LOSSES = {
    "the team log": (lambda maria: _cut_log(maria, 0), "team_log) has 0 record(s) and lacks number 5"),
    "the end of the team log": (lambda maria: _cut_log(maria, 4), "team_log) has 4 record(s) and lacks number 5"),
    "a record in the middle": (_hole, "team_log) is damaged at record"),
    "a record changed": (_changed, "team_log) is damaged at record"),
    "another end of the log": (_another_log, "lacks number 5"),
    "the list of pushes": (_empty("commit_log"), "commit_log) ends at 0"),
    "the last push of the list": (_older_pushes, "commit_log) ends at"),
    "the counter's row": (_empty("commit_counter"), "commit_counter has lost its row"),
    "the vault objects": (_empty("vault_objects"), "is in vault_objects"),
    "the last vault objects": (_older_items, "is in vault_objects"),
    "the accounts": (_empty("users"), "2 account(s) that sent something are not in users"),
    "one account": (_without_bob, "1 account(s) that sent something are not in users"),
    "who sent what": (_empty("sync_state"), "2 account(s) that sent something are not in sync_state"),
    "a table": (lambda maria: maria.lose_table("team_log"), "lacks table team_log"),
}


async def _refused(server: Running, reason: str) -> None:
    """The start fails with ``reason`` and no request gets anything but 503."""
    with pytest.raises(HTTPException) as refused:
        await server.start()
    assert refused.value.status_code == 503
    assert reason in refused.value.reason, refused.value.reason
    before = copy.deepcopy(dict(server.maria.storage))
    for resp in (await server.pull(), await server.push(ITEMS[2]),
                 await server.client.get("/api/team-log?since=-1", headers=_auth(server.team.token[BOB])),
                 await server.client.post("/api/auth/challenge", json={"username": "bob"}),
                 await server.client.get("/api/bootstrap-status")):
        assert resp.status_code == 503, resp.text
        assert "Its operator finds the reason" in resp.json()["detail"]
    assert dict(server.maria.storage) == before


@pytest.mark.parametrize("lost", sorted(LOSSES))
@pytest.mark.asyncio
async def test_a_database_that_lost_something_is_not_served(running, caplog, lost):
    lose, reason = LOSSES[lost]
    whole = copy.deepcopy(dict(running.maria.storage)), list(running.maria.columns), list(running.maria.indexes)
    lose(running.maria)
    await _refused(running, reason)
    said = next(r.getMessage() for r in caplog.records if "SEZAM DOES NOT SERVE" in r.getMessage())
    assert reason in said and "docker compose run --rm sezam-api python -m server.app.backup restore" in said
    # The whole backup poured back: the next start serves, nobody does anything else.
    running.maria.storage.clear()
    running.maria.storage.update(whole[0])
    running.maria.columns, running.maria.indexes = whole[1:]
    await running.start()
    assert (await running.pull()).status_code == 200
    assert (await running.push(ITEMS[2])).status_code == 200


@pytest.mark.parametrize("lost", ["the team log", "the vault objects", "a table"])
@pytest.mark.asyncio
async def test_a_reconnect_looks_before_it_serves(running, lost):
    """MariaDB was restarted with less in it while the server ran on."""
    await running.start()
    assert (await running.pull()).status_code == 200
    lose, reason = LOSSES[lost]
    lose(running.maria)
    running.maria.reconnect()
    assert (await running.pull()).status_code == 503
    assert reason in dependencies.get_db().refusal.reason


@pytest.mark.asyncio
async def test_a_record_lost_in_the_middle_is_found_by_a_worker_that_knows_the_log(running):
    """It has the log replayed and would not read the hole again."""
    await running.start()
    assert (await running.pull()).status_code == 200
    _hole(running.maria)
    running.maria.reconnect()
    assert (await running.pull()).status_code == 503
    assert "has 5 record(s) and ends with number 5" in dependencies.get_db().refusal.reason


@pytest.mark.asyncio
async def test_a_reconnect_to_a_whole_database_serves_on(running):
    await running.start()
    running.maria.reconnect()
    assert (await running.pull()).status_code == 200
    assert (await running.push(ITEMS[2])).status_code == 200
    looks = sum("information_schema.COLUMNS" in s for s in running.maria.sql)
    assert (await running.pull()).status_code == 200
    assert sum("information_schema.COLUMNS" in s for s in running.maria.sql) == looks  # once per connection


@pytest.mark.asyncio
async def test_a_reconnect_to_another_database_waits_for_a_new_start(running):
    """Another instance_id: the keys of the tokens and all this worker holds
    are of the database it started on."""
    await running.start()
    running.maria.storage["server_instance"][0]["instance_id"] = b"\x09" * 32
    running.maria.reconnect()
    assert (await running.pull()).status_code == 503
    assert "replaced" in dependencies.get_db().refusal.reason
    await running.start()
    assert (await running.pull()).status_code == 200


@pytest.mark.asyncio
async def test_a_log_cut_under_a_running_server_is_found_at_the_next_push(running):
    """Rows deleted by hand, no reconnect: the push would be judged by the
    shorter log (Bob may write by it) and make it the truth."""
    await running.start()
    more = running.team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": "write"})
    running.team.accept(more)
    assert (await _append(running.client, running.team, ADMIN, more)).status_code == 200
    _cut_log(running.maria, 6)
    before = copy.deepcopy(dict(running.maria.storage))
    resp = await running.push(ITEMS[2])
    assert resp.status_code == 503, resp.text
    assert dict(running.maria.storage) == before
    assert "not where the server had left it" in dependencies.get_db().refusal.reason
    assert (await running.pull()).status_code == 503


@pytest.mark.parametrize("keep", [0, 4])
@pytest.mark.asyncio
async def test_records_put_back_onto_a_cut_log_are_not_the_new_truth(running, keep):
    await running.start()
    records = [{"body": r["body"], "sig": r["sig"]} for r in
               sorted(running.maria.storage["team_log"], key=lambda r: r["seq"])]
    _cut_log(running.maria, keep)
    resp = await running.client.post("/api/team-log/restore", json={"records": records[keep:-1]},
                                     headers=_auth(running.team.token[ADMIN]))
    assert resp.status_code == 503, resp.text
    assert len(running.maria.storage["team_log"]) == keep
    assert (await running.pull()).status_code == 503


@pytest.mark.asyncio
async def test_a_table_dropped_under_a_running_server_is_found_by_the_request_that_needs_it(running):
    await running.start()
    running.maria.lose_table("team_log")
    assert (await running.pull()).status_code == 500  # the database's own error
    assert (await running.pull()).status_code == 503
    assert "lacks table team_log" in dependencies.get_db().refusal.reason


@pytest.mark.asyncio
async def test_a_log_an_older_sezam_went_on_with_is_taken(running):
    """The program put back for a while (it does not know the recorded end)
    lost nothing: the start takes the longer log, once."""
    counter = running.maria.storage["commit_counter"][0]
    end = counter["log_seq"], counter["log_hash"]
    earlier = sorted(running.maria.storage["team_log"], key=lambda r: r["seq"])[3]
    for recorded in ((-1, ""), (3, earlier["hash"])):
        counter["log_seq"], counter["log_hash"] = recorded
        await running.start()
        counter = running.maria.storage["commit_counter"][0]
        assert (counter["log_seq"], counter["log_hash"]) == end
        assert (await running.push(ITEMS[2 if recorded[0] < 0 else 3])).status_code == 200


@pytest.mark.asyncio
async def test_every_change_of_the_team_moves_the_recorded_end(running):
    def recorded():
        counter = running.maria.storage["commit_counter"][0]
        return counter["log_seq"], counter["log_hash"]

    def end():
        last = max(running.maria.storage["team_log"], key=lambda r: r["seq"])
        return last["seq"], last["hash"]

    assert recorded() == end()
    alone = running.team.record("folder.key", ADMIN, {
        "folder": "01JF0000000000000000000002", "gen": 0, "dek_id": K2, "prev_dek_id": None})
    running.team.accept(alone)
    assert (await _append(running.client, running.team, ADMIN, alone)).status_code == 200
    assert recorded() == end() and end()[0] == 6
    with_a_push = running.team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": "write"})
    running.team.accept(with_a_push)
    resp = await _push(running.client, running.team, ADMIN,
                       [_obj(running.team.sk[ADMIN], FOLDER, "node", _sealed(K1, b"2"), version=2)], [with_a_push])
    assert resp.status_code == 200, resp.text
    assert recorded() == end() and end()[0] == 7
    # A refused one moves neither.
    assert (await _append(running.client, running.team, ADMIN, alone)).status_code == 409
    assert recorded() == end() and end()[0] == 7
    await running.start()


@pytest.mark.asyncio
async def test_what_a_device_puts_back_after_a_whole_restore_moves_the_recorded_end(running):
    """The backup is whole and older. Today's devices bring what came after it
    (POST /api/team-log/restore), as they always did, and work goes on."""
    backup = copy.deepcopy(dict(running.maria.storage))
    more = running.team.record("access.set", ADMIN, {"folder": FOLDER, "user_id": CAROL, "level": "write"})
    running.team.accept(more)
    assert (await _append(running.client, running.team, ADMIN, more)).status_code == 200
    running.maria.storage.clear()
    running.maria.storage.update(backup)
    await running.start()
    resp = await running.client.post("/api/team-log/restore", json={"records": [more]},
                                     headers=_auth(running.team.token[ADMIN]))
    assert resp.status_code == 200, resp.text
    assert running.maria.storage["commit_counter"][0]["log_seq"] == 6
    assert (await running.push(ITEMS[2])).status_code == 200
    await running.start()


@pytest.mark.asyncio
async def test_a_log_and_no_account_at_all_is_refused(running):
    """Nobody sent anything yet: without this the server would let the next
    comer found a team (bootstrap) under the log of another."""
    for table in ("users", "sync_state", "vault_objects", "commit_log"):
        running.maria.storage[table].clear()
    running.maria.storage["commit_counter"][0]["next_seq"] = 1
    await _refused(running, "users has no account")


@pytest.mark.asyncio
async def test_a_member_the_log_names_without_an_account_is_no_loss(running):
    """After a whole restore: her device joins again with its key (rejoin)."""
    running.maria.storage["users"][:] = [u for u in running.maria.storage["users"] if u["id"] != CAROL]
    await running.start()
    assert (await running.pull()).status_code == 200


@pytest.mark.asyncio
async def test_what_the_cleanup_deleted_is_no_loss(running):
    """The last push was a deletion and its tombstones are gone (gc_floor_seq)."""
    storage = running.maria.storage
    storage["vault_objects"][:] = [o for o in storage["vault_objects"] if o["id"] == FOLDER]
    storage["commit_counter"][0]["gc_floor_seq"] = storage["commit_counter"][0]["next_seq"] - 1
    await running.start()
    assert (await running.pull()).status_code == 200


# -- The process around it ------------------------------------------------------

@pytest.fixture
def lifespan(monkeypatch, tmp_path):
    """main.lifespan on a double; which of its background tasks were started."""
    monkeypatch.setattr(ServerConfig, "from_env", classmethod(lambda cls: ServerConfig(
        jwt_signing_key_path=str(tmp_path / "jwt_key.bin"), hmac_server_secret="s" * 32)))
    started = []

    def note(name):
        async def task(*_args, **_kwargs):
            started.append(name)
        return task

    async def connect(_self):
        pass

    monkeypatch.setattr(main, "_periodic_cleanup", note("cleanup"))
    monkeypatch.setattr("server.app.backup.keep", note("backup"))
    monkeypatch.setattr(main, "_db_watchdog", note("watchdog"))
    monkeypatch.setattr(Database, "connect", connect)

    def run(maria: Maria):
        team_log.forget_cache()
        monkeypatch.setattr(main, "Database", lambda _config: maria.server())
        return main.lifespan(main.app), started

    return run


@pytest.mark.asyncio
async def test_a_refusing_worker_stays_and_says_so(running, lifespan):
    """One that ended here was started again by uvicorn twice a second. The
    watchdog ends it after a few minutes instead: a restored backup is served
    without anybody restarting anything."""
    _cut_log(running.maria, 0)
    context, started = lifespan(running.maria)
    async with context:
        await asyncio.sleep(0)
        assert started == ["watchdog"]
        health = await running.client.get("/health")
        assert health.status_code == 503
        assert (await running.pull()).status_code == 503
        with pytest.raises(HTTPException):
            await main._db_ping(dependencies.get_db())  # what the watchdog counts


@pytest.mark.asyncio
async def test_a_serving_worker_runs_its_tasks(running, lifespan):
    context, started = lifespan(running.maria)
    async with context:
        await asyncio.sleep(0)
        assert sorted(started) == ["backup", "cleanup", "watchdog"]
        assert (await running.client.get("/health")).status_code == 200


def test_every_api_route_asks_first_whether_the_database_is_whole():
    routes = [r for r in main.app.routes if getattr(r, "path", "").startswith("/api")]
    assert len(routes) > 30
    for route in routes:
        first = route.dependant.dependencies[0].call
        assert first is dependencies.whole_database, route.path
