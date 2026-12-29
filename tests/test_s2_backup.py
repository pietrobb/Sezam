"""The server backs itself up, and one command restores it (server/app/backup.py,
restore.py, team_changes.py).

Until now a backup was a cron job each operator had to think of, and a restore
four commands of which the first deleted the database. The real ``Database``
and the real API run on tests/schema_double.py here; the same on a real MariaDB
(killed, full, busy) is tests/test_s2_backup_mariadb.py.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import pathlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

pytest.importorskip("aiomysql")

from fastapi import HTTPException  # noqa: E402

from server.app import dependencies, team_log  # noqa: E402
from tests.schema_double import Maria, next_sezam  # noqa: E402
from tests.test_s1_upgrade import _of_a_trial, _old, _start, the_next_one  # noqa: E402,F401
from tests.test_s1_whole_database import ITEMS, _cut_log, running  # noqa: E402,F401
from tests.test_server_spec import app_client, mock_db  # noqa: E402,F401  (fixtures)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, _append, tl  # noqa: E402


def _files(maria: Maria, pattern: str = "sezam-*.sql.gz") -> list[str]:
    return sorted(path.name for path in maria.backups.glob(pattern))


def _data(maria: Maria) -> dict:
    """Every table with every column of it."""
    names = {}
    for column in maria.columns:
        names.setdefault(column["TABLE_NAME"], []).append(column["COLUMN_NAME"])
    return {table: [{name: row.get(name) for name in columns} for row in maria.storage[table]]
            for table, columns in names.items()}


async def _change(running, kind: str, data: dict) -> None:  # noqa: F811
    record = running.team.record(kind, ADMIN, data)
    resp = await _append(running.client, running.team, ADMIN, record)
    assert resp.status_code == 200, resp.text
    running.team.accept(record)


@pytest.fixture
def clock(monkeypatch):
    """The time of the backups; ``clock.now += 60`` moves it."""
    from server.app import backup
    clock = SimpleNamespace(now=time.time())
    monkeypatch.setattr(backup, "time", SimpleNamespace(
        time=lambda: clock.now, monotonic=lambda: clock.now, gmtime=time.gmtime, strftime=time.strftime,
        strptime=time.strptime))
    return clock


@pytest.fixture
def keeper(running):  # noqa: F811
    from server.app import backup
    return backup.Keeper(dependencies.get_db(), running.maria.config)


def _restore(maria: Maria, name: str | None = None, said: list | None = None, **options) -> None:
    from server.app import backup, restore
    chosen = restore.choose(maria.config.backup_dir, name or backup.newest(maria.config.backup_dir).path.name, input)
    return restore.restore(maria.config, chosen, (said if said is not None else []).append, **options)


# -- A backup by itself -------------------------------------------------------

@pytest.mark.usefixtures("the_next_one")
def test_an_upgrade_leaves_the_database_of_before_it_in_a_file():
    """7092c14 asked the operator to have made one himself."""
    maria = _old()
    before = _data(maria)
    _start(maria)
    files = _files(maria)
    assert len(files) == 1 and files[0].endswith("-before-upgrade.sql.gz")
    other = Maria()
    text = gzip.decompress((maria.backups / files[0]).read_bytes()).decode("utf-8", "surrogateescape")

    async def pour():
        conn = await other.connect_alone()
        for line in text.splitlines():
            if not line.startswith("--"):
                await conn.query(line.rstrip(";").encode("utf-8", "surrogateescape"))

    asyncio.run(pour())
    assert _data(other) == before  # by hand too: 'gunzip -c FILE | mariadb sezam'


@pytest.mark.usefixtures("the_next_one")
def test_a_step_that_stopped_half_way_keeps_the_backup_of_before_it():
    maria = _old()
    maria.dies_before = "UPDATE server_instance SET schema_version"
    with pytest.raises(Exception):
        asyncio.run(maria.server().create_schema())
    first = _files(maria)
    maria.dies_before = None
    _start(maria)
    assert _files(maria) == first and len(first) == 1


@pytest.mark.usefixtures("the_next_one")
def test_an_upgrade_tried_again_after_the_old_sezam_went_on_makes_another_backup():
    """The upgrade stopped, and the operator went back to the old Sezam for a week."""
    maria = _old()
    maria.dies_before = "UPDATE server_instance SET schema_version"
    with pytest.raises(Exception):
        asyncio.run(maria.server().create_schema())
    first = _files(maria)
    maria.dies_before = None
    maria.storage["vault_objects"].append({"id": "O3", "owner_id": "U1", "commit_seq": 3, "is_deleted": 0})
    maria.storage["commit_log"].append({"last_seq": 3, "first_seq": 3, "token": "u" * 32})
    maria.storage["commit_counter"][0]["next_seq"] = 4
    _start(maria)
    assert len(first) == 1 and len(_files(maria)) == 2


@pytest.mark.usefixtures("the_next_one")
def test_an_old_database_without_its_counter_is_refused_with_a_reason():
    maria = _old()
    maria.storage["commit_counter"].clear()
    with pytest.raises(HTTPException) as refused:
        asyncio.run(maria.server().create_schema())
    assert "commit_counter has lost its row" in str(refused.value) and _files(maria) == []


@pytest.mark.usefixtures("the_next_one")
def test_no_place_for_a_backup_no_upgrade():
    maria = _old()
    (maria.backups / "file").write_text("")
    maria.config.backup_dir = str(maria.backups / "file")
    before = _data(maria)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(maria.server().create_schema())
    assert "cannot write to" in str(refused.value) and "SEZAM_BACKUP_DIR" in str(refused.value)
    assert _data(maria) == before


@pytest.mark.asyncio
async def test_one_backup_a_day(running, keeper, clock):  # noqa: F811
    await keeper.look()
    assert len(_files(running.maria)) == 1
    for _ in range(5):
        clock.now += 4 * 3600
        await keeper.look()
    assert len(_files(running.maria)) == 1
    clock.now += 4 * 3600
    await keeper.look()
    assert len(_files(running.maria)) == 2


@pytest.mark.asyncio
async def test_ten_changes_of_the_team_make_one_backup(running, keeper, clock):  # noqa: F811
    await keeper.look()
    for n in range(10):
        clock.now += 5
        await _change(running, "access.set", {"folder": FOLDER, "user_id": CAROL, "level": ("write", "read")[n % 2]})
        await keeper.look()
    assert len(_files(running.maria)) == 1
    clock.now += 60
    await keeper.look()
    await keeper.look()
    assert len(_files(running.maria)) == 2


@pytest.mark.asyncio
async def test_a_new_password_makes_a_backup(running, keeper, clock):  # noqa: F811
    await keeper.look()
    bob = next(u for u in running.maria.storage["users"] if u["id"] == BOB)
    bob["encrypted_keypair"] = b"sealed with a new password"
    for _ in range(3):
        clock.now += 35
        await keeper.look()
    assert len(_files(running.maria)) == 2


@pytest.mark.asyncio
async def test_workers_that_see_the_same_make_one(running, clock):  # noqa: F811
    from server.app import backup
    workers = [backup.Keeper(dependencies.get_db(), running.maria.config) for _ in range(4)]
    await asyncio.gather(*(w.look() for w in workers))
    clock.now += 5
    for w in workers:
        await w.look()
    assert len(_files(running.maria)) == 1
    await backup._take(running.maria.config, None)  # it saw none; another one made it before its turn
    assert len(_files(running.maria)) == 1


@pytest.mark.asyncio
async def test_a_backup_is_what_one_moment_saw(running, keeper):  # noqa: F811
    """A push lands while the backup is written: all of it is in it, or nothing."""
    maria, before = running.maria, _data(running.maria)
    late = {"id": "01JE00000000000000000000C1", "object_type": "entry", "owner_id": BOB, "commit_seq": 99,
            "payload": b"later", "is_deleted": 0}
    maria.at["SELECT * FROM `sync_state`"] = lambda: maria.storage["vault_objects"].append(late)
    await keeper.look()
    assert late in maria.storage["vault_objects"]
    await _restore(maria)
    assert _data(maria) == before


@pytest.mark.asyncio
async def test_a_database_that_is_not_whole_makes_no_backup_and_is_not_served(running, monkeypatch):  # noqa: F811
    """It would push the good ones out, one a day."""
    from server.app import backup
    monkeypatch.setattr(backup, "LOOK_EVERY_S", 0)
    running.maria.storage["commit_log"].clear()
    db = dependencies.get_db()
    await asyncio.wait_for(backup.keep(db, running.maria.config), 10)
    assert _files(running.maria) == [] and db.refusal is not None


@pytest.mark.asyncio
async def test_a_new_empty_database_makes_no_backup_by_itself(running, clock):  # noqa: F811
    """After 'docker compose down -v' and up it was the newest good backup, and
    the ones of the team went, one a day."""
    from server.app import backup
    team = [_fake(running.maria.backups, clock.now - n * 86_400) for n in range(1, 4)]
    new = Maria()
    new.config.backup_dir = running.maria.config.backup_dir
    db = new.server()
    await db.create_schema()
    keeper = backup.Keeper(db, new.config)
    for _ in range(40):
        await keeper.look()
        clock.now += 86_400
    assert _files(running.maria) == sorted(team)
    path = await backup._now(new.config)  # who asks for one gets it, and the list says what it is
    clock.now += 1
    first, *others = backup.table(new.config.backup_dir)[:4]
    assert path.name in first and "EMPTY" in first and not any("EMPTY" in line for line in others)
    new.storage["users"].append(dict(running.maria.storage["users"][0]))
    new.storage["sync_state"].append({"user_id": new.storage["users"][0]["id"], "key_epoch": 0})
    clock.now += 86_400
    await keeper.look()  # the first account: from here on by itself
    assert len(_files(running.maria)) == 5


@pytest.mark.asyncio
async def test_a_database_that_lost_its_accounts_is_no_new_one(running, monkeypatch):  # noqa: F811
    from server.app import backup
    monkeypatch.setattr(backup, "LOOK_EVERY_S", 0)
    running.maria.storage["users"].clear()
    db = dependencies.get_db()
    await asyncio.wait_for(backup.keep(db, running.maria.config), 10)
    assert _files(running.maria) == [] and db.refusal is not None


@pytest.mark.asyncio
async def test_a_large_row_is_a_statement_of_its_own(running, keeper):  # noqa: F811
    """Two share links of any member, each taken by MariaDB, were one statement
    it refuses (max_allowed_packet), and no backup with them could be restored."""
    from server.app import backup
    for name, blob in (("a", b"x" * 990_000), ("b", b"\0" * 7_950_000), ("c", b"x" * 990_000), ("d", b"x" * 990_000)):
        running.maria.storage["shared_links"].append({"id": name, "encrypted_blob": blob, "created_by": BOB})
    await keeper.look()
    path, = running.maria.backups.glob("sezam-*.sql.gz")
    lengths = [len(line) for line in backup.statements(path) if line.startswith(b"INSERT INTO `shared_links`")]
    assert len(lengths) == 4 and max(lengths) < 2 * 7_950_000 + 200


@pytest.mark.asyncio
async def test_a_backup_the_disk_did_not_keep_is_none(running, keeper, monkeypatch):  # noqa: F811
    from server.app import backup
    fsync = os.fsync
    monkeypatch.setattr(backup.os, "fsync", lambda handle: (fsync(handle), os.truncate(handle, 300)))
    with pytest.raises(backup.BackupError, match="damaged"):
        await keeper.look()
    assert _files(running.maria) == [] and _files(running.maria, ".sezam-*") == []


@pytest.mark.asyncio
async def test_a_backup_that_was_killed_is_none(running, keeper):  # noqa: F811
    maria = running.maria
    maria.dies_before = "SELECT * FROM `users`"
    with pytest.raises(Exception):
        await keeper.look()
    assert _files(maria) == []
    (maria.backups / ".sezam-killed").write_bytes(b"half")
    maria.dies_before = None
    await keeper.look()
    assert len(_files(maria)) == 1 and _files(maria, ".sezam-*") == []


# -- What is kept -------------------------------------------------------------

def _fake(directory: pathlib.Path, made: float, label: str = "", size: int = 1000) -> str:
    from server.app import backup
    path = directory / f"sezam-{backup._stamp(made)}{label}.sql.gz"
    path.write_bytes(gzip.compress(b'-- sezam backup 1 {"team": "an older one", "whole": "yes"}\n') + b"\0" * size)
    return path.name


@pytest.mark.asyncio
async def test_what_is_kept(running, keeper, clock):  # noqa: F811
    maria, day = running.maria, 86_400
    noon = clock.now = (clock.now // day) * day + day / 2
    twice = {n: [_fake(maria.backups, noon - n * day - h * 3600) for h in (6, 0)] for n in range(1, 60)}
    before = {n: _fake(maria.backups, noon - n * day, "-before-upgrade") for n in (5, 45)}
    (maria.backups / "mine.sql.gz").write_text("not one of ours")
    await keeper.look()
    kept = _files(maria)
    for n, (morning, midday) in twice.items():
        assert (morning in kept) == (n == 1), n  # everything of two days
        assert (midday in kept) == (n <= 29), n  # then one a day, thirty days
    assert before[5] in kept and before[45] not in kept
    assert (maria.backups / "mine.sql.gz").exists()


@pytest.mark.asyncio
async def test_never_fewer_than_three(running, keeper, clock):  # noqa: F811
    then = (clock.now // 86_400 - 90) * 86_400
    old = [_fake(running.maria.backups, then + hour * 3600) for hour in range(5)]
    await keeper.look()
    assert _files(running.maria)[:-1] == old[-2:]


@pytest.mark.asyncio
async def test_a_clock_that_jumped_deletes_nothing_and_stops_nothing(running, keeper, clock):  # noqa: F811
    maria, day = running.maria, 86_400
    old = [_fake(maria.backups, clock.now - n * day) for n in range(1, 4)]
    clock.now += 3000 * day  # a wrong clock, for one backup
    await keeper.look()
    clock.now -= 3000 * day
    await keeper.look()  # the one from the future is not the last one
    clock.now += day
    await keeper.look()
    assert len(_files(maria)) == 6 and set(old) < set(_files(maria))


@pytest.mark.asyncio
async def test_a_clock_that_was_wrong_once_costs_no_backup(running, keeper, clock):  # noqa: F811
    """One backup from 40 days ahead: the days were counted from it."""
    maria, day = running.maria, 86_400
    clock.now = clock.now // day * day + day * 0.9
    before = [_fake(maria.backups, clock.now - n * day, label)
              for n, label in ((20, "-before-upgrade"), (15, "-before-restore"))]
    today = [_fake(maria.backups, clock.now - n * 3600) for n in (6, 4, 2)]
    ahead = _fake(maria.backups, clock.now + 40 * day)
    for hour in range(4):  # an hour apart, each after a change of the team
        clock.now += 3600 * 2
        await _change(running, "access.set", {"folder": FOLDER, "user_id": CAROL, "level": ("write", "read")[hour % 2]})
        for _ in range(2):
            await keeper.look()
            clock.now += 61
    assert {*before, *today, ahead} < set(_files(maria)) and len(_files(maria)) == 6 + 4


@pytest.mark.asyncio
async def test_a_clock_that_is_ahead_leaves_the_way_back_from_the_last_upgrade(running, keeper, clock):  # noqa: F811
    maria, day = running.maria, 86_400
    label = _fake(maria.backups, clock.now - day, "-before-upgrade")
    clock.now += 100 * day
    await keeper.look()
    assert label in _files(maria)


@pytest.mark.asyncio
async def test_a_clock_set_back_deletes_nothing_and_not_the_backup_just_made(running, clock):  # noqa: F811
    from server.app import backup
    maria = running.maria
    there = [_fake(maria.backups, clock.now - n * 86_400) for n in range(40)]
    there.append(_fake(maria.backups, clock.now - 60 * 86_400, "-before-upgrade"))
    clock.now -= 100 * 86_400
    for _ in range(3):
        path = await backup._now(maria.config)
        clock.now += 86_400
        assert path.exists() and set(there) < set(_files(maria))
    assert "clock was wrong" in backup.table(maria.backups)[0] and "clock" not in backup.table(maria.backups)[-1]


@pytest.mark.asyncio
async def test_no_rule_deletes_the_backup_just_made_or_the_one_being_restored(running, clock, monkeypatch):  # noqa: F811
    from server.app import backup
    maria = running.maria
    old, held = (_fake(maria.backups, clock.now - n * 86_400) for n in (2, 1))
    hold = next(b for b in backup.backups(maria.backups) if b.path.name == held)
    monkeypatch.setattr(backup, "_kept", lambda found: set())
    async with backup.alone(maria.config) as conn:
        path = await backup.write(conn, maria.backups, hold=hold)
    assert _files(maria) == [held, path.name]


@pytest.mark.asyncio
async def test_an_old_backup_that_cannot_be_deleted_costs_no_new_one(running, keeper, clock, monkeypatch, caplog):  # noqa: F811
    """Somebody made it read-only for good ('chattr +i'): no restore, either."""
    maria = running.maria
    await keeper.look()
    then, (good,) = _data(maria), _files(maria)
    day = (clock.now // 86_400 - 40) * 86_400
    protected = [_fake(maria.backups, day + n * 3600) for n in range(5)]  # the rule keeps the last one
    unlink = pathlib.Path.unlink

    def refused(self, *args, **options):
        if self.name in protected:
            raise PermissionError(1, "Operation not permitted")
        return unlink(self, *args, **options)

    monkeypatch.setattr(pathlib.Path, "unlink", refused)
    assert (await running.push(ITEMS[2])).status_code == 200
    await _restore(maria, good)
    assert _data(maria) == then and set(protected) < set(_files(maria)) and f"{protected[0]} stays" in caplog.text


@pytest.mark.asyncio
async def test_a_restore_and_an_upgrade_beside_a_backup_from_the_future(running, keeper, clock, monkeypatch):  # noqa: F811
    """Both keep the database of before first; it was deleted again at once, and
    the restore ended with a TypeError each time."""
    maria = running.maria
    await keeper.look()
    then, (good,) = _data(maria), _files(maria)
    _fake(maria.backups, clock.now + 40 * 86_400)
    assert (await running.push(ITEMS[2])).status_code == 200
    said: list = []
    await _restore(maria, good, said)
    kept, = _files(maria, "*-before-restore.sql.gz")
    assert _data(maria) == then and kept in "\n".join(said)
    next_sezam(monkeypatch)
    older = _old()
    _fake(older.backups, clock.now + 40 * 86_400)
    await asyncio.to_thread(_start, older)
    assert len(_files(older, "*-before-upgrade.sql.gz")) == 1


def _disk(monkeypatch, maria: Maria, room: int) -> None:
    """A disk on which ``room`` bytes are free for backups beside the present files."""
    from server.app import backup
    total = room + backup.RESERVE_BYTES + sum(p.stat().st_size for p in maria.backups.iterdir())

    def usage(_path):
        used = sum(p.stat().st_size for p in maria.backups.iterdir())
        return SimpleNamespace(total=10**12, free=total - used)

    monkeypatch.setattr(backup.shutil, "disk_usage", usage)


@pytest.mark.asyncio
async def test_a_full_disk_costs_the_oldest_backups_and_never_the_last_three(running, keeper, clock, monkeypatch):  # noqa: F811
    maria = running.maria
    old = [_fake(maria.backups, clock.now - n * 86_400, size=300_000) for n in range(1, 8)]
    _disk(monkeypatch, maria, 0)
    await keeper.look()
    kept = _files(maria)
    assert old[-1] not in kept and set(old[:3]) < set(kept)
    assert len(kept) > 4  # only what had to go


@pytest.mark.asyncio
async def test_the_last_three_are_not_given_for_a_fourth(running, keeper, clock, monkeypatch):  # noqa: F811
    from server.app import backup
    maria = running.maria
    old = [_fake(maria.backups, clock.now - n * 86_400, size=300_000) for n in range(1, 4)]
    _disk(monkeypatch, maria, 0)
    with pytest.raises(backup.BackupError, match="is full"):
        await keeper.look()
    assert _files(maria) == sorted(old)


@pytest.mark.asyncio
async def test_a_full_disk_and_a_clock_set_back_leave_the_last_three(running, keeper, clock, monkeypatch):  # noqa: F811
    from server.app import backup
    maria = running.maria
    old = [_fake(maria.backups, clock.now - n * 86_400, size=300_000) for n in range(1, 4)]
    clock.now -= 100 * 86_400
    _disk(monkeypatch, maria, 0)
    with pytest.raises(backup.BackupError, match="is full"):
        await keeper.look()
    assert _files(maria) == sorted(old)


@pytest.mark.asyncio
async def test_a_full_disk_does_not_cost_the_last_three_for_those_from_the_future(running, keeper, clock, monkeypatch):  # noqa: F811
    maria = running.maria
    old = [_fake(maria.backups, clock.now - n * 86_400, size=300_000) for n in range(1, 8)]
    label = _fake(maria.backups, clock.now - 9 * 86_400, "-before-upgrade", size=300_000)
    for n in range(3):
        _fake(maria.backups, clock.now + (40 + n) * 86_400, size=300_000)
    _fake(maria.backups, clock.now + 44 * 86_400, "-before-restore", size=300_000)
    _disk(monkeypatch, maria, -1_100_000)
    await keeper.look()
    kept = _files(maria)
    assert {label, *old[:3]} < set(kept) and not set(old[3:]) & set(kept)


@pytest.mark.asyncio
async def test_a_disk_too_full_for_a_backup_leaves_all_there_are(running, keeper, clock, monkeypatch, caplog):  # noqa: F811
    from server.app import backup
    maria = running.maria
    old = [_fake(maria.backups, clock.now - n * 86_400, size=10) for n in range(1, 8)]
    _disk(monkeypatch, maria, 0)
    monkeypatch.setattr(backup, "LOOK_EVERY_S", 0)
    task = asyncio.create_task(backup.keep(dependencies.get_db(), maria.config))
    for _ in range(500):
        await asyncio.sleep(0.01)
        if "NO BACKUP" in caplog.text:
            break
    assert not task.done()  # it tries again later
    task.cancel()
    assert _files(maria) == sorted(old)
    assert "is full" in caplog.text and "24 hours old" in caplog.text
    assert (await running.pull()).status_code == 200  # the server goes on
    assert (await running.push(ITEMS[2])).status_code == 200


@pytest.mark.asyncio
async def test_a_disk_that_does_not_answer_ends_neither_the_service_nor_the_backups(running, monkeypatch, caplog):  # noqa: F811
    """A disk with errors, a network disk that is gone. The backups go on when it is back."""
    from server.app import backup
    maria = running.maria
    monkeypatch.setattr(dependencies.get_config(), "backup_dir", maria.config.backup_dir)
    monkeypatch.setattr(backup, "LOOK_EVERY_S", 0)
    monkeypatch.setattr(backup, "RETRY_S", 0)
    backups = backup.backups

    def gone(_directory):
        raise OSError(116, "Stale file handle")

    monkeypatch.setattr(backup, "backups", gone)
    task = asyncio.create_task(backup.keep(dependencies.get_db(), maria.config))
    for _ in range(500):
        await asyncio.sleep(0.01)
        if caplog.text.count("NO BACKUP: [Errno 116]") > 1:
            break
    health = await running.client.get("/health")
    assert health.status_code == 200 and health.json()["backup_age_hours"] is None
    monkeypatch.setattr(backup, "backups", backups)
    for _ in range(500):
        await asyncio.sleep(0.01)
        if task.done() or _files(maria):
            break
    assert not task.done() and len(_files(maria)) == 1
    task.cancel()


@pytest.mark.asyncio
async def test_a_disk_that_hangs_does_not_hold_the_requests_up(running, keeper, monkeypatch):  # noqa: F811
    from server.app import backup
    back, backups, seen = threading.Event(), backup.backups, []

    def hangs(directory):
        seen.append(back.wait(5))
        return backups(directory)

    monkeypatch.setattr(backup, "backups", hangs)
    looking = asyncio.create_task(keeper.look())
    await asyncio.sleep(0.2)
    assert (await running.pull()).status_code == 200 and seen == []  # it hangs still
    back.set()
    await looking
    assert seen[0] and len(_files(running.maria)) == 1


@pytest.mark.asyncio
async def test_a_disk_that_hangs_for_longer_stops_no_push(running, monkeypatch):  # noqa: F811
    """Docker asks /health every ten seconds, and a push needs a thread too."""
    from server.app import backup
    back = threading.Event()
    monkeypatch.setattr(backup, "backups", lambda directory: back.wait(30) and [])
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(8))  # a worker's on four cores
    checks = [asyncio.create_task(running.client.get("/health")) for _ in range(8)]
    await asyncio.sleep(0.5)
    try:
        assert (await asyncio.wait_for(running.push(ITEMS[2]), 10)).status_code == 200
    finally:
        back.set()
        await asyncio.gather(*checks)


@pytest.mark.asyncio
async def test_a_disk_that_fills_up_meanwhile_leaves_no_half_backup(running, keeper, monkeypatch):  # noqa: F811
    from server.app import backup
    maria = running.maria
    _disk(monkeypatch, maria, 10**9)
    maria.at["SELECT * FROM `users`"] = lambda: _disk(monkeypatch, maria, -backup.RESERVE_BYTES)
    with pytest.raises(backup.BackupError, match="filled up"):
        await keeper.look()
    assert _files(maria) == [] and _files(maria, ".sezam-*") == []


@pytest.mark.asyncio
async def test_mariadb_that_dies_in_the_middle_ends_one_backup_and_not_all_later_ones(running, monkeypatch, caplog):  # noqa: F811
    from server.app import backup
    maria = running.maria
    monkeypatch.setattr(backup, "LOOK_EVERY_S", 0)
    monkeypatch.setattr(backup, "RETRY_S", 0)
    maria.at["SELECT * FROM `users`"] = lambda: maria.at.update(
        {"the next row": lambda: [c.close() for c in maria.connections if maria.locks.get(backup.LOCK) is c]})
    task = asyncio.create_task(backup.keep(dependencies.get_db(), maria.config))
    for _ in range(500):
        await asyncio.sleep(0.01)
        if task.done() or _files(maria):
            break
    assert not task.done() and "NO BACKUP: (2013" in caplog.text and len(_files(maria)) == 1
    task.cancel()


@pytest.mark.asyncio
async def test_the_server_says_how_old_the_last_backup_is(running, keeper, clock, monkeypatch):  # noqa: F811
    monkeypatch.setattr(dependencies.get_config(), "backup_dir", running.maria.config.backup_dir)

    async def age():
        return (await running.client.get("/health")).json()["backup_age_hours"]

    assert await age() is None
    for _ in range(2):  # it is made; it is seen
        await keeper.look()
    clock.now += 7 * 3600
    assert await age() == 7


# -- The readable file --------------------------------------------------------

def _changes(maria: Maria) -> list[tuple[str, dict]]:
    text = (maria.backups / "team-changes.log").read_text()
    return [(line.split("  {")[0], json.loads("{" + line.split("  {", 1)[1])) for line in text.splitlines()]


@pytest.mark.asyncio
async def test_the_file_beside_the_backups_says_who_was_removed(running, keeper):  # noqa: F811
    await keeper.look()
    before = _changes(running.maria)
    await _change(running, "member.remove", {"user_id": CAROL})
    await keeper.look()
    (sentence, content), = _changes(running.maria)[len(before):]
    carol = next(u for u in running.maria.storage["users"] if u["id"] == CAROL)
    assert carol["username"] in sentence and "removed, by" in sentence and " UTC " in sentence
    # The signed record itself: nobody can write another one into the file.
    stored = running.maria.storage["team_log"][-1]
    assert content["record"] == {k: stored[k] for k in ("body", "sig")} and content["hash"] == stored["hash"]
    records = [content["record"] for _, content in _changes(running.maria) if "record" in content]
    assert tl.replay(records).head_hash == stored["hash"]


@pytest.mark.asyncio
async def test_the_file_is_only_ever_added_to_and_heals_after_a_crash(running, keeper):  # noqa: F811
    from server.app import backup
    maria = running.maria
    await keeper.look()
    path = maria.backups / "team-changes.log"
    whole = path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600
    path.write_bytes(whole[:-30])  # a crash in the last line
    await backup.Keeper(dependencies.get_db(), maria.config).look()
    healed = path.read_bytes()
    assert healed.startswith(whole[:-30] + b"\n") and len(healed.splitlines()) == len(whole.splitlines()) + 1
    await backup.Keeper(dependencies.get_db(), maria.config).look()
    assert path.read_bytes() == healed


@pytest.mark.asyncio
async def test_what_somebody_wrote_into_the_file_stops_no_backup(running, keeper):  # noqa: F811
    maria = running.maria
    (maria.backups / "team-changes.log").write_text(
        'hello\nx  {"account": "' + BOB + '", "login": 5}\nx  {"account": 1, "login": "a", "epoch": "b", "at": 1}\n[]\nx  {"at": 1, "hash": [1]}\n')
    await keeper.look()
    assert len(_files(maria)) == 1


@pytest.mark.asyncio
async def test_a_name_makes_no_line_of_its_own(running, keeper):  # noqa: F811
    maria = running.maria
    bob = next(u for u in maria.storage["users"] if u["id"] == BOB)
    bob["username"] = 'bob\n2026-01-01 00:00 UTC carol removed  {"hash": "x"}'
    await keeper.look()
    assert all("removed" not in line or '{"hash": "x"}' not in line.split("  {")[0]
               for line in (maria.backups / "team-changes.log").read_text().splitlines())
    assert len(_changes(maria)) == len(maria.storage["team_log"]) + len(maria.storage["users"])


# -- Restore ------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_restore_brings_the_whole_database_of_then_back(running, keeper):  # noqa: F811
    maria = running.maria
    await keeper.look()
    then = _data(maria)
    assert (await running.push(ITEMS[2])).status_code == 200
    await _change(running, "member.remove", {"user_id": CAROL})
    await keeper.look()
    later, said, connection = _data(maria), [], maria.connection
    maria.sql.clear()
    await _restore(maria, said=said)
    assert _data(maria) == then
    assert connection.closed  # the service's; what it had not committed is gone with it
    assert sum(s.startswith("RENAME") for s in maria.sql) == 1  # all at once (test_s2_backup_mariadb.py kills it there)
    team_log.forget_cache()
    await running.start()
    assert (await running.pull()).status_code == 200
    text = "\n".join(said)
    assert "removed, by" in text and "sezam pull --full-resync" in text  # Carol is back, and the operator knows
    assert "restored from" in (maria.backups / "team-changes.log").read_text()
    # And back again: the database of before the restore is one more backup.
    kept, = _files(maria, "*-before-restore.sql.gz")
    await _restore(maria, kept)
    assert _data(maria) == later


BROKEN = {
    "cut": lambda data: data[:-40],
    "changed": lambda data: gzip.compress(gzip.decompress(data).replace(b"active", b"revoke", 1)),
    "without its end": lambda data: gzip.compress(b"\n".join(gzip.decompress(data).split(b"\n")[:-2]) + b"\n"),
    "with a statement more": lambda data: gzip.compress(gzip.decompress(data) + b"DROP TABLE `users`;\n"),
    "a bit": lambda data: data[:500] + bytes([data[500] ^ 1]) + data[501:],
    "empty": lambda data: b"",
}


@pytest.mark.parametrize("how", BROKEN)
@pytest.mark.asyncio
async def test_a_damaged_backup_is_refused_before_anything_is_touched(running, keeper, how):  # noqa: F811
    from server.app import backup
    maria = running.maria
    await keeper.look()
    path, = maria.backups.glob("sezam-*.sql.gz")
    name = path.name
    path.write_bytes(BROKEN[how](path.read_bytes()))
    maria.sql.clear()
    with pytest.raises(backup.BackupError, match="damaged"):
        await _restore(maria, name)
    assert maria.sql == [] and _files(maria) == [name]
    assert (await running.pull()).status_code == 200


def _rewrite(path: pathlib.Path, **changes) -> None:
    """The first line says something else, with a right checksum."""
    import hashlib
    lines = gzip.decompress(path.read_bytes()).split(b"\n")[:-2]
    start = b"-- sezam backup 1 "
    lines[0] = start + json.dumps(json.loads(lines[0][len(start):]) | changes).encode()
    body = b"\n".join(lines) + b"\n"
    path.write_bytes(gzip.compress(body + b"-- end, sha256 " + hashlib.sha256(body).hexdigest().encode() + b"\n"))


@pytest.mark.parametrize("says, why", [
    ({"version": 99}, "newer Sezam"), ({"whole": "no: it lacks table users"}, "not whole")])
@pytest.mark.asyncio
async def test_a_backup_the_server_could_not_serve_is_refused_at_once(running, keeper, says, why):  # noqa: F811
    from server.app import backup
    await keeper.look()
    path, = running.maria.backups.glob("sezam-*.sql.gz")
    _rewrite(path, **says)
    running.maria.sql.clear()
    with pytest.raises(backup.BackupError, match=why):
        await _restore(running.maria, path.name)
    assert running.maria.sql == []


@pytest.mark.parametrize("number", [0, 1])
@pytest.mark.asyncio
async def test_a_backup_of_a_trial_version_gets_one_sentence_and_nothing_is_touched(running, keeper, number):  # noqa: F811
    """The same sentence as the database itself, before the service stops."""
    from server.app import backup
    maria = running.maria
    await keeper.look()
    path, = maria.backups.glob("sezam-*.sql.gz")
    _rewrite(path, version=number)
    data, text = _data(maria), path.read_bytes()
    maria.sql.clear()
    with pytest.raises(backup.BackupError, match="trial version.*nothing was changed.*new, empty database"):
        await _restore(maria, path.name)
    assert maria.sql == [] and _data(maria) == data
    assert _files(maria) == [path.name] and path.read_bytes() == text
    assert (await running.pull()).status_code == 200


@pytest.mark.asyncio
async def test_a_backup_onto_a_database_of_a_trial_version(running, keeper):  # noqa: F811
    """The operator asks for it by name. What was there is kept in a file."""
    maria, trial = running.maria, _of_a_trial(1)
    await keeper.look()
    good, = maria.backups.glob("sezam-*.sql.gz")
    (trial.backups / good.name).write_bytes(good.read_bytes())
    await _restore(trial, good.name)
    assert _data(trial) == _data(maria)
    assert len(_files(trial, "*-before-restore.sql.gz")) == 1


STEPS = ("SHOW FULL TABLES", "SELECT * FROM `users`", "CREATE TABLE `restoring__users`", "INSERT INTO `restoring__users`",
         "RENAME TABLE", "SELECT IS_USED_LOCK", "DROP TABLE IF EXISTS `replaced__")


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.asyncio
async def test_a_restore_killed_anywhere_leaves_the_old_or_the_new_database(running, keeper, step):  # noqa: F811
    maria = running.maria
    await keeper.look()
    then = _data(maria)
    assert (await running.push(ITEMS[2])).status_code == 200
    before = _data(maria)
    maria.dies_before = step
    with pytest.raises(Exception):
        await _restore(maria)
    maria.dies_before = None
    await running.start()
    assert (await running.pull()).status_code == 200
    assert _data(maria) == (then if step.startswith("DROP TABLE") else before)
    assert not any("__" in table for table in maria.tables())


@pytest.mark.asyncio
async def test_a_full_disk_never_costs_the_backup_that_is_restored(running, keeper, clock, monkeypatch):  # noqa: F811
    maria = running.maria
    await keeper.look()
    then, (chosen,) = _data(maria), _files(maria)
    for n in range(1, 8):
        _fake(maria.backups, clock.now + n, size=300_000)
    assert (await running.push(ITEMS[2])).status_code == 200
    _disk(monkeypatch, maria, 0)
    await _restore(maria, chosen)
    assert _data(maria) == then and chosen in _files(maria)
    assert len(_files(maria)) < 9  # one had to go


@pytest.mark.asyncio
async def test_a_backup_that_turns_out_not_whole_gives_the_old_database_back(running, keeper):  # noqa: F811
    from server.app import backup
    maria = running.maria
    await keeper.look()
    path, = maria.backups.glob("sezam-*.sql.gz")
    lines = gzip.decompress(path.read_bytes()).split(b"\n")
    text = b"\n".join(line for line in lines if not line.startswith(b"INSERT INTO `sync_state`"))
    path.write_bytes(gzip.compress(text))
    _rewrite(path)
    before = _data(maria)
    with pytest.raises(backup.BackupError, match="not in sync_state.*The database of before is back"):
        await _restore(maria, path.name)
    assert _data(maria) == before
    await running.start()


@pytest.mark.asyncio
async def test_the_service_serves_nothing_while_a_backup_is_restored(running, keeper):  # noqa: F811
    maria, seen = running.maria, []
    await keeper.look()
    db = dependencies.get_db()

    def meanwhile():
        with pytest.raises(HTTPException) as refused:
            asyncio.get_running_loop()  # the restore runs on this loop: ask by hand
            coro = db.acquire().__aenter__()
            coro.send(None)
        seen.append(str(refused.value))

    maria.at["INSERT INTO `restoring__users`"] = meanwhile
    await _restore(maria)
    assert seen == ["a backup is being restored"]
    assert (await running.pull()).status_code == 503  # until this worker is a new one
    await running.start()
    assert (await running.pull()).status_code == 200


@pytest.mark.asyncio
async def test_a_start_and_a_backup_wait_for_the_restore_under_way(running, keeper):  # noqa: F811
    """A refusing worker ends every three minutes and starts again: it took the
    tables being filled for the leftovers of a killed restore and dropped them."""
    from server.app import backup
    maria, meanwhile = running.maria, []
    await keeper.look()
    then, server = _data(maria), maria.server()
    last = backup.newest(maria.config.backup_dir)

    def start():
        meanwhile.append(asyncio.ensure_future(server.create_schema()))
        meanwhile.append(asyncio.ensure_future(backup._take(maria.config, last)))

    maria.at["INSERT INTO `restoring__server_instance`"] = start
    await _restore(maria)
    await asyncio.wait_for(asyncio.gather(*meanwhile), 10)
    assert _data(maria) == then and len(_files(maria, "*-before-restore.sql.gz")) == 1 and len(_files(maria)) == 2


@pytest.mark.asyncio
async def test_a_view_the_operator_made_is_not_in_the_way(running, keeper):  # noqa: F811
    running.maria.views.add("people")
    await keeper.look()
    then = _data(running.maria)
    assert (await running.push(ITEMS[2])).status_code == 200
    await _restore(running.maria)
    assert _data(running.maria) == then


@pytest.mark.asyncio
async def test_a_statement_that_is_none_of_a_backup_is_not_run(running, keeper):  # noqa: F811
    from server.app import backup
    maria = running.maria
    await keeper.look()
    before, (path,) = _data(maria), maria.backups.glob("sezam-*.sql.gz")
    lines = gzip.decompress(path.read_bytes()).split(b"\n")
    path.write_bytes(gzip.compress(b"\n".join([*lines[:-2], b"DROP TABLE IF EXISTS `users`;", *lines[-2:]])))
    _rewrite(path)
    with pytest.raises(backup.BackupError, match="not one of a backup"):
        await _restore(maria, path.name)
    await running.start()  # it drops what had been filled
    assert _data(maria) == before


@pytest.mark.asyncio
async def test_a_restore_that_worked_says_so_when_the_readable_file_cannot_be_written(running, keeper, monkeypatch):  # noqa: F811
    from server.app import team_changes
    maria, said = running.maria, []
    await keeper.look()
    path = maria.backups / "team-changes.log"
    await _change(running, "member.remove", {"user_id": CAROL})
    await keeper.look()

    def full(_directory, _lines):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(team_changes, "append", full)
    await _restore(maria, said=said)
    text = "\n".join(said)
    assert "removed, by" in text and "What to do now" in text and "No space left" in text
    assert "restored from" not in path.read_text()


@pytest.mark.asyncio
async def test_a_write_past_the_stopped_service_stops_the_restore(running, keeper):  # noqa: F811
    """A second program on the database that knows nothing of a restore goes on
    after its connections were cut; what it took meanwhile would be lost without a word."""
    from server.app import backup
    maria = running.maria
    await keeper.look()
    counter = maria.storage["commit_counter"][0]
    maria.at["INSERT INTO `restoring__users`"] = lambda: counter.update(next_seq=counter["next_seq"] + 1)
    with pytest.raises(backup.BackupError, match="still writes"):
        await _restore(maria)
    assert maria.storage["commit_counter"][0]["next_seq"] == counter["next_seq"]


@pytest.mark.asyncio
async def test_two_restores_at_once(running, keeper):  # noqa: F811
    from server.app import backup, database
    await keeper.look()
    other = await running.maria.connect_alone()
    running.maria.locks[database.RESTORE_LOCK_NAME] = other
    with pytest.raises(backup.BackupError, match="another restore"):
        await _restore(running.maria)
    assert not other.closed


@pytest.mark.asyncio
async def test_a_restore_onto_a_database_that_lost_a_table(running, keeper):  # noqa: F811
    """What a restore is for. The damaged one is kept too, and says what it is."""
    from server.app import backup
    maria = running.maria
    await keeper.look()
    then = _data(maria)
    maria.lose_table("team_log")
    await _restore(maria)
    assert _data(maria) == then
    kept, = _files(maria, "*-before-restore.sql.gz")
    with pytest.raises(backup.BackupError, match="not whole.*lacks table team_log"):
        await _restore(maria, kept)


@pytest.mark.usefixtures("the_next_one")
def test_a_backup_of_an_older_sezam_is_upgraded():
    maria, new = _old(), Maria()
    _start(new)
    _start(maria)
    upgraded = _data(maria)
    old, = _files(maria)
    maria.storage["vault_objects"].clear()
    asyncio.run(_restore(maria, old))
    assert _data(maria) == upgraded
    assert maria.tables() == new.tables()
    assert len(_files(maria, "*-before-upgrade.sql.gz")) == 1  # the backup it came from is the one


# -- The command --------------------------------------------------------------

@pytest.fixture
def command(running, monkeypatch):  # noqa: F811
    from server.app import backup
    from server.app.config import ServerConfig
    monkeypatch.setattr(ServerConfig, "from_env", classmethod(lambda cls: running.maria.config))
    return lambda *args: asyncio.to_thread(backup.main, list(args))


@pytest.mark.asyncio
async def test_the_operators_command(running, command, capsys, monkeypatch):  # noqa: F811
    maria = running.maria
    assert await command("list") == 0 and "No backup in" in capsys.readouterr().out
    assert await command("restore", "--yes") == 1 and "there is no backup" in capsys.readouterr().err
    assert await command("now") == 0
    then = _data(maria)
    assert (await running.push(ITEMS[2])).status_code == 200
    capsys.readouterr()
    assert await command("restore") == 1  # nobody there to be asked: no guess
    assert "add --yes" in capsys.readouterr().err and _data(maria) != then
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    answers = ["1", "no", "1", "yes"]
    monkeypatch.setattr("builtins.input", lambda _question: answers.pop(0))
    assert await command("restore") == 0
    assert "Nothing was changed" in capsys.readouterr().out and _data(maria) != then
    assert await command("restore") == 0
    assert _data(maria) == then
    assert await command("list") == 0
    out = capsys.readouterr().out
    assert "What to do now" in out and "before restore" in out


@pytest.mark.usefixtures("the_next_one")
def test_a_backup_is_for_nobody_elses_eyes():
    maria = _old()
    maria.config.backup_dir = str(maria.backups / "new")
    _start(maria)
    assert os.stat(maria.config.backup_dir).st_mode & 0o777 == 0o700
    path, = pathlib.Path(maria.config.backup_dir).iterdir()
    assert path.stat().st_mode & 0o777 == 0o600



def test_sezam_status_says_how_old_the_servers_backup_is(monkeypatch):
    from sezam import cli
    from sezam.vault.sync_common import ServerError
    answer: dict = {}

    def request(_server, method, path, **options):
        assert (method, path) == ("GET", "/health") and options["timeout"] <= 5  # 'status' works offline
        if "raises" in answer:
            raise answer["raises"]
        return answer

    monkeypatch.setattr(cli, "_server_request", request)
    said = lambda **now: (answer.clear(), answer.update(now), cli._server_backup_line("http://x"))[2]  # noqa: E731
    assert said(status="ok", backup_age_hours=5) == "Server backup: 5 hours old."
    assert "the server's log" in said(backup_age_hours=300)
    assert "NONE" in said(backup_age_hours=None)
    assert said(status="ok") is None  # an older server
    for failure in (OSError("no route"), ValueError("no JSON"), ServerError(503, "")):
        assert said(raises=failure) is None
