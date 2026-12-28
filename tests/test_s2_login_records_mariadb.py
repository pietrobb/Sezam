"""A password changed since the backup, with a real desktop, a real server and
the real command on a real MariaDB; and what only a real database shows: a kill
after any statement, a password change in the middle of the file's look.

Skipped without SEZAM_TEST_MARIADB (see tests/test_review2_server_mariadb.py).
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

pytest.importorskip("aiomysql")

import aiomysql  # noqa: E402
import click  # noqa: E402

from server.app import backup, database, team_changes  # noqa: E402
from sezam import cli  # noqa: E402
from sezam.vault.log_put_back import full_resync_refusal  # noqa: E402
from sezam.vault.revocation import revoke_member  # noqa: E402
from sezam.vault.sync_client import KeyEpochStale  # noqa: E402
from tests.test_integration_client_server import (  # noqa: E402
    PASSWORD,
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
)
from tests.test_r13_token_from_before_the_account import _change_password  # noqa: E402
from tests.test_review2_server_mariadb import _DSN, _parse_dsn, _signed, mariadb  # noqa: E402,F401
from tests.test_rollback_commit_token_sm7 import sees_rollback  # noqa: E402
from tests.test_s1_upgrade_mariadb import _team, _worker, name  # noqa: E402,F401
from tests.test_s2_backup_mariadb import _restore, config  # noqa: E402,F401

ROOT = pathlib.Path(__file__).resolve().parent.parent
NEW_PASSWORD = "after-the-leak-pw!"


class Service:
    """The server as compose.yaml runs it: a process, and its command beside it."""

    def __init__(self, database: str, directory: pathlib.Path):
        params = _parse_dsn(_DSN)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.url, self.backups, self.process = f"http://127.0.0.1:{self.port}", directory / "backups", None
        self.environment = {
            **os.environ, "SEZAM_DB_HOST": params["host"], "SEZAM_DB_PORT": str(params["port"]),
            "SEZAM_DB_USER": params["user"], "SEZAM_DB_PASSWORD": params["password"], "SEZAM_DB_NAME": database,
            "SEZAM_BACKUP_DIR": str(self.backups), "SEZAM_JWT_KEY_PATH": str(directory / "jwt.key"),
            "SEZAM_HMAC_SECRET": "of-this-test-only-0123456789abcdef", "SEZAM_BASE_URL": self.url,
        }

    def start(self) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "server.app.main:app", "--host", "127.0.0.1", "--port", str(self.port),
             "--log-level", "warning"], cwd=ROOT, env=self.environment)
        for _ in range(300):
            try:
                urllib.request.urlopen(f"{self.url}/health", timeout=2).close()
                return
            except OSError:
                assert self.process.poll() is None, "the server ended"
                time.sleep(0.1)
        raise AssertionError("the server does not answer")

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(20)

    def command(self, *words: str) -> str:
        done = subprocess.run([sys.executable, "-m", "server.app.backup", *words], cwd=ROOT, env=self.environment,
                              capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout


@pytest.fixture
def service(mariadb, name, tmp_path):  # noqa: F811
    service = Service(name, tmp_path)
    service.start()
    yield service
    service.stop()


def _image(database: str) -> dict:
    """Every row there is, as an image of the disk holds them."""
    async def read():
        db = await _worker(database)
        try:
            async with db.acquire() as conn, conn.cursor() as cur:
                await cur.execute("SHOW TABLES")
                rows = {}
                for (table,) in await cur.fetchall():
                    await cur.execute(f"SELECT * FROM `{table}`")
                    rows[table] = await cur.fetchall()
                return rows
        finally:
            await db.close()
    return asyncio.run(read())


def _put_back(database: str, image: dict) -> None:
    async def write():
        db = await _worker(database)
        try:
            async with db.acquire() as conn, conn.cursor() as cur:
                await cur.execute("SET FOREIGN_KEY_CHECKS = 0")
                for table, rows in image.items():
                    await cur.execute(f"DELETE FROM `{table}`")
                    if rows:
                        await cur.executemany(
                            f"INSERT INTO `{table}` VALUES ({', '.join(['%s'] * len(rows[0]))})", rows)
                await cur.execute("SET FOREIGN_KEY_CHECKS = 1")
        finally:
            await db.close()
    asyncio.run(write())


def _opens_all(service: Service, directory: pathlib.Path, password: str, who: str = "admin"):
    """A device nobody has used yet, with nothing but the name and the password."""
    device = _vault(directory, who)
    cli._server_connect_flow(service.url, device, password)
    assert _entry_value(device, "Mine", "bank", "password") == "private"
    assert who != "admin" or _entry_value(device, "Team", "vpn", "password") == "shared"
    return device


def _refused(service: Service, directory: pathlib.Path, password: str, capsys, who: str = "admin") -> None:
    """The server takes it for a wrong password; the desktop then asks for an invitation."""
    device = _vault(directory, who)
    capsys.readouterr()
    with pytest.raises((OSError, click.Abort)):  # nobody answers
        cli._server_connect_flow(service.url, device, password)
    assert "Na tomto serveri nemas ucet" in capsys.readouterr().out
    assert _entry_value(device, "Mine", "bank", "password") is None
    device.lock()


@pytest.mark.parametrize("rekeyed", (False, True))
@pytest.mark.parametrize("by_command", (True, False))
def test_a_new_device_opens_the_vault_with_the_new_password_after_a_restore(service, name, tmp_path, capsys,  # noqa: F811
                                                                             by_command, rekeyed):
    """The whole way: people, a leak, a new password, the older database.

    ``rekeyed``: since the backup a member was removed too, so the folder he
    knew has another key, which the older database lacks; the old one names no
    folder any more."""
    url = service.url
    laptop = _vault(tmp_path / "laptop", "admin")
    mine = laptop.create_node("Mine")
    laptop.create_entry(mine, "bank", [{"key": "password", "value": "private", "sensitive": True}])
    team = laptop.create_node("Team")
    laptop.create_entry(team, "vpn", [{"key": "password", "value": "shared", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = _opens_all(service, tmp_path / "phone", PASSWORD)
    member = _logged_member(url, tmp_path, laptop)
    _share_with_logged_member(url, laptop, member, team)
    _client(laptop, url).push()
    for _ in range(200):  # the background task knows the password, as a server that runs for a while does
        if [e for _, e in team_changes.entries(service.backups) if e.get("epoch") == 0]:
            break
        time.sleep(0.1)
    service.command("now")
    image = _image(name)

    if rekeyed:
        revoke_member(laptop, _client(laptop, url), member)
        _client(laptop, url).push()
    _change_password(laptop, url, PASSWORD, NEW_PASSWORD)

    if by_command:
        first = service.command("list").splitlines()[0].split()[0]
        said = service.command("restore", first, "--yes")
        assert "changed their password after that backup" in said and "admin (" in said
    else:
        service.stop()
        _put_back(name, image)
        service.start()

    tablet = _opens_all(service, tmp_path / "tablet", NEW_PASSWORD)
    _refused(service, tmp_path / "thief", PASSWORD, capsys)

    # The device that made the change goes on, and what it writes gets to the others.
    client = _client(laptop, url)
    assert sees_rollback(client)
    assert full_resync_refusal(client) is None  # as 'sezam pull --full-resync' asks first
    client.full_resync(confirmed=True)
    laptop.create_entry(mine, "later", [{"key": "password", "value": "after", "sensitive": True}])
    client.push()
    _client(tablet, url).pull()
    assert _entry_value(tablet, "Mine", "later", "password") == "after"
    assert _entry_value(tablet, "Team", "vpn", "password") == "shared"
    # A device that still has the old password asks for the new one, and goes on.
    behind = _client(phone, url)
    with pytest.raises(KeyEpochStale):
        behind.full_resync(confirmed=True)
    behind.adopt_rotated_key_material(phone, NEW_PASSWORD)
    _client(phone, url).full_resync(confirmed=True)
    assert _entry_value(phone, "Mine", "later", "password") == "after"
    # Somebody can change it once more, and the last one is the one.
    _change_password(tablet, url, NEW_PASSWORD, NEW_PASSWORD + "2")
    _opens_all(service, tmp_path / "third", NEW_PASSWORD + "2").lock()
    for vault in (laptop, phone, tablet):
        vault.lock()


def _with_a_bank_item(vault) -> str:
    folder = vault.create_node("Mine")
    vault.create_entry(folder, "bank", [{"key": "password", "value": "private", "sensitive": True}])
    return folder


def test_the_way_out_for_one_as_the_restore_prints_it(service, name, tmp_path, capsys):  # noqa: F811
    """Since the backup Bob changed his leaked password, and the admin's is one nobody knows."""
    laptop = _vault(tmp_path / "laptop", "admin")
    _with_a_bank_item(laptop)
    laptop.create_entry(laptop.create_node("Team"), "vpn", [{"key": "password", "value": "shared", "sensitive": True}])
    cli._server_connect_flow(service.url, laptop, PASSWORD)
    _, bob = _logged_member(service.url, tmp_path, laptop, "bob", keep=True)
    _client(bob, service.url).pull()
    _with_a_bank_item(bob)
    _client(bob, service.url).push()
    for _ in range(200):
        if {e["name"] for _, e in team_changes.entries(service.backups) if e.get("keys")} == {"admin", "bob"}:
            break
        time.sleep(0.1)
    night = service.command("now").strip().rsplit("/", 1)[1]
    _change_password(bob, service.url, PASSWORD, NEW_PASSWORD)
    _change_password(laptop, service.url, PASSWORD, "nobody-knows-this-one!")
    said = service.command("restore", night, "--yes")
    assert "  admin (" in said and "  bob (" in said and "add --old-password NAME" in said

    def each_has_the_right_one(when: str) -> None:
        _opens_all(service, tmp_path / f"{when}-admin", PASSWORD).lock()
        _opens_all(service, tmp_path / f"{when}-bob", NEW_PASSWORD, "bob").lock()
        _refused(service, tmp_path / f"{when}-thief", PASSWORD, capsys, "bob")
        _refused(service, tmp_path / f"{when}-stranger", "nobody-knows-this-one!", capsys)

    said = service.command("restore", night, "--yes", "--old-password", "admin")
    assert "opens the vault again of: admin." in said and "  admin (" not in said and "  bob (" in said
    each_has_the_right_one("after")
    service.stop()
    service.start()
    service.command("restore", night, "--yes")
    each_has_the_right_one("again")
    laptop.lock()
    bob.lock()


# -- Killed, and in the middle of each other ----------------------------------

KEYS = ("01JD0000000000000000000007", "01JD0000000000000000000008")


async def _change(db, user: dict, number: int) -> None:
    """What the push of a password change writes; ``number``: which password it is."""
    async with db.transaction() as conn, conn.cursor() as cur:
        await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")
        seq = (await cur.fetchone())[0]
        for n, key in enumerate(KEYS):
            sealed = _signed(user["sk"], key, number, "dek")
            await cur.execute(
                "REPLACE INTO vault_objects (id, object_type, owner_id, signature_user_id, dek_scope, payload, version, "
                "commit_seq, payload_hash, client_signature, modified_at) "
                "VALUES (%s, 'dek', %s, %s, 'folder', FROM_BASE64(%s), %s, %s, %s, %s, 1)",
                (key, user["id"], user["id"], sealed.payload, number, seq + n, sealed.payload_hash,
                 bytes.fromhex(sealed.signature)))
        await cur.execute(
            "UPDATE users SET encrypted_keypair = %s, argon2_salt = 's', auth_salt = 's', verify_salt = 's', "
            "auth_proof_hash = %s, token_epoch = %s WHERE id = %s", (b"%d" % number, f"{number}", number, user["id"]))
        await cur.execute("UPDATE sync_state SET key_epoch = %s WHERE user_id = %s", (number, user["id"]))
        await cur.execute("INSERT INTO commit_log (last_seq, first_seq, token) VALUES (%s, %s, REPEAT('p', 32))",
                          (seq + 1, seq))
        await cur.execute("UPDATE commit_counter SET next_seq = %s", (seq + 2,))


async def _login(db, user: dict) -> tuple:
    """The keypair, how its password is checked, and every own key: of one password or a mix."""
    async with db.acquire() as conn, conn.cursor() as cur:
        await cur.execute("SELECT encrypted_keypair, auth_proof_hash FROM users WHERE id = %s", (user["id"],))
        account = await cur.fetchone()
        await cur.execute("SELECT id, version, payload_hash, client_signature FROM vault_objects "
                          "WHERE object_type = 'dek' ORDER BY id")
        return account, await cur.fetchall()


async def _written(config) -> None:  # noqa: F811
    assert await backup._note(config, wait_s=20)  # MariaDB lets go of a closed connection's lock a moment later


async def _restored(db, config, path, **options) -> None:  # noqa: F811
    """And of a restore's, killed or not: until then nobody is served."""
    try:
        await _restore(config, path, **options)
    finally:
        async with db._pool.acquire() as conn, conn.cursor() as cur:
            await cur.execute("SELECT GET_LOCK(%s, 20)", (database.RESTORE_LOCK_NAME,))
            assert (await cur.fetchone())[0] == 1
            await cur.execute("SELECT RELEASE_LOCK(%s)", (database.RESTORE_LOCK_NAME,))


@pytest.mark.parametrize("named", (False, True))
@pytest.mark.asyncio
async def test_killed_after_any_statement_an_account_has_one_password_and_all_its_keys(mariadb, name, config,  # noqa: F811
                                                                                      monkeypatch, named):
    """``named``: nobody knows the newer password, the operator said --old-password."""
    team = await _team(mariadb)
    options = {"old_password": ["admin"]} if named else {}
    await _change(mariadb, team.admin, 1)
    old = await _login(mariadb, team.admin)
    await _written(config)
    path = await backup._now(config)
    await _change(mariadb, team.admin, 2)
    new = await _login(mariadb, team.admin)
    await _written(config)
    query, seen, victim, done, last = aiomysql.Connection.query, set(), None, 0, None

    async def counted(self, sql, unbuffered=False):
        nonlocal done
        answer = await query(self, sql, unbuffered)
        text = sql.encode("utf-8", "surrogateescape") if isinstance(sql, str) else bytes(sql)
        if self is victim and (done or text.startswith(b"RENAME")):
            done += 1
            if done == last:
                self.close()
                raise RuntimeError("killed")
        return answer

    connect = backup.connect

    async def connected(config):  # noqa: F811
        nonlocal victim
        victim = await connect(config)
        return victim

    monkeypatch.setattr(backup, "connect", connected)
    monkeypatch.setattr(aiomysql.Connection, "query", counted)
    await _restored(mariadb, config, path, **options)  # how many there are
    total, number = done, 2
    assert await _login(mariadb, team.admin) == (old if named else new) and total > (30 if named else 40)
    for last in range(1, total + 1):
        if named:  # one more nobody knows
            number += 1
            await _change(mariadb, team.admin, number)
            new = await _login(mariadb, team.admin)
            await _written(config)
        victim, done = None, 0
        with pytest.raises(Exception):
            await _restored(mariadb, config, path, **options)
        done, last = -(10**6), None
        between = await _worker(name)  # as it is, nobody has started yet
        now = await _login(between, team.admin)
        await between.close()
        assert now in (old, new)
        server = await _worker(name)
        server._config.backup_dir = config.backup_dir
        await server.create_schema()
        started = await _login(server, team.admin)
        assert started == new or (named and started == old)
        seen.add((started if named else now) == new)
        await server.close()
    assert seen == {True, False}
    assert started == (old if named else new)  # killed after its last statement, the command had done its work


@pytest.mark.asyncio
async def test_a_line_is_of_one_password_when_somebody_changes_it_meanwhile(mariadb, config, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    await _change(mariadb, team.admin, 1)
    accounts = team_changes._accounts

    async def and_then_he_changed_it(cur):
        found = await accounts(cur)
        monkeypatch.setattr(team_changes, "_accounts", accounts)
        await _change(mariadb, team.admin, 2)
        return found

    conn = await backup.connect(config)
    monkeypatch.setattr(team_changes, "_accounts", and_then_he_changed_it)
    await team_changes.write_new(conn, pathlib.Path(config.backup_dir))
    await team_changes.write_new(conn, pathlib.Path(config.backup_dir))
    conn.close()
    lines = [e for _, e in team_changes.entries(config.backup_dir) if e.get("account") == team.admin["id"]]
    assert [(e["auth_proof_hash"], {key["version"] for key in e["keys"]}) for e in lines] == [("1", {1}), ("2", {2})]


@pytest.mark.asyncio
async def test_a_password_changed_while_the_file_is_looked_at_stays(mariadb, config, monkeypatch):  # noqa: F811
    team = await _team(mariadb)
    await _change(mariadb, team.admin, 1)
    await _written(config)
    path = await backup._now(config)
    await _change(mariadb, team.admin, 2)
    await _written(config)
    lines, found = team_changes.entries(config.backup_dir), team_changes._found
    (pathlib.Path(config.backup_dir) / team_changes.FILE).unlink()
    await _restored(mariadb, config, path)

    async def and_then_he_changed_it(cur, lines):
        answer = await found(cur, lines)
        monkeypatch.setattr(team_changes, "_found", found)
        await _change(mariadb, team.admin, 3)
        return answer

    monkeypatch.setattr(team_changes, "_found", and_then_he_changed_it)
    conn = await backup.connect(config)
    assert await team_changes.put_back(conn, lines) == []
    conn.close()
    assert (await _login(mariadb, team.admin))[0] == (b"3", "3")
