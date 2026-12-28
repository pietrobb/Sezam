"""The real program, moved through the steps of the model (model.py).

A `Program` is one team: the real server application on the real database code (tests/schema_double.py), asked over HTTP in this
process, and one real desktop vault for each device of the model. Each step of the model has one function here with the same name;
it calls what a person's click or command calls. Nothing here repairs, repeats or helps: what the program refuses stays refused.
What it does not have at all raises `NotYet` with the package of the simplification that brings it.

`device_picture` says what a person at a device sees, `server_picture` what is really on the server: it opens every row with
every key a person ever got, and trusts no table. telling.py makes the same pictures of the model and compares.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import functools
import io
import json
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import click
import uvicorn
from nacl.exceptions import CryptoError
from nacl.signing import SigningKey

from server.app import backup, dependencies, restore, team_changes, team_log
from server.app.config import JWTKeyManager, ServerConfig
from server.app.main import app
from sezam import cli
from sezam.crypto import kdf
from sezam.crypto.aead import BlobKind, decrypt_dek_wrap
from sezam.crypto.envelope_crypto import open_envelope
from sezam.models import EntryData, ulid_to_bytes
from sezam.vault import org_recovery_server, pending_states, revocation, team_migration
from sezam.vault.crud import Vault, open_server_keypair
from sezam.vault.dek import KeyUnavailable
from sezam.vault.sealed import open_sealed
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from sezam.vault.sync_common import SERVER_ROLLBACK_META, AccountLostOnServer, ServerError
from sezam.vault.team_log_local import local_team_state
from tests.node_support import fetchable_socket
from tests.schema_double import Maria

NAMES = ("Anna", "Boris", "Carol")
FOLDERS = {"F": "Finance", "G": "Office"}
LEVELS = {None: 0, "read": 1, "write": 2}
NOTHING, CLOSED = "nothing", "something nobody can open"
NO_WORK = {"unpushed", "conflicts", "lone_admin_without_recovery"}      # compared item by item; a piece of advice
CHANGES = ("POST", "PUT", "PATCH", "DELETE")
REFUSALS = (RuntimeError, ValueError, OSError, KeyUnavailable, click.ClickException)      # any other KeyError is a crash
PARAMS = kdf.Argon2Params(2, 65_536, 1)     # the least the server takes

NEW, LOST, OUT, PASSWORD, STEP = (
    "New", "Server lost data", "Not in the team", "Other password on the server", "In step")


class NotYet(Exception):
    """The program has no such step before this package of the simplification."""

    def __init__(self, package: str, what: str):
        super().__init__(what)
        self.package = package


LACKING = {kind: (package, what) for package, what, kinds in (
    ("3.2", "an edit without a right cannot be kept as a private item", "right gone"),
    ("3.3b", "a right can be lowered to reading, not taken away", "take right"),
    ("3.3b", "no command gives a folder a new key", "new folder key"),
    ("4.1", "numbers are not times", "clock ahead, clock right"),
    ("4.3", "no list of the saved copy, and no \"download again\"", "look, download again, start download"),
    ("4.3", "the server of the replay does not lie; what a device finds out about a liar changes with this package",
     "lie, switch, forged row, forge"),
    ("4.4", "the operator has no command for a new start", "command"),
    ("4.5", "no program can make a new start", "open start, finish start"),
    ("4.5", "no program can accept a new start", "accept, remove again, lower again, set right again"),
    ("4.5b", "nobody can ask to be admitted again", "ask, admit back"),
    ("4.6a", "a member cannot take the role with the operator's code", "seize"),
    ("4.8", "the page keeps no rows; the replay moves desktops", "page"),
) for kind in kinds.split(", ")}


@contextlib.contextmanager
def quick_passwords():
    """The same password, salt and strength give the same key: worked out once."""
    slow = kdf._derive_material
    kept = functools.lru_cache(maxsize=None)(lambda *args: bytes(slow(*args)))
    with mock.patch.object(kdf, "_derive_material", lambda *args: bytearray(kept(*args))):
        yield


class Line:
    """Every request of the desktop goes through here. It counts those that can change something, and loses one of them or its
    reply, as a line does that breaks at this moment. `pulled`: after that the program asked by itself what the server has."""

    def __init__(self):
        self.open, self.sent, self.lose, self.pulled = urllib.request.urlopen, 0, None, False

    def __call__(self, request, *args, **kwargs):
        path = request.full_url.split("/", 3)[3]
        if request.get_method() not in CHANGES or path.startswith("api/auth/"):
            reply = self.open(request, *args, **kwargs)
            self.pulled |= path.startswith("api/sync") and bool(self.lose) and self.sent >= self.lose[0]
            return reply
        self.sent += 1
        number, what = self.lose or (0, "")
        if number == self.sent and what == "request":
            raise urllib.error.URLError("the line is dead")
        reply = self.open(request, *args, **kwargs)
        if number == self.sent:
            raise urllib.error.URLError("the line died before the reply")
        return reply


class Server:
    """One server process for all stories; `start` gives it a database and forgets everything else."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        key = Path(self.tmp.name) / "jwt.key"
        key.write_bytes(bytes(SigningKey.generate()))
        self.jwt = JWTKeyManager(str(key))
        self.config = ServerConfig(hmac_server_secret="replay", recovery_ip_max_failures_per_hour=10_000, recovery_max_total=10_000)
        self.socket = fetchable_socket()
        self.url = f"http://127.0.0.1:{self.socket.getsockname()[1]}"
        self.loop = asyncio.new_event_loop()
        self.http = uvicorn.Server(uvicorn.Config(app, lifespan="off", ws="none", log_level="error"))
        threading.Thread(target=self._serve, daemon=True).start()
        while not self.http.started:
            time.sleep(0.01)

    def _serve(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_until_complete(self.http.serve(sockets=[self.socket]))

    def run(self, work):
        return asyncio.run_coroutine_threadsafe(work, self.loop).result(120)

    def start(self, maria: Maria) -> None:
        """A fresh worker on this database: what it does by itself at a start happens here."""
        self.maria = maria

        async def begin():
            team_log.forget_cache()
            db = maria.server()
            dependencies.set_globals(self.config, db, self.jwt)
            await db.create_schema()
            db.keeper = backup.Keeper(db, maria.config)

        self.run(begin())

    def time_passes(self) -> None:
        """The background task looks every few seconds: the file beside the backups is written."""
        self.run(dependencies.get_db().keeper.look())

    def team(self):
        async def read():
            async with dependencies.get_db().transaction() as conn, conn.cursor() as cur:
                return await team_log.load_state(cur)

        return self.run(read())

    def close(self) -> None:
        self.http.should_exit = True
        self.tmp.cleanup()


class Program:
    """The team of one world of the model. `users`: id per person; `folders`: id per shared folder; `entries`: per item the ids
    of the entries that hold its text (one more when somebody types a deleted item again)."""

    def __init__(self, server: Server, world, home: Path):
        self.server, self.world, self.home = server, world, home
        self.users, self.folders, self.private = {}, {}, {}
        self.entries = [[] for _ in world.items]
        self.vaults, self.hidden, self.shown = [None] * len(world.devices), {}, [NEW] * len(world.devices)
        self.passwords, self.said = {p: password(120 + p) for p in range(3)}, ""
        self.keys, self.secrets = {p: set() for p in range(3)}, {p: [] for p in range(3)}
        self.images, self.invitations, self.words, self.senders = [], {}, {}, set()
        self.text = self.new_password = ""      # what the person types in this step
        self.own_keys, self.had = {}, {}        # of each person: key on the server -> its number; the number seen last

    # ------------------------------------------------------------ the first state

    def set_up(self) -> None:
        """The model's first state, made by the steps a new team goes through. A person without a device has one here that
        nobody sees: his keys count when we ask who can open what."""
        if any(kind == "page" for *_, kind in self.world.devices):
            raise NotYet(*LACKING["page"])
        for p in range(3):
            if self.world.joined[p] is not None:
                vault = self._new_vault(self._first_place(p), p, self.passwords[p])
                self._keep(p, vault)
                self._found(vault) if p == 0 else self._join(vault, self._admin().create_invitation(), self.passwords[p])
                self.users[p] = vault.db.get_meta("user_id")
                if p:
                    self._let_in(p)
                    self._trust(vault)
        for a, area in enumerate(self.world.areas):
            self._first_folder(a, area)
        for i, (_name, place, *creator) in enumerate(self.world.items):
            if i not in self.world.empty:
                owner = place if isinstance(place, int) else creator[0] if creator else 0
                self._sync(self._of(owner))
                self.type(self._of(owner), i, first_text(i))
                self._sync(self._of(owner))
                if not isinstance(place, int) and not creator:       # "everybody may edit it": a switch of the page
                    self._rows(i)[0]["write_policy"] = "shared"
        for d, (_name, p, _kind) in enumerate(self.world.devices):
            if self.world.joined[p] is not None:
                if self.vaults[d] is None:
                    self.sign_in(d)
                self._sync(self.vaults[d])
                self.shown[d] = STEP
        if self.world.budget.get("forget"):
            self.shares = org_recovery_server.setup_and_register(self._of(0), self.passwords[0], 2, 3).shares
            self._sync(self._of(0))
        self.server.time_passes()

    def _first_place(self, p: int):
        return next((d for d in range(len(self.vaults)) if self.person(d) == p), NAMES[p])

    def _keep(self, p: int, vault: Vault) -> None:
        place = self._first_place(p)
        if isinstance(place, int):
            self.vaults[place] = vault
        else:
            self.hidden[p] = vault

    def _of(self, p: int) -> Vault:
        place = self._first_place(p)
        return self.vaults[place] if isinstance(place, int) else self.hidden[p]

    def _admin(self) -> SyncClient:
        client = self.client(self._of(0))
        client.authenticate()
        return client

    def _found(self, vault: Vault) -> None:
        with quiet():
            cli._server_connect_flow(self.server.url, vault, self.passwords[0])

    def _first_folder(self, a: int, area: str) -> None:
        used = any(x[1] == area and (i not in self.world.empty or "share private" not in self.world.team)
                   for i, x in enumerate(self.world.items))
        if not used:
            return
        boss = self._of(0)
        self.folders[a] = boss.create_node(FOLDERS[area])
        self._sync(boss)
        for p in self.users:
            level = self.world.joined[p][a] if isinstance(self.world.joined[p], tuple) else self.world.joined[p]
            if p and level:
                revocation.grant_member(boss, self.client(boss), self.users[p], self.folders[a], LEVEL[level], lambda _: True)

    def _sync(self, vault: Vault) -> None:
        client = self.client(vault)
        revocation.push_with_queued_revocations(vault, client)
        client.pull()

    # ------------------------------------------------------------ devices and people

    def person(self, d: int) -> int:
        return self.world.devices[d][1]

    def client(self, vault: Vault) -> SyncClient:
        client = SyncClient(vault.db, self.server.url, vault.keypair, vault.db.get_meta("user_id"))
        client.set_dek_manager(vault.dek_mgr)
        return client

    def _new_vault(self, place, person: int, secret: str) -> Vault:
        path = self.home / f"{place}".replace(" ", "-")
        shutil.rmtree(path, ignore_errors=True)
        vault = Vault.create(path, secret, PARAMS)
        vault.db.set_meta("username", NAMES[person].lower())
        return vault

    def _join(self, vault: Vault, invitation: dict, secret: str) -> None:
        with quiet(), mock.patch.object(cli, "_poll_for_approval", lambda *_: None):    # it waits for the admin, for ever
            cli._server_register_and_upload(self.server.url, vault, secret, is_bootstrap=False,
                                            invitation_token=invitation["invitation_token"],
                                            genesis_hash=invitation.get("genesis_hash"))

    def _let_in(self, p: int) -> None:
        boss = self._of(0)
        self._admin().approve_user(self.users[p])
        team_migration.add_member(boss, self.client(boss), self.users[p], lambda _: True)

    def _trust(self, vault: Vault) -> None:
        """A person compares the founder's fingerprint once per device, as the program asks him to."""
        client = self.client(vault)
        client.pull()
        team = local_team_state(vault.db)
        if team and not client.team_log_trusted(team):
            _founder, fingerprints = team_migration.founder_fingerprints(client)
            team_migration.confirm_founder(vault, client, fingerprints[-1])
            client.pull()

    # ------------------------------------------------------------ steps on one device

    def type(self, vault: Vault, i: int, text: str) -> None:
        """A new text in the item; a new entry if this device has none that is alive."""
        name, place = self.world.items[i][:2]
        fields = [{"key": "text", "value": text}]
        for entry in self._shown(vault, i):
            return vault.update_entry(entry, fields=fields)
        if isinstance(place, int) and i not in self.private:
            # A folder of one's own that may be shared later is another kind today: the screen asks which one.
            make = vault.create_node if "share private" in self.world.team else vault.create_personal_folder
            self.private[i] = make(f"Private {i}")
        self.entries[i].append(vault.create_entry(self._folder(i), name, fields))

    def _folder(self, i: int) -> str | None:
        place = self.world.items[i][1]
        return self.private.get(i) if isinstance(place, int) else self.folders.get(self.world.areas.index(place))

    def _shown(self, vault: Vault, i: int) -> list[str]:
        """The entries of this item a person finds in its folder."""
        if self._folder(i) not in {n["id"] for n in vault.list_nodes()}:
            return []
        return [e["id"] for e in vault.list_entries(self._folder(i)) if e["id"] in self.entries[i]]

    def _read(self, vault: Vault, entry: str) -> str:
        try:
            return next(f["value"] for f in vault.read_entry(entry, audit=False)["fields"] if f["key"] == "text")
        except (CryptoError, KeyError, RuntimeError):
            return CLOSED                           # it is in the list and does not open

    def sign_in(self, d: int) -> None:
        p = self.person(d)
        vault = self.vaults[d] = self._new_vault(d, p, self.passwords[p])
        with quiet() as said:
            cli._server_connect_flow(self.server.url, vault, self.passwords[p])
        self.said += said.getvalue()
        if vault.db.get_meta("server_url"):
            self._trust(vault)

    def _ask(self, d: int, work=None) -> None:
        """One message of a device, then what this device tells its person."""
        vault, before = self.vaults[d], self.said
        try:
            client = self.client(vault)
            work(client) if work else client.pull()
        except KeyEpochStale as stale:
            self.said, self.shown[d] = self.said + str(stale), PASSWORD
            return
        except AccountLostOnServer as error:
            self.said, self.shown[d] = self.said + str(error), OUT
            return
        except ServerError as error:
            self.said += str(error) + "\n"
            if error.status in (401, 403):
                self.shown[d] = OUT
                return
        except REFUSALS as error:
            self.said += str(error) + "\n"
        if vault.db.get_meta(SERVER_ROLLBACK_META) is not None:
            self.shown[d] = LOST
        elif not work and self.said != before:
            self.shown[d] = "It says: " + self.said
        elif not work:
            team = local_team_state(vault.db)
            me = team and team.members.get(self.users[self.person(d)])
            self.shown[d] = STEP if not team or me and me.active else OUT

    def can(self, kind: str, d=None, *_args) -> bool:
        """Has the program this step at all, and the person this device? Then he can try it at any moment."""
        there = kind in ("sign in", "join") or not isinstance(d, int) or self.vaults[d] is not None
        return kind not in LACKING and hasattr(self, kind.replace(" ", "_")) and there

    def do(self, kind: str, *args) -> None:
        kind = "lie" if kind in ("contact", "push", "sign in", "type password") and args and isinstance(args[-1], tuple) else kind
        if kind in LACKING:
            raise NotYet(*LACKING[kind])
        getattr(self, kind.replace(" ", "_"))(*args)

    def contact(self, d: int) -> None:
        self._ask(d)

    def edit(self, d: int, i: int) -> None:
        self._locally(lambda: self.type(self.vaults[d], i, self.text))

    def delete(self, d: int, i: int) -> None:
        self._locally(lambda: [self.vaults[d].delete_entry(e) for e in self._shown(self.vaults[d], i)])

    def _locally(self, work) -> None:
        try:
            work()
        except REFUSALS as error:
            self.said += str(error) + "\n"

    def resolve(self, d: int, i: int, keep: str) -> None:
        client = self.client(self.vaults[d])
        self._locally(lambda: [client.resolve_conflict(c["id"], {"mine": "local", "theirs": "server"}[keep])
                               for c in client.get_pull_conflicts() if c["id"] in self.entries[i]])

    def push(self, d: int, *_i) -> None:
        """'sezam push' and the window's sync send everything that waits."""
        self._ask(d, lambda client: revocation.push_with_queued_revocations(self.vaults[d], client))

    def move(self, d: int, i: int, j: int) -> None:
        """Until package 4.2b the same row lies in another folder afterwards."""
        for entry in self._shown(self.vaults[d], i):
            self._locally(lambda: self.vaults[d].move_entry(entry, self._folder(j)))
            self.entries[j].append(entry)

    # ------------------------------------------------------------ a person's own keys and password

    def password(self, d: int) -> None:
        self._change_keys(d, self.new_password, False)

    def new_keys(self, d: int) -> None:
        self._change_keys(d, self.passwords[self.person(d)], True)

    def _change_keys(self, d: int, new: str, rotate_identity: bool) -> None:
        """'sezam change-password' and 'sezam rotate-identity' (cli.py)."""
        vault, p = self.vaults[d], self.person(d)

        def work(client):
            client.change_password(vault, self.passwords[p], new, rotate_identity=rotate_identity)
            self.passwords[p] = new     # refused or lost: he goes on with the old one, as he is told

        self._ask(d, work)

    def type_password(self, d: int) -> None:
        self._ask(d, lambda client: client.adopt_rotated_key_material(self.vaults[d], self.passwords[self.person(d)]))

    def forget(self, d: int) -> None:
        """Nothing happens on the device; only the printed shares open it now."""

    def use_shares(self, d: int) -> None:
        """'sezam org-recovery': refused or lost, the shares still open the device, and the old password is the one it has."""
        vault, p = self.vaults[d], self.person(d)
        vault.lock()

        def work():
            try:
                org_recovery_server.reset_with_shares(vault, self.shares[:2], self.new_password)
                self.passwords[p] = self.new_password
            except REFUSALS:
                vault.open_with_shares(self.shares[:2])
                raise

        self._locally(work)

    def lose_device(self, d: int) -> None:
        self.vaults[d], self.shown[d] = None, NEW

    # ------------------------------------------------------------ what the admin does

    def remove(self, d: int, q: int) -> None:
        self._ask(d, lambda client: revocation.revoke_member(self.vaults[d], client, self.users[q]))

    def _right(self, d: int, q: int, folder: str, level: int) -> None:
        self._ask(d, lambda client: revocation.grant_member(
            self.vaults[d], client, self.users[q], folder, LEVEL[level], lambda _: True))

    def share(self, d: int, q: int, a: int) -> None:
        self._right(d, q, self.folders[a], 2)

    def read_only(self, d: int, q: int, a: int) -> None:
        self._right(d, q, self.folders[a], 1)

    def share_private(self, d: int, q: int, i: int, j: int) -> None:
        """Until package 4.2b the folder itself is shared, with the rows in it: then it is not a private one any more."""
        area, folder = self.world.areas.index(self.world.items[j][1]), self.private[i]
        self._right(d, q, folder, 2)
        if folder in self.server.team().folders:
            self.folders[area] = self.private.pop(i)
            self.entries[j] += self.entries[i]

    def hand_over(self, d: int, q: int) -> None:
        self._ask(d, lambda client: team_migration.hand_over_admin(self.vaults[d], client, self.users[q], lambda _: True))

    def invite(self, d: int, q: int) -> None:
        self._ask(d, lambda client: self.invitations.update({q: client.create_invitation()}))

    def join(self, d: int) -> None:
        p = self.person(d)
        vault = self.vaults[d] = self._new_vault(d, p, self.new_password)
        self.passwords[p], self.shown[d] = self.new_password, NEW
        self._locally(lambda: self._join(vault, self.invitations[p], self.passwords[p]))
        if vault.db.get_meta("server_url"):
            self.users[p], self.shown[d] = vault.db.get_meta("user_id"), OUT

    def admit(self, d: int, q: int) -> None:
        """Several clicks: approve, name him in the log, and the right of the model's "admit": write in every folder."""
        def approve(client):
            if next(u for u in client.list_users() if u["id"] == self.users[q])["status"] == "pending":     # as the button does
                client.approve_user(self.users[q])

        self._ask(d, approve)
        self._ask(d, lambda client: team_migration.add_member(self.vaults[d], client, self.users[q], lambda _: True))
        for folder in self.folders.values():
            self._right(d, q, folder, 2)

    # ------------------------------------------------------------ the operator, and what can happen to a server

    def backup(self) -> None:
        self.server.time_passes()
        maria = self.server.maria
        path = self.server.run(asyncio.to_thread(asyncio.run, backup._now(maria.config)))       # 'backup now'
        self.images.append((path, copy.deepcopy(dict(maria.storage)), self._files()))

    def _files(self) -> dict:
        return {f: f.read_bytes() for f in self.server.maria.backups.iterdir()}

    def restore(self, j: int) -> None:
        maria = self.server.maria
        chosen = next(b for b in backup.backups(maria.backups) if b.path == self.images[j][0])
        self.server.run(asyncio.to_thread(asyncio.run, restore.restore(maria.config, chosen, lambda _line: None)))
        self.server.start(maria)

    def put_back(self, j: int) -> None:
        maria = self.server.maria
        maria.storage.clear()
        maria.storage.update(copy.deepcopy(self.images[j][1]))
        self.server.start(maria)

    def put_back_all(self, j: int) -> None:
        for file in self._files():
            file.unlink()
        for file, content in self.images[j][2].items():
            file.write_bytes(content)
        self.put_back(j)

    def wipe(self) -> None:
        maria = self.server.maria
        maria.storage.clear()
        maria.columns, maria.indexes = [], []
        self.server.start(maria)

    def lose_file(self) -> None:
        (self.server.maria.backups / team_changes.FILE).unlink()

    def spoil(self, i: int) -> None:
        """One byte of the row changed on the server's disk."""
        for row in self._rows(i):
            row["payload"] = bytes(row["payload"][:-1]) + bytes([row["payload"][-1] ^ 1])

    def _rows(self, i: int) -> list[dict]:
        return [r for r in self.server.maria.storage["vault_objects"]
                if r["id"] in self.entries[i] and r["parent_ref"] == self._folder(i)]

    # ------------------------------------------------------------ the picture

    def device_picture(self, d: int, says: bool = True) -> dict:
        name, vault, p = self.world.devices[d][0], self.vaults[d], self.person(d)
        out = {f"{name} says": self.shown[d]} if says else {}
        if vault is None or not vault.db.get_meta("server_url"):
            return out                              # an empty device
        out[f"{name} waits for"] = sorted({s.key for s in pending_states.pending_states(vault)} - NO_WORK)
        asks = {c["id"] for c in self.client(vault).get_pull_conflicts()}
        unsent = {r["object_id"] for r in vault.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")}
        for i, item in enumerate(self.world.items):
            out[f"{name} shows {item[0]}"] = " and ".join(self._read(vault, e) for e in self._shown(vault, i)) or NOTHING
            out[f"{name} has not sent {item[0]}"] = bool(unsent & set(self.entries[i]))
            out[f"{name} asks which version of {item[0]}"] = bool(asks & set(self.entries[i]))
        out[f"{name} opens with"] = next((w for w in self.passwords_seen(p) if vault.verify_password(w)), NOTHING)
        return out

    def passwords_seen(self, p: int) -> list[str]:
        self.words.setdefault(p, []).extend({self.passwords[p]} - set(self.words.get(p, [])))
        return self.words[p]

    def server_picture(self) -> dict:
        self._collect_keys()
        storage, team = self.server.maria.storage, self.server.team()
        out = {"the server waits for a start": False}
        for i, item in enumerate(self.world.items):
            rows = [r for r in self._rows(i) if not r["is_deleted"]]
            opened = [{p: text for p in range(3) if (text := self._open(r, self.keys[p])) is not None} for r in rows]
            out[f"the server has {item[0]}"] = " and ".join(next(iter(o.values()), CLOSED) for o in opened) or NOTHING
            out[f"on the server {item[0]} opens for"] = [NAMES[p] for p in range(3) if any(p in o for o in opened)]
        for p in range(3):
            user = next((u for u in storage["users"] if u["id"] == self.users.get(p)), None)
            member = team and team.members.get(self.users.get(p))
            out[f"{NAMES[p]} in the team"] = (
                "admin" if not team and user else   # alone: the log begins with the first other member
                "no" if not member or not member.active else "admin" if member.role == "admin" else
                {FOLDERS[self.world.areas[a]]: LEVELS[team.access.get(f, {}).get(self.users[p])] for a, f in self.folders.items()})
            out[f"{NAMES[p]} signs in with"] = self._signs_in_with(p, user)
            out[f"the own keys of {NAMES[p]}"] = self._which_keys(p, user) if out[f"{NAMES[p]} signs in with"] != NOTHING else NOTHING
            out[f"{NAMES[p]} asks to be admitted"] = bool(user and user.get("encrypted_keypair")) and user["status"] == "pending"
        return out

    def _which_keys(self, p: int, user: dict) -> str:
        """Keys nobody has seen yet are the ones after those the server had before; an older database brings older ones back."""
        key, known = bytes(user["encryption_pk"]), self.own_keys.setdefault(p, {})
        self.had[p] = known.setdefault(key, self.had.get(p, 0) + 1)
        return f"number {self.had[p]}"

    def _signs_in_with(self, p: int, user: dict | None) -> str:
        if user is None or not user.get("encrypted_keypair") or user["status"] != "active":
            return NOTHING
        for word in self.passwords_seen(p):
            kek = kdf.derive_kek(word, bytes(user["argon2_salt"]), kdf.Argon2Params(**json.loads(user["argon2_params"])))
            with contextlib.suppress(RuntimeError):
                open_server_keypair({"encrypted_keypair": bytes(user["encrypted_keypair"]).hex(), "user_id": user["id"]}, kek)
                return word
        return CLOSED

    def _open(self, row: dict, keys: set[bytes]) -> str | None:
        """The text of an entry as the server has it, if any of this person's keys opens it."""
        payload = bytes(row["payload"])
        size = int.from_bytes(payload[:4], "big")
        data = payload[4 + size:]
        for key in keys:
            with contextlib.suppress(CryptoError, ValueError):
                plain, _ = open_sealed(data, key, row["id"], row["version"], BlobKind.ENTRY_DATA, deleted=False)
                return next(f.value for f in EntryData.from_json(plain).fields if f.key == "text")
        return None

    def _collect_keys(self) -> None:
        """Every folder key each person ever got: what his devices open, every envelope for him on the server, and every key
        that lies there sealed with one of these."""
        people = [(self.person(d), v) for d, v in enumerate(self.vaults) if v] + list(self.hidden.items())
        for p, vault in people:
            if bytes(vault.keypair.encryption_sk) not in self.secrets[p]:
                self.secrets[p].append(bytes(vault.keypair.encryption_sk))
            for row in vault.db.fetchall("SELECT id FROM deks"):
                with contextlib.suppress(CryptoError, ValueError, KeyError, RuntimeError):
                    self.keys[p].add(bytes(vault.dek_mgr.unlock_dek(row["id"])))
        rows = self.server.maria.storage["vault_objects"]
        senders = {bytes(u["encryption_pk"]) for u in self.server.maria.storage["users"]} | self.senders
        self.senders = senders
        for row in rows:
            p = next((p for p, u in self.users.items() if u == row.get("target_user_id")), None)
            if row["object_type"] != "envelope" or p is None or row["is_deleted"]:
                continue
            for secret in self.secrets[p]:
                for sender in senders:
                    with contextlib.suppress(CryptoError, ValueError):
                        self.keys[p].add(bytes(open_envelope(bytes(row["payload"]), secret, sender)))
        sealed = [(bytes(r["payload"]), ulid_to_bytes(r["id"]), r["version"]) for r in rows if r["object_type"] in ("dek", "dek_archive")]
        for keys in self.keys.values():
            new = keys
            while new := {key for row in sealed for by in new if (key := _unsealed(*row, by))} - keys:
                keys |= new

    def close(self) -> None:
        for vault in [*filter(None, self.vaults), *self.hidden.values()]:
            vault.lock()
        shutil.rmtree(self.home, ignore_errors=True)


@functools.lru_cache(maxsize=None)
def _unsealed(payload: bytes, name: bytes, version: int, by: bytes) -> bytes | None:
    """A key that lies on the server sealed with another one."""
    with contextlib.suppress(CryptoError, ValueError):
        return bytes(decrypt_dek_wrap(payload, by, name, version))
    return None


def password(number: int) -> str:
    return f"A password with the number {number}"


def first_text(i: int) -> str:
    return f"text {150 + i}"


LEVEL = {1: "read", 2: "write"}


@contextlib.contextmanager
def quiet():
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        yield out
