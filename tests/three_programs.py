"""One person's desktop, page and phone, told the same things in the same words.

For tests that promise something of all three programs: each is the program
itself (the desktop's vault and sync, tests/web_tab.py, tests/phone_device.py),
and every step is what the person does there. Nothing is asserted here but that
a step the person sees succeed did succeed.
"""

from __future__ import annotations

import contextlib
import copy
import os
import re
from pathlib import Path
from urllib.error import URLError

import click
import pytest

from sezam import cli
from sezam.vault import snapshots
from sezam.vault.crud import Vault
from sezam.vault.revocation import push_with_queued_revocations
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.web_tab import WebTab

PROGRAMS = ("desktop", "page", "phone")
OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}  # the page's request does not leave


def secret(value: str) -> list[dict]:
    return [{"key": "password", "value": value, "sensitive": True}]


def read(vault: Vault) -> set[tuple[str, str]]:
    """Every item the vault opens, in folders below folders too: (name, password)."""
    found, folders = set(), vault.list_nodes()
    while folders:
        folder = folders.pop()["id"]
        folders += vault.list_nodes(folder)
        found |= {(entry["name"], vault.get_field_value(entry["id"], "password")) for entry in vault.list_entries(folder)}
    return found


class Desktop:
    def __init__(self, url: str, where: Path, username: str, vault: Vault | None = None):
        self.url, self.where, self.password, self.earlier = url, where, PASSWORD, []
        self.vault = vault or _vault(where, username)  # vault: signed in already

    def sign_in(self, password: str = PASSWORD) -> None:
        self.password = password
        cli._server_connect_flow(self.url, self.vault, password)

    def write(self, name: str, value: str, folder: str) -> None:
        self.vault.create_entry(folder, name, secret(value))

    def edit(self, name: str, value: str) -> None:
        self.vault.update_entry(self.find(name), fields=secret(value))

    def find(self, name: str) -> str:
        return next(entry["id"] for node in self.vault.list_nodes()
                    for entry in self.vault.list_entries(node["id"]) if entry["name"] == name)

    def sync(self) -> str | None:
        """'sezam push' and 'sezam pull': what they say if they do not do it. A
        push that is refused says 'sezam pull' first, so it is tried once more."""
        try:
            client = _client(self.vault, self.url)
            for _again in range(2):
                pushed = push_with_queued_revocations(self.vault, client)
                said = pushed.get("rollback_warning") or client.pull().get("rollback_warning")
                if said:
                    return said
                if not pushed["conflicts"]:
                    return None
        except RuntimeError as error:
            return str(error)
        return f"conflicts: {pushed['conflicts']}"

    def sync_with_a_lost_answer(self) -> None:
        """The server does what was sent, and its answer never comes."""
        real, lost = SyncClient._request, []

        def request(client, method, path, *args, **kwargs):
            answer = real(client, method, path, *args, **kwargs)
            if method == "POST" and path == "/api/sync" and not lost:
                lost.append(path)
                raise URLError("connection reset")
            return answer

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(SyncClient, "_request", request)
            with contextlib.suppress(OSError):
                self.sync()
        assert lost, "nothing was sent"

    def password_changed(self, new: str) -> None:
        """It was changed on another device; this one asks for it."""
        with pytest.raises(KeyEpochStale):
            _client(self.vault, self.url).push()
        _client(self.vault, self.url).adopt_rotated_key_material(self.vault, new)
        self.password = new

    def shown(self) -> set[tuple[str, str]]:
        return read(self.vault)

    def opened_without_the_server(self) -> set[tuple[str, str]]:
        """Locked, and opened with the password alone."""
        self.vault.lock()
        self.vault = Vault(self.where)
        self.vault.unlock(self.password)
        return self.shown()

    def take_the_servers_state(self, password: str | None = None) -> str | None:
        """'sezam pull --full-resync', confirmed; ``password``: the server's, if it asks."""
        client, resync = _client(self.vault, self.url), {"confirmed": True}
        try:
            try:
                client.full_resync(**resync)
            except KeyEpochStale:
                client.adopt_rotated_key_material(self.vault, password or self.password, resync=resync)
                self.earlier.append(self.password)
                self.password = password or self.password
                client.full_resync(**resync)
        except RuntimeError as said:
            return str(said)
        return None

    def saved_copies(self) -> set[tuple[str, str]]:
        """What the files the full resync left hold, each opened as a vault of
        its own ('sezam restore PATH' into an empty place)."""
        found = set()
        for number, path in enumerate(sorted(self.where.glob("*-unsent-before-full-resync.db"))):
            place = self.where.with_name(f"{self.where.name}-copy-{number}")
            place.mkdir(exist_ok=True)
            snapshots.install_staged(place, snapshots.stage_file(place, path, "copy"))
            opened = Vault(place)
            self._unlock_copy(opened)
            found |= read(opened)
            opened.lock()
        return found

    def _unlock_copy(self, copy_: Vault) -> None:
        """Its password is the one the vault had when it was made, or has now."""
        for password in dict.fromkeys((self.password, *self.earlier)):
            with contextlib.suppress(ValueError):
                return copy_.unlock(password)
        raise AssertionError("no password of this person opens the saved copy")

    def close(self) -> None:
        self.vault.lock()


class Page:
    """One browser; its tab is closed and opened again with ``new_tab``."""

    def __init__(self, url: str, where: Path, username: str):
        where.mkdir(parents=True, exist_ok=True)
        self.url, self.where, self.username, self.password = url, where, username, PASSWORD
        self.tab = WebTab(url, where / "tab.log")
        self.last: dict = {}
        self.files: list[str] = []

    def do(self, action: str, **step) -> str | None:
        self.last = self.tab.do(action, **step)
        assert not str(self.last["error"]).startswith("threw:") and not self.last["rejections"], self.last
        self.files += self.last["downloads"]
        said = [self.last["error"], *self.last["confirms"], *self.last["alerts"]]
        return " | ".join(text for text in said if text) or None if self.last["error"] else None

    def sign_in(self, password: str = PASSWORD, confirm: bool = False) -> None:
        self.password = password
        assert self.do("login", username=self.username, password=password, confirm=confirm) is None, self.last

    def new_tab(self) -> None:
        """The tab is closed; the next one finds what the browser kept."""
        self.tab = WebTab(self.url, self.where / "tab.log", self.tab.close())

    def write(self, name: str, value: str, folder: str, send: bool = False) -> None:
        self._save(send, name=name, parent=folder, fields=[{"key": "password", "value": value}])

    def edit(self, name: str, value: str, send: bool = False) -> None:
        self._save(send, id=self.find(name), name=name, fields=[{"key": "password", "value": value}])

    def _save(self, send: bool, **step) -> None:
        said = self.do("save_object", mode="entry", **step, **({} if send else {"fail": OFFLINE}))
        # A page that stops by itself after a loss does not come as far as the network.
        assert send or said and re.search("network down|ROLLBACK DETECTED", said), self.last

    def find(self, name: str) -> str:
        return next(entry["id"] for entry in self.last["view"]["entries"] if entry["name"] == name)

    def write_with_a_lost_answer(self, name: str, value: str, folder: str) -> None:
        said = self.do("save_object", mode="entry", name=name, parent=folder, fields=[{"key": "password", "value": value}],
                       fail={**OFFLINE, "mode": "after"})
        assert said and self.last["failure"]["fired"], self.last

    def sync(self) -> str | None:
        """What the page does by itself, and its Retry; a question is answered with No."""
        said = self.do("refresh")
        if said is None and self.last["view"]["dirty"]:
            said = self.do("retry") or self.do("refresh")
        return said

    def shown(self) -> set[tuple[str, str]]:
        return {(entry["name"], entry["password"]) for entry in self.last["view"].get("entries") or ()
                if not entry["undecryptable"]}

    def take_the_servers_state(self, password: str | None = None) -> str | None:
        """The question is answered with Yes."""
        return self.do("refresh", confirm=True)

    def saved_copies(self) -> set[tuple[str, str]]:
        """What another browser of hers shows once each file this one downloaded
        was imported there (an imported change is shown when it goes out)."""
        with contextlib.closing(Page(self.url, self.where.with_name(f"{self.where.name}-another"), self.username)) as another:
            another.sign_in(self.password)
            for text in self.files:
                said = another.do("import_unsent", text=text)
                assert said is None or "sync.import_unsent_done" in said, another.last
            assert another.do("retry") is None, another.last
            return another.shown()

    def close(self) -> None:
        self.tab.kill()


class Phone:
    def __init__(self, url: str, where: Path, username: str):
        if flutter() is None and os.environ.get("SEZAM_REQUIRE_FLUTTER") != "1":
            pytest.skip("flutter is not installed")
        self.username, self.password = username, PASSWORD
        self.device = PhoneDevice(url, where)
        self.last: dict = {}

    def do(self, action: str, **step) -> str | None:
        self.last = self.device.do(action, **step)
        assert not str(self.last["error"]).startswith("threw:"), self.last
        return self.last["error"]

    def sign_in(self, password: str = PASSWORD) -> None:
        self.password = password
        assert self.do("connect", username=self.username, password=password) is None, self.last
        assert self.do("sync") is None, self.last

    def write(self, name: str, value: str, folder: str) -> None:
        assert self.do("create_entry", name=name, value=value, parent=folder) is None, self.last

    def edit(self, name: str, value: str) -> None:
        assert self.do("edit_entry", id=self.find(name), name=name, value=value) is None, self.last

    def find(self, name: str) -> str:
        return next(entry["id"] for entry in self.last["view"]["entries"] if entry["name"] == name)

    def sync(self) -> str | None:
        return self.do("sync")

    def sync_with_a_lost_answer(self) -> None:
        self.do("sync", fault={"drop": "/api/sync"})

    def password_changed(self, new: str) -> None:
        """It was changed on another device; the sync asks for it."""
        assert "KeyEpochStale" in str(self.sync()), self.last
        assert self.do("adopt", password=new) is None, self.last
        self.password = new

    def shown(self) -> set[tuple[str, str]]:
        return {(entry["name"], entry["value"]) for entry in self.last["view"].get("entries") or ()}

    def opened_without_the_server(self) -> set[tuple[str, str]]:
        """What the lock screen does with the password first; it asks no server."""
        assert self.do("lock") is None and not self.shown()
        assert self.do("unlock_offline", password=self.password) is None, self.last
        return self.shown()

    def take_the_servers_state(self, password: str | None = None) -> str | None:
        said = self.do("full_resync")
        if said and "KeyEpochStale" in said:  # the app asks for the password the server has
            said = self.do("adopt", password=password or self.password) or self.do("full_resync")
        return said

    def saved_copies(self) -> set[tuple[str, str]]:
        """What the phone shows once the file it wrote was imported."""
        self.do("import_unsent")
        return self.shown()

    def close(self) -> None:
        self.device.close()


def program(kind: str, url: str, where: Path, username: str):
    """A new device; ``with contextlib.closing(program(...))`` ends it."""
    return {"desktop": Desktop, "page": Page, "phone": Phone}[kind](url, where, username)


# ── The server ──


def backup_of(db) -> dict:
    return copy.deepcopy(db._storage)


def put_back(db, backup: dict) -> None:
    """The database is the one of the backup again."""
    from server.app import team_log

    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))
    team_log.forget_cache()


def items_on(db) -> dict:
    """What the server holds of every folder and item: any write changes it."""
    return {row["id"]: (row["version"], row["payload_hash"], row["is_deleted"], row["parent_ref"], row["commit_seq"])
            for row in db._storage["vault_objects"] if row["object_type"] in ("node", "entry")}


@contextlib.contextmanager
def leaving_out(db, hidden: set):
    """The server's lists lack these rows for a while; it still holds them."""
    rows = db._storage["vault_objects"]
    aside = [row for row in rows if row["id"] in hidden]
    db._storage["vault_objects"] = [row for row in rows if row["id"] not in hidden]
    try:
        yield
    finally:
        db._storage["vault_objects"] += aside


# ── What a program says ──


def commands_that_do_not_exist(text: str) -> set[str]:
    """The commands a text tells the person to run that this Sezam does not have."""
    missing = set()
    for words in re.findall(r"\bsezam((?: [a-z][a-z-]+){1,2})", text):
        first, *rest = words.split()
        command = cli.main.commands.get(first)
        if command is None:
            missing.add(first)
        elif isinstance(command, click.Group) and rest and rest[0] not in command.commands:
            missing.add(f"{first} {rest[0]}")
    return missing
