"""A backup that cannot be taken back is a lost backup.

The promise, for every format, for everybody and for each of the three ways to treat a conflict: after 'sezam import'
each entry of the file is in the vault with the text the file has, or the command names it, says why and ends with
code 1. What its old place does not take from him goes into a folder of his own, "Personal", and is named too. So is
each text that others can read now, because it went into a shared folder.

Three tests are tables of that promise. The first looks at what the person has: every entry with its path and its text,
before and after. The second at who reads it, when two folders have one name. The third at every text a file of another
program has. The others look at one thing each: what a file may do wrong, what each program writes, the window.
"""

from __future__ import annotations

import itertools
import json
import sys
import time
import types
import zipfile
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.importers import import_items, read_items
from sezam.importers.items import item
from sezam.vault import oplock
from sezam.vault.crud import Vault
from sezam.vault.team_log_state import CONFIRMED_GENESIS_META
from tests.test_ai_r1_snapshots import _break_snapshots, _cli_env, _reasons
from tests.test_dead_own_key_shuts_nothing import _kill
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault, server,
)
from tests.test_only_the_sender_gives_the_key import _typed, _unsent, team  # noqa: F401

OWN = "Personal/"  # the folder of his own for what its old place does not take from him
SECRET = "s3cret"  # is in every password of these tests, and never in what an import says


def held(vault) -> dict[str, list[dict]]:
    """Every entry the person has: its path -> the text of each entry there (two may have one name)."""
    found: dict[str, list[dict]] = {}

    def look(folder, above):
        for entry in vault.list_entries(folder):
            text = {f["key"]: f["value"] for f in vault.read_entry(entry["id"], audit=False)["fields"]}
            found.setdefault(above + entry["name"], []).append(text)
        for child in vault.list_nodes(folder):
            look(child["id"], f"{above}{child['name']}/")

    look(vault.db.get_meta("root_node_id"), "")
    return found


def entry_at(vault, path: str) -> str:
    """The id of the one entry at ``path``."""
    *folders, name = path.split("/")
    at = vault.db.get_meta("root_node_id")
    for folder in folders:
        [at] = [n["id"] for n in vault.list_nodes(at) if n["name"] == folder]
    [entry] = [e["id"] for e in vault.list_entries(at) if e["name"] == name]
    return entry


def sezam(vault_dir, monkeypatch, *args):
    """A command of the program in the person's terminal: (its exit code, what it says)."""
    _cli_env(vault_dir, monkeypatch)
    result = CliRunner().invoke(cli.main, [str(a) for a in args], input=(PASSWORD + "\n") * 3)
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
    return result.exit_code, result.output


def below(said: str, title: str) -> list[str]:
    """The names the command says below the line that starts with ``title``."""
    names = []
    for line in said.partition("\n" + title)[2].splitlines()[1:]:
        if not line.startswith("  "):
            break
        if not line.startswith("    "):  # that is a reason
            names.append(line[2:])
    return sorted(names)


def named(said: str) -> tuple[list[str], list[str]]:
    """What the command says it put into a folder of his own, and what it says it did not import."""
    left_out = below(said, "NOT IMPORTED: ")
    assert f"\nNOT IMPORTED: {len(left_out)}. " in said or not left_out and "NOT IMPORTED" not in said, said
    return below(said, "Now in a folder of your own"), left_out


def others_read(said: str) -> list[str]:
    return below(said, "Others can read these now")


# ---- a file of each program with the same entries ----


def _split(entries):
    for path, texts in entries.items():
        for text in texts:
            yield path.rpartition("/")[0], path.rpartition("/")[2], text


def csv_file(path, entries, vault=None):
    cli._export_csv(vault, str(path))


def bitwarden_file(path, entries, vault=None):
    cli._export_bitwarden(vault, str(path))


def onepassword_file(path, entries, vault=None):
    """As 1Password publishes it: no "item" around an entry, the login's fields apart from the others."""
    vaults: dict[str, list] = {}
    for folder, name, text in _split(entries):
        vaults.setdefault(folder, []).append({
            "uuid": name, "state": "active", "overview": {"title": name, "tags": []},
            "details": {"loginFields": [{"designation": "password", "fieldType": "P", "value": text["password"]}]}})
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("export.data", json.dumps({"accounts": [{"vaults": [
            {"attrs": {"name": name}, "items": items} for name, items in vaults.items()]}]}))


def group(name, above=None, notes=None):
    return SimpleNamespace(name=name, parentgroup=above, uuid=name, notes=notes)


def played(entries, groups=()):
    """A KeePass database with the names pykeepass gives what is in it."""
    return SimpleNamespace(recyclebin_group=None, entries=entries, groups=groups, tree=ElementTree.Element("Root"),
                           find_attachments=lambda element, **_asked: element.attachments)


def kp_entry(folder, name, password=None, **more):
    return SimpleNamespace(**{"title": name, "group": folder, "username": None, "password": password, "url": None,
                              "notes": None, "custom_properties": {}, "otp": None, "history": [], "attachments": [],
                              **more})


def keepass_file(path, entries, vault=None):
    """pykeepass is not installed everywhere: its database is played here, with the names it has. A real file is read
    in test_a_real_keepass_file."""
    found = []
    for folder, name, text in _split(entries):
        at = group("Root")
        for part in folder.split("/") if folder else ():
            at = group(part, at)
        found.append(kp_entry(at, name, text["password"]))
    PLAYED[str(path)] = played(found)
    Path(path).write_bytes(b"kdbx")


PLAYED: dict[str, SimpleNamespace] = {}
FILES = {"csv": csv_file, "bitwarden": bitwarden_file, "1password": onepassword_file, "keepass": keepass_file}


@pytest.fixture(autouse=True)
def played_keepass(monkeypatch):
    errors = types.ModuleType("pykeepass.exceptions")
    errors.CredentialsError = type("CredentialsError", (Exception,), {})

    def opened(path, password):
        if password != PASSWORD:
            raise errors.CredentialsError
        return PLAYED[path]

    module = types.ModuleType("pykeepass")
    module.PyKeePass = opened
    monkeypatch.setitem(sys.modules, "pykeepass", module)
    monkeypatch.setitem(sys.modules, "pykeepass.exceptions", errors)


# ---- the table: everybody saves, loses something and takes the file back ----


class Person:
    """Somebody with a folder of his own, His, and his place in the shared folder Ops (``ops``: its name as he sees
    it). ``writer``: who changes what is in Ops, himself or the admin."""

    def __init__(self, place, team, tmp_path, monkeypatch):  # noqa: F811
        self.place, self.team, self.monkeypatch = place, team, monkeypatch
        if place == "alone":
            self.dir, self.vault = tmp_path / "v", _vault(tmp_path / "v", "alone")
            self.vault.create_node("Ops")
        elif place == "in no shared folder":
            self.dir = tmp_path / "dave"
            self.vault = _logged_member(team.url, tmp_path, team.admin, "dave", keep=True)[1]
        else:
            name = {"admin": "admin", "writes": "bob", "reads": "carol"}[place]
            self.dir, self.vault = tmp_path / name, getattr(team, name)
            _client(self.vault, team.url).pull()
        self.member = place not in ("alone", "admin")
        self.saves = team.admin if place == "in no shared folder" else self.vault  # whose vault the file is made of
        self.writer = team.admin if place in ("reads", "in no shared folder") else self.vault
        self.own = (self.vault.create_personal_folder if self.member else self.vault.create_node)("His")
        folders = [n for n in self.writer.list_nodes() if n["name"].startswith(("Ops", "(shared folder"))]
        [self.ops_id] = [n["id"] for n in folders]
        [self.ops] = [n["name"] for n in self.saves.list_nodes() if n["id"] == self.ops_id]

    def sync(self):
        """What was typed goes out whole, and what the others did comes in."""
        if self.team is not None:
            for vault in dict.fromkeys((self.writer, self.vault)):
                client = _client(vault, self.team.url)
                assert client.push()["conflicts"] == [] and _unsent(vault) == set()
                client.pull()

    def may_write(self, path):
        """Where the vault and the server take an entry of his."""
        return self.place != "reads" or not path.startswith(self.ops + "/")

    def imports(self, form, path, *options):
        code, said = sezam(self.dir, self.monkeypatch, "import", path, "--format", form, *options)
        assert SECRET not in said
        return code, said


def after_an_import(person, file, vault, conflict):
    """The rule, as a person would do it by hand: (what he has then, what is named, where went what came in)."""
    has, left_out, came = deepcopy(vault), [], []
    for path, texts in file.items():
        place = path if person.may_write(path) else OWN + path
        for text in texts:
            if text in vault.get(path, []) + vault.get(place, []):
                continue
            if conflict == "skip" and (path in vault or place in vault):
                left_out.append(path)
                continue
            came.append(place)
            if conflict == "overwrite" and place in vault:
                has[place] = [text]
            else:
                has.setdefault(place, []).append(text)
    return has, left_out, came


def in_order(entries):
    return {path: sorted(texts, key=str) for path, texts in entries.items()}


@pytest.fixture(params=["alone", "admin", "writes", "reads", "in no shared folder"])
def person(request, tmp_path, monkeypatch):
    somebody = Person(request.param, None if request.param == "alone" else request.getfixturevalue("team"),
                      tmp_path, monkeypatch)
    yield somebody
    somebody.vault.lock()


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_what_somebody_saved_comes_back_or_is_named(person, tmp_path, conflict):
    """He saves his vault. Then two entries of his own are deleted, one in his folder and one on top of the vault, and
    one of the shared folder too, and another one there gets a new text. He takes the file back, twice: the second
    time changes nothing."""
    for form, write in FILES.items():
        made = {name: person.writer.create_entry(person.ops_id, f"{form} {name}", _typed(f"{SECRET} {name}"))
                for name in ("gone", "stays", "changed")}
        bank = person.vault.create_entry(person.own, f"{form} bank", _typed(f"{SECRET} bank"))
        top = person.saves.create_entry(person.saves.db.get_meta("root_node_id"), f"{form} top", _typed(f"{SECRET} top"))
        person.sync()
        file, path = held(person.saves), tmp_path / f"saved {form}"
        if form == "1password":  # it has no folders in a vault
            file = {at: texts for at, texts in file.items() if at.count("/") == 1}
        write(path, file, person.saves)
        person.vault.delete_entry(bank)
        person.saves.delete_entry(top)
        person.writer.delete_entry(made["gone"])
        person.writer.update_entry(made["changed"], fields=_typed(f"{SECRET} new"))
        person.sync()
        now = held(person.vault)
        want, left_out, came = after_an_import(person, file, now, conflict)

        code, said = person.imports(form, path, "--on-conflict", conflict)

        assert in_order(held(person.vault)) == in_order(want), (form, said)
        moved = [at for at, texts in want.items() if at.startswith(OWN) and texts != now.get(at)]
        assert named(said) == (sorted(moved), sorted(left_out)) and code == bool(left_out), (form, said)
        assert said.startswith(f"Imported {len(came)} entries.\n"), (form, said)
        in_ops = sorted(at for at in came if at.startswith(person.ops + "/") and person.place in ("admin", "writes"))
        assert others_read(said) == in_ops and (in_ops or conflict == "skip" or person.place not in ("admin", "writes"))
        person.sync()
        code, said = person.imports(form, path, "--on-conflict", conflict)
        assert in_order(held(person.vault)) == in_order(want) and named(said) == ([], sorted(left_out)), (form, said)
        assert said.startswith("Imported 0 entries.\n") and code == bool(left_out), (form, said)
        if conflict != "skip":  # then every text of the file is somewhere, and nothing is left to say
            assert person.imports(form, path) == (0, f"Imported 0 entries.\nIn the vault already, with the same text: "
                                                     f"{sum(map(len, file.values()))}.\n")

        new = tmp_path / f"new {form}"
        _vault(new, "new").lock()
        assert sezam(new, person.monkeypatch, "import", path, "--format", form)[0] == 0
        fresh = Vault(new)
        fresh.unlock(PASSWORD)
        assert in_order(held(fresh)) == in_order(file), form
        fresh.lock()


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_a_list_of_passwords_goes_to_the_top_of_the_vault(person, tmp_path, conflict):
    """Plain text knows no folders. The server takes such an entry from a member too."""
    file = {name: [{"username": "me", "password": f"{SECRET} {name}"}] for name in ("gone", "stays", "changed")}
    path = tmp_path / "list.txt"
    person.sync()
    path.write_text("".join(f"{name}:me:{texts[0]['password']}\n" for name, texts in file.items()))
    now = held(person.vault)
    code, said = person.imports("plaintext", path)
    assert (code, named(said)) == (0, ([], [])), said
    assert held(person.vault) == now | file

    person.vault.delete_entry(entry_at(person.vault, "gone"))
    person.vault.update_entry(entry_at(person.vault, "changed"), fields=_typed("typed later"))
    want, left_out, _ = after_an_import(person, file, held(person.vault), conflict)
    for back in (1 if conflict == "skip" else 2), 0:
        code, said = person.imports("plaintext", path, "--on-conflict", conflict)
        assert in_order(held(person.vault)) == in_order(want), said
        assert named(said) == ([], left_out) and code == bool(left_out), said
        assert said.startswith(f"Imported {back} entries.\n"), said
    person.sync()


# ---- the table of readers: a file has the name of a folder and not whose it is ----


def texts_below(vault, folder) -> set[str]:
    """Every password in the folder and in the folders below it."""
    found = {vault.get_field_value(entry["id"], "password") for entry in vault.list_entries(folder)}
    return found.union(*(texts_below(vault, child["id"]) for child in vault.list_nodes(folder)))


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
@pytest.mark.parametrize("first", [
    "his own", "his private one, and Keys in it is gone", "his own, written small", "another shared one",
    "another shared one, and Keys in it is gone", "none any more"])
def test_a_text_reaches_nobody_new_by_the_name_of_its_folder(team, tmp_path, monkeypatch, first, conflict):  # noqa: F811
    """The admin has two folders Shop. Bob reads the second, and the first is ``first``. One file has both. Since then
    each entry of each folder was kept, changed or deleted, in every pair. He takes the file back, twice.

    Red before with overwrite, for "his own": "Imported 12 entries.", code 0, and Bob read the admin's private passwords."""
    t = team
    for form, write in (("csv", csv_file), ("bitwarden", bitwarden_file)):
        shop = f"Shop {form}"
        second = t.admin.create_node(shop)
        top = (t.admin.create_personal_folder if "private" in first else t.admin.create_node)(
            shop.lower() if "small" in first else shop)
        assert t.client.push()["conflicts"] == []
        shared = {"second": second}
        _share_with_logged_member(t.url, t.admin, t.bob_id, second, "read")
        if "shared" in first:
            shared["first"] = top
            _share_with_logged_member(t.url, t.admin, t.carol_id, top, "read")
        folders = {"first": top, "second": second}
        if "Keys" in first:
            folders = {which: t.admin.create_node("Keys", folder) for which, folder in folders.items()}
        entries = {}
        for a, b in itertools.product(("kept", "changed", "gone"), repeat=2):
            for which in ("second", "first") if a == b else ("first", "second"):  # each is the older one sometimes
                entries[which, f"{a} {b}"] = t.admin.create_entry(
                    folders[which], f"{a} {b}", _typed(f"{SECRET} {which} {a} {b}"))
        write(tmp_path / form, None, t.admin)
        for (which, name), entry in entries.items():
            what = name.split()[which == "second"]
            if what == "changed":
                t.admin.update_entry(entry, fields=_typed(f"{SECRET} {which} {name} new"))
            elif what == "gone":
                t.admin.delete_entry(entry)
        if "gone" in first or first == "none any more":
            t.admin.delete_node(folders["first"])
        before = {which: texts_below(t.admin, folder) for which, folder in shared.items()}

        code, said = sezam(tmp_path / "admin", monkeypatch, "import", tmp_path / form, "--format", form,
                           "--on-conflict", conflict)

        own, left_out = named(said)
        assert code == bool(left_out) and (conflict == "skip" or not left_out), said
        for which, folder in shared.items():
            now = texts_below(t.admin, folder)
            new = {text for text in now - before[which] if which not in text}
            if conflict == "skip":  # before he takes the advice to import it again in another way
                assert ("Others read that folder." in said) == (first in ("his own, written small", "none any more")), said
            if first == "none any more":  # there is one folder of the name, so all of it goes there, and he is told
                assert new and {f"{shop}/{text.partition('first ')[2]}" for text in new} <= set(others_read(said)), said
            else:
                assert not new and ("small" in first or now == before[which] and others_read(said) == []), (which, said)
        here = texts_below(t.admin, t.admin.db.get_meta("root_node_id"))
        for which, name in entries:
            path = [shop.lower() if "small" in first and which == "first" else shop, *(["Keys"] if "Keys" in first else [])]
            assert f"{SECRET} {which} {name}" in here or "/".join([*path, name]) in left_out, (which, name, said)
        assert not own or "shared" in first  # his own folder takes what is his
        now = held(t.admin)
        code, said = sezam(tmp_path / "admin", monkeypatch, "import", tmp_path / form, "--format", form,
                           "--on-conflict", conflict)
        assert said.startswith("Imported 0 entries.\n") and named(said) == ([], left_out) and held(t.admin) == now, said
        assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
        t.bobs.pull()
        assert texts_below(t.bob, second) == texts_below(t.admin, second)


# ---- the faults that made this file ----


def test_what_is_his_own_comes_back_although_he_only_reads_a_shared_folder(team, tmp_path, monkeypatch):  # noqa: F811
    """Red before: "The team log gives this account no write access to this folder", at the first item of the folder
    he only reads. Nothing of his own came back, whatever came after it in the file."""
    t = team
    _client(t.carol, t.url).pull()
    bank = t.carol.create_entry(t.carol.create_personal_folder("The bank"), "bank", _typed(f"{SECRET} 1"))
    before = held(t.carol)
    assert sezam(tmp_path / "carol", monkeypatch, "export", tmp_path / "x.csv", "--format", "csv",
                 "--confirm-plaintext")[0] == 0
    t.carol.delete_entry(bank)

    code, said = sezam(tmp_path / "carol", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv")

    assert held(t.carol) == before
    assert (code, said) == (0, "Imported 1 entries.\nIn the vault already, with the same text: 1.\n")


@pytest.fixture
def alone(tmp_path, monkeypatch):
    """A vault without a server: ``put(form, content, *options)`` imports a file with that content and gives what the
    command says, ``vault`` is the vault."""
    vault = _vault(tmp_path / "v", "alone")

    def put(form, content, *options):
        path = tmp_path / "file"
        if isinstance(content, bytes):
            path.write_bytes(content)
        elif form == "1password":
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("export.data", json.dumps(content))
        elif form == "keepass":
            PLAYED[str(path)] = content if isinstance(content, SimpleNamespace) else played(content)
            path.write_bytes(b"kdbx")
        else:
            path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        code, said = sezam(tmp_path / "v", monkeypatch, "import", path, "--format", form, *options)
        assert SECRET not in said
        return code, said

    yield SimpleNamespace(vault=vault, put=put, dir=tmp_path / "v")
    vault.lock()


HEAD = "folder,name,field_key,field_value,sensitive,tier\n"
GOOD = f"Work,mail,password,{SECRET} mail,1,0\n"


@pytest.mark.parametrize("form, content, why", [
    ("csv", HEAD + GOOD + f"Work,shop,password,{SECRET},1,{SECRET}\n", "Line 3: invalid tier"),
    ("csv", HEAD + GOOD + f"Work,shop,password,{SECRET}\n", "Line 3: it has more or fewer cells"),
    ("csv", HEAD + GOOD + f"Work,shop,password,{SECRET},with a comma,1,0\n", "Line 3: it has more or fewer cells"),
    ("csv", HEAD + f'Work,mail,note,"two\nlines",0,0\nWork,shop,password,{SECRET},1,7\n', "Line 4: invalid tier"),
    ("csv", f"name;field_key;field_value\nmail;password;{SECRET}\n", "the columns name, field_key, field_value"),
    ("csv", f"name,login_password\nmail,{SECRET}\n", "the columns field_key, field_value"),
    ("csv", b"", "the columns name, field_key, field_value"),
    ("csv", (HEAD + "Work,caf\u00e9,password,x,1,0\n").encode("latin-1"), "is not saved as UTF-8 text"),
    ("plaintext", "caf\u00e9:me:x\n".encode("latin-1"), "is not saved as UTF-8 text"),
    ("bitwarden", b'{"items": [{"name": "\\ud800"}]}', "is not saved as UTF-8 text"),
    ("bitwarden", b'{"items": [', "cannot be read as bitwarden"),
    ("bitwarden", ["mail"], "not .json (Encrypted)"),
    ("bitwarden", {"encrypted": True, "items": [], "data": "2.x"}, "not .json (Encrypted)"),
    ("bitwarden", {"passwords": {}}, "not .json (Encrypted)"),
    ("1password", b"no archive", "cannot be read as 1password. File is not a zip file"),
    ("1password", {"accounts": [{"vaults": [{"items": ["mail"]}]}]}, "cannot be read as 1password"),
], ids=["a tier nobody knows", "too few cells", "a comma in a password", "a line after a note of two lines", "semicolons",
        "other columns", "an empty file", "a csv of another alphabet", "a text of another alphabet", "half a character",
        "half a file", "a list", "an encrypted file", "another json", "no archive", "an entry that is none"])
def test_a_file_that_cannot_be_trusted_brings_nothing(alone, form, content, why):
    """Said before anything is written, with the line to repair and never with what the line says."""
    code, said = alone.put(form, content)
    assert code == 1 and "Nothing was imported: " in said and why in said, said
    assert held(alone.vault) == {} and alone.vault.list_nodes() == [] and _reasons(alone.dir) == []


def test_a_wrong_keepass_password_brings_nothing(alone, tmp_path, monkeypatch):
    PLAYED[str(tmp_path / "x")] = None
    (tmp_path / "x").write_bytes(b"kdbx")
    monkeypatch.setattr(cli, "_get_password", lambda ask="": "wrong" if "KeePass" in ask else PASSWORD)
    code, said = sezam(alone.dir, monkeypatch, "import", tmp_path / "x", "--format", "keepass")
    assert code == 1 and "The KeePass master password is wrong" in said and _reasons(alone.dir) == []


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_an_unexpected_error_stops_and_the_file_can_be_taken_again(alone, monkeypatch, conflict):
    """The disk is full at the third entry. That is no refusal of one entry: the others would fail too. The import
    stops and says what went in. Taken again, the file brings the rest and nothing twice."""
    put, asked = Vault.create_entry, []

    def full(self, *args, **more):
        asked.append(args)
        if len(asked) == 3:
            raise OSError("No space left on device")
        return put(self, *args, **more)

    monkeypatch.setattr(Vault, "create_entry", full)
    file = HEAD + "".join(f"Work,{n},password,{SECRET} {n},1,\n" for n in range(5))
    code, said = alone.put("csv", file, "--on-conflict", conflict)
    assert code == 1 and len(asked) == 3 and len(held(alone.vault)) == 2
    assert "The import stopped: No space left on device\nImported 2 entries.\nThe rest of the file did not go in." in said
    assert "sezam snapshot list" in said and "NOT IMPORTED" not in said and _reasons(alone.dir) == ["import"]
    code, said = alone.put("csv", file, "--on-conflict", conflict)
    assert (code, said) == (0, "Imported 3 entries.\nIn the vault already, with the same text: 2.\n")
    assert held(alone.vault) == {f"Work/{n}": [{"password": f"{SECRET} {n}"}] for n in range(5)}


# ---- what the vault refuses is named, and the rest goes in ----


def test_each_entry_the_vault_refuses_is_named_with_the_reason(alone):
    """An entry no server takes, one below too many folders, one in a folder whose key is not here. Each stopped the
    import half way. A path that is too deep leaves no folders behind either."""
    shut = alone.vault.create_node("Shut")
    _kill(alone.vault, alone.vault.dek_mgr.get_dek_for_node(shut)[0])  # and locked
    deep = "/".join(f"f{n}" for n in range(64))
    code, said = alone.put("csv", HEAD + f"Work,large,note,{SECRET + 'x' * 1_100_000},0,\n{deep},deep,password,1,1,\n"
                           f"{'a/' * 3000}b,deeper,password,1,1,\nShut,in it,password,1,1,\nShut/new,below,password,1,1,\n"
                           + GOOD)
    assert code == 1 and said.startswith("Imported 1 entries.\nNOT IMPORTED: 5. "), said
    assert named(said)[1] == sorted(["Work/large", deep + "/deep", "a/" * 3000 + "b/deeper", "Shut/in it",
                                     "Shut/new/below"])
    for why in ("\n    Too deep: ", "\n    This folder does not open on this device", "\n    The entry is "):
        assert why in said, (why, said[-900:])
    alone.vault.unlock(PASSWORD)
    assert held(alone.vault) == {"Work/mail": [{"password": f"{SECRET} mail"}]}
    assert [folder["name"] for folder in alone.vault.list_nodes()] == ["Shut", "Work"]


def test_a_member_who_has_not_synced_yet_gets_everything(team, tmp_path, monkeypatch):  # noqa: F811
    """Until the first sync his device has no list of the team, and the vault takes nothing on top but a folder of his
    own. "(shared folder ...)" is what the program calls a folder whose name he cannot read: no new folder gets that
    name at the top."""
    t = team
    _, dave = _logged_member(t.url, tmp_path, t.admin, "dave", keep=True)
    (tmp_path / "x.csv").write_text(HEAD + "(shared folder ABCDEFGH),x,password,1,1,\nMail,web,password,2,1,\n"
                                    ",top,password,3,1,\n")
    code, said = sezam(tmp_path / "dave", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv")
    assert (code, named(said)) == (0, (["Personal/(shared folder ABCDEFGH)/x", "Personal/top"], []))
    assert set(held(dave)) == {"Personal/(shared folder ABCDEFGH)/x", "Personal/top", "Mail/web"}
    dave.lock()


def test_what_a_member_closes_to_an_ai_agent_reaches_his_other_desktop(team, tmp_path, monkeypatch):  # noqa: F811
    """The server refuses such an entry (tier 2) on top of a member's vault and in an ordinary folder there, on every
    push, and a folder nobody has sent yet with everything in it. So each goes into a folder of his own."""
    t = team
    t.bob.create_entry(t.bob.create_node("Office"), "open", _typed("1"))
    (tmp_path / "x.csv").write_text(HEAD + ",card,pin,1,1,2\nOffice,card,pin,2,1,2\nNew,card,pin,3,1,2\n"
                                    "New,open,pin,4,1,\n")
    before = held(t.bob)
    for came, there in (4, ""), (0, "In the vault already, with the same text: 4.\n"):  # taken twice
        code, said = sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv")
        assert said.startswith(f"Imported {came} entries.\n{there}") and code == 0, said
        assert named(said) == (["Personal/Office/card", "Personal/card"] if came else [], [])
    want = before | {"Personal/card": [{"pin": "1"}], "Personal/Office/card": [{"pin": "2"}],
                     "New/card": [{"pin": "3"}], "New/open": [{"pin": "4"}]}
    assert held(t.bob) == want
    assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()
    other = _vault(tmp_path / "other desktop", "bob")
    cli._server_connect_flow(t.url, other, PASSWORD)
    _client(other, t.url).pull()
    assert held(other) == want
    assert [other.read_entry(entry_at(other, path))["tier"] for path in want if path.endswith("card")] == [2] * 3
    other.lock()


def test_an_entry_closed_to_an_ai_agent_never_goes_open_into_a_shared_folder(team, tmp_path, monkeypatch):  # noqa: F811
    """Ops is a shared folder an agent sees, and it takes no entry closed to one. The entry is named, also when it is
    to replace another there. A folder closed as a whole takes it: nothing in there is open."""
    t = team
    closed = t.admin.create_node("Closed", tier=2)
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, t.carol_id, closed, "read")
    (tmp_path / "x.csv").write_text(HEAD + "Ops,card,pin,1,1,2\nOps,x,pin,2,1,2\nClosed,card,pin,3,1,2\nMine,card,pin,4,1,2\n")
    before = held(t.admin)
    code, said = sezam(tmp_path / "admin", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv",
                       "--on-conflict", "overwrite")
    assert (code, named(said)) == (1, ([], ["Ops/card", "Ops/x"])) and "A tier-2 entry cannot be in a shared" in said
    assert held(t.admin) == before | {"Closed/card": [{"pin": "3"}], "Mine/card": [{"pin": "4"}]}
    assert t.admin.read_entry(entry_at(t.admin, "Mine/card"))["tier"] == 2
    assert t.admin.takes_no_tier2(t.ops) and not t.admin.takes_no_tier2(t.mine)
    assert t.admin.db.fetchall("SELECT 1 FROM entry_history WHERE entry_id = ?", (t.x,)) == []  # refused, no trace


def test_a_new_tier_for_a_shared_entry_makes_no_copy_and_tells_nobody_anything_new(team, tmp_path):  # noqa: F811
    """The admin has a shared folder Ops with x, and one of his own called Ops. The file has x with the same text."""
    own = team.admin.create_node("Ops")
    (tmp_path / "x.csv").write_text(HEAD + "Ops,x,password,v1,1,1\n")
    report = import_items(team.admin, read_items("csv", tmp_path / "x.csv"), conflict_mode="overwrite")
    assert (report.imported, report.shared, team.admin.list_entries(own)) == (1, [], [])
    assert team.admin.read_entry(team.x)["tier"] == 1


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_a_members_folder_closed_to_an_ai_agent_takes_its_entries_back(team, tmp_path, conflict):  # noqa: F811
    """He closed an ordinary folder as a whole, so his file marks what is in it as closed (tier 2). Red before: with
    overwrite the entry got a mark of its own although nothing had changed, and the server refused it from then on; a
    deleted entry went to "Personal", as if its folder did not take it."""
    t = team
    bank = t.bob.create_node("Bank", tier=2)
    pin = t.bob.create_entry(bank, "pin", _typed("1"))
    assert t.bobs.push()["conflicts"] == []
    before = held(t.bob)
    csv_file(tmp_path / "x.csv", None, t.bob)
    for lost in (False, True):
        if lost:
            t.bob.delete_entry(pin)
        report = import_items(t.bob, read_items("csv", tmp_path / "x.csv"), conflict_mode=conflict)
        assert (report.imported, report.own, dict(report.left_out)) == (int(lost), [], {})
        assert held(t.bob) == before and t.bob.read_entry(entry_at(t.bob, "Bank/pin"))["tier"] is None
        assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()


def test_an_entry_the_file_closes_to_an_ai_agent_is_not_held_back(team, tmp_path):  # noqa: F811
    """A member has two entries in an ordinary folder, open to an agent, and the file closes them (tier 2). Red before
    with overwrite: they were closed where they lay, and the server refused both on every push."""
    t = team
    office = t.bob.create_node("Office")
    for name in ("same", "other"):
        t.bob.create_entry(office, name, _typed("1"))
    (tmp_path / "x.csv").write_text(HEAD + "Office,same,password,1,1,2\nOffice,other,password,2,1,2\n")
    before = held(t.bob)
    for own in ["Personal/Office/same", "Personal/Office/other"], []:
        report = import_items(t.bob, read_items("csv", tmp_path / "x.csv"), conflict_mode="overwrite")
        assert (report.own, dict(report.left_out)) == (own, {})
    assert held(t.bob) == before | {"Personal/Office/same": [{"password": "1"}], "Personal/Office/other": [{"password": "2"}]}
    assert t.bob.read_entry(entry_at(t.bob, "Personal/Office/same"))["tier"] == 2
    assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()


def test_what_is_closed_to_an_ai_agent_stays_closed_when_the_file_says_nothing(alone):
    """The window has a tier for what the file gives none, and it offers tier 1: an agent may ask for it. Red before with
    overwrite: an entry with tier 2 got tier 1, also when its text was the same."""
    root = alone.vault.db.get_meta("root_node_id")
    for tier in (None, 0, 1, 2):
        alone.vault.create_entry(root, f"was {tier}", _typed("old"), tier=tier)

    def take(password, chosen):
        report = import_items(alone.vault, [item((), f"was {tier}", [("password", password, True)])
                                            for tier in (None, 0, 1, 2)], chosen, "overwrite")
        tiers = [alone.vault.read_entry(entry_at(alone.vault, f"was {tier}"))["tier"] for tier in (None, 0, 1, 2)]
        return report.imported, report.there, tiers

    assert take("old", 1) == (0, 4, [None, 0, 1, 2])
    assert take("new", 0) == (4, 0, [None, 0, 1, 2])
    assert take("newer", 1) == (4, 0, [1, 1, 1, 2])
    assert take("newest", 2) == (4, 0, [2, 2, 2, 2])


def test_of_folders_with_one_name_the_private_one_takes_the_entry(team, tmp_path, monkeypatch):  # noqa: F811
    """The admin has a shared folder and one of his own by one name. What comes from a file does not go to colleagues
    by a name alone. The folder spelled as in the file comes before both."""
    t = team
    t.admin.create_personal_folder("ops")
    t.admin.create_entry(t.admin.create_personal_folder("Ops"), "seen", _typed("1"))
    (tmp_path / "x.csv").write_text(HEAD + "Ops,new,password,2,1,\nops,small,password,3,1,\nOPS,seen,password,1,1,\n"
                                    "Ops,x,password,v1,1,\n")
    before = held(t.admin)
    code, said = sezam(tmp_path / "admin", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv")
    assert (code, said) == (0, "Imported 2 entries.\nIn the vault already, with the same text: 2.\n")
    assert held(t.admin) == before | {"Ops/new": [{"password": "2"}], "ops/small": [{"password": "3"}]}
    own = next(n["id"] for n in t.admin.list_nodes() if n["name"] == "Ops" and n["id"] != t.ops)
    assert {e["name"] for e in t.admin.list_entries(own)} == {"seen", "new"}


def test_of_two_folders_of_his_own_with_one_name_each_keeps_what_is_in_it(alone):
    """Both have a folder Sub inside. The file says Twice/Sub for both."""
    subs = [alone.vault.create_node("Sub", alone.vault.create_node("Twice")) for _ in range(2)]
    ids = [alone.vault.create_entry(sub, name, _typed(f"{SECRET} {name}")) for sub, name in zip(subs, "ab")]
    file = HEAD + "".join(f"Twice/Sub,{name},password,{SECRET} {name},1,\n" for name in "ab")
    for conflict in ("skip", "overwrite", "duplicate"):
        assert alone.put("csv", file, "--on-conflict", conflict)[1] == (
            "Imported 0 entries.\nIn the vault already, with the same text: 2.\n")
    for name, entry in zip("ab", ids):
        alone.vault.update_entry(entry, fields=_typed("typed later"))
    assert named(alone.put("csv", file)[1]) == ([], ["Twice/Sub/a", "Twice/Sub/b"])
    assert alone.put("csv", file, "--on-conflict", "overwrite") == (0, "Imported 2 entries.\n")
    assert [[entry["id"] for entry in alone.vault.list_entries(sub)] for sub in subs] == [[ids[0]], [ids[1]]]
    assert held(alone.vault) == {f"Twice/Sub/{name}": [{"password": f"{SECRET} {name}"}] for name in "ab"}


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_an_entry_that_does_not_open_does_not_stand_in_the_way_of_its_copy(alone, conflict):
    """The vault has an entry of the name and cannot open it. The file may be the way to have its text again."""
    work = alone.vault.create_node("Work")
    dead = alone.vault.create_entry(work, "mail", _typed("x"), tier=2)
    torn = alone.vault.create_entry(work, "bill", _typed("y"))  # its name opens, its text does not
    alone.vault.create_entry(work, "shop", _typed("here"))
    alone.vault.db.execute("UPDATE entries SET encrypted_data = zeroblob(200) WHERE id = ?", (torn,))
    _kill(alone.vault, alone.vault.db.fetchone("SELECT dek_id FROM entries WHERE id = ?", (dead,))["dek_id"])
    file = HEAD + GOOD + f"Work,bill,password,{SECRET} bill,1,0\n"
    assert alone.put("csv", file, "--on-conflict", conflict) == (0, "Imported 2 entries.\n")
    assert alone.put("csv", file, "--on-conflict", conflict)[1] == (
        "Imported 0 entries.\nIn the vault already, with the same text: 2.\n")
    alone.vault.unlock(PASSWORD)
    opens = [entry for entry in alone.vault.list_entries(work) if entry["id"] != torn]
    assert {entry["name"]: alone.vault.get_field_value(entry["id"], "password") for entry in opens} == {
        "mail": f"{SECRET} mail", "bill": f"{SECRET} bill", "shop": "here"}


def test_two_entries_with_one_name_stay_two_and_each_finds_its_own(alone):
    """Two accounts at one shop, in every way to treat a conflict. The one that changed takes nothing from the other."""
    both = {"folders": [], "items": [{"name": "shop", "login": {"password": f"{SECRET} {who}"}} for who in ("a", "b")]}
    assert alone.put("bitwarden", both) == (0, "Imported 2 entries.\n")
    want = [{"password": f"{SECRET} a"}, {"password": f"{SECRET} b"}]
    for conflict in ("skip", "overwrite", "duplicate"):
        assert alone.put("bitwarden", both, "--on-conflict", conflict)[1] == (
            "Imported 0 entries.\nIn the vault already, with the same text: 2.\n")
        assert in_order(held(alone.vault)) == {"shop": want}
    twin = {"items": [both["items"][0], both["items"][0], both["items"][1]]}  # the same entry twice
    assert alone.put("bitwarden", twin)[1] == "Imported 1 entries.\nIn the vault already, with the same text: 2.\n"
    alone.vault.delete_entry(next(e["id"] for e in alone.vault.list_entries(alone.vault.db.get_meta("root_node_id"))
                                  if alone.vault.get_field_value(e["id"], "password") == f"{SECRET} a"))
    both["items"].reverse()
    both["items"][0]["login"]["password"] = f"{SECRET} new b"
    assert named(alone.put("bitwarden", both)[1]) == ([], ["shop"])
    assert in_order(held(alone.vault)) == {"shop": want}
    assert alone.put("bitwarden", both, "--on-conflict", "overwrite")[1].startswith("Imported 1 entries.\n")
    assert in_order(held(alone.vault)) == {"shop": [want[0], {"password": f"{SECRET} new b"}]}


def test_only_overwrite_takes_the_tier_of_the_file_and_never_from_the_entry_beside(alone):
    """Two entries "shop" say different things. The file closes one of them to an AI agent."""
    root = alone.vault.db.get_meta("root_node_id")
    for who in ("a", "b"):
        alone.vault.create_entry(root, "shop", _typed(f"{SECRET} {who}"), tier=0)

    def has():
        rows = [alone.vault.read_entry(e["id"]) for e in alone.vault.list_entries(root)]
        return sorted((row["fields"][0]["value"], row["tier"]) for row in rows)

    for who in ("a", "b"):
        file = HEAD + f",SHOP,password,{SECRET} {who},1,2\n"
        for conflict in ("skip", "duplicate"):
            assert alone.put("csv", file, "--on-conflict", conflict)[1] == (
                "Imported 0 entries.\nIn the vault already, with the same text: 1.\n")
        assert alone.put("csv", file, "--on-conflict", "overwrite")[1] == "Imported 1 entries.\n"
        assert has() == [(f"{SECRET} a", 2), (f"{SECRET} b", 2 if who == "b" else 0)]


def test_a_file_of_another_program_with_the_same_text_changes_nothing(alone, tmp_path):
    """Bitwarden has the fields in another order, leaves out the empty ones and calls the seed of the codes "totp"."""
    alone.vault.create_entry(alone.vault.create_node("Work"), "mail", [
        {"key": "Notes", "value": "n"}, {"key": "TOTP", "value": "JBSWY3DPEHPK3PXP", "sensitive": True, "field_type": "totp"},
        {"key": "username", "value": ""}, *_typed(SECRET), {"key": "door", "value": "left"}])
    before = held(alone.vault)
    cli._export_bitwarden(alone.vault, str(tmp_path / "x"))
    for conflict in ("skip", "overwrite", "duplicate"):
        assert alone.put("bitwarden", (tmp_path / "x").read_bytes(), "--on-conflict", conflict) == (
            0, "Imported 0 entries.\nIn the vault already, with the same text: 1.\n")
    assert held(alone.vault) == before


def test_nothing_is_written_without_a_snapshot(alone):
    _break_snapshots(alone.dir)
    code, said = alone.put("csv", HEAD + GOOD)
    assert code == 1 and "Nothing was imported: " in said and held(alone.vault) == {}


# ---- what each program writes ----


def fields_of(vault, path):
    """[(key, value, sensitive, kind)] of the entry at ``path``, in order."""
    return [(f["key"], f["value"], f["sensitive"], f.get("field_type"))
            for f in vault.read_entry(entry_at(vault, path), audit=False)["fields"]]


# What an import leaves out without a word: ids, dates and settings. docs/index.html says so ("What an import promises"),
# and whoever adds a word here adds it there.
LEFT_OUT_SILENTLY = {
    "bitwarden": "id folderId organizationId collectionIds externalId type linkedId match reprompt favorite encrypted "
                 "creationDate revisionDate deletedDate lastUsedDate",
    "1password": "uuid id documentId decryptedSize categoryUuid favIndex state createdAt updatedAt time subtitle pbe "
                 "designation fieldType guarded multiline keyboard loginFields.name sections.name",
    "keepass": "uuid icon expires expiry_time autotype_sequence",
}


def everything(form):
    """A file with a different text in each place the program has for one. A text with SECRET in it has to be hidden."""
    if form == "bitwarden":
        note, day = {"type": 2, "secureNote": {"type": 0}}, "2024-12-01T12:00:00.000Z"
        return {"encrypted": False, "folders": [{"id": "f1", "name": "folder one/folder two"}], "collections": [
            {"id": "c1", "organizationId": "o", "name": "collection one", "externalId": None},
            {"id": "c2", "organizationId": "o", "name": "collection two", "externalId": None},
            {"id": "c3", "organizationId": "o", "name": "collection three", "externalId": None}], "items": [
            {"id": "i1", "organizationId": None, "folderId": "f1", "collectionIds": None, "type": 1, "reprompt": 1,
             "name": "the login", "notes": "note of the login", "favorite": True, "creationDate": day,
             "revisionDate": day, "deletedDate": None, "login": {
                "username": "user", "password": f"{SECRET} login", "totp": f"{SECRET} seed", "uris": [
                    {"uri": "https://one", "match": 1}, {"uri": "https://two", "match": None}]},
             "fields": [{"name": "field one", "value": "open value", "type": 0, "linkedId": None},
                        {"name": "field two", "value": f"{SECRET} field", "type": 1, "linkedId": None},
                        {"name": "field three", "value": "ticked", "type": 2, "linkedId": None},
                        {"name": "field four", "value": None, "type": 3, "linkedId": 100}],
             "passwordHistory": [{"lastUsedDate": day, "password": f"{SECRET} before"},
                                 {"lastUsedDate": day, "password": f"{SECRET} long before"}]},
            {**note, "name": "in one collection", "collectionIds": ["c1"], "notes": "note one"},
            {**note, "name": "in two collections", "collectionIds": ["c2", "c3"], "notes": "note two"},
            {"type": 3, "name": "the card", "card": {"cardholderName": f"{SECRET} holder", "number": f"{SECRET} number",
                                                     "code": f"{SECRET} code"}},
            {"type": 4, "name": "the person", "identity": {"ssn": f"{SECRET} ssn", "city": f"{SECRET} city"}},
            {"type": 5, "name": "the key", "sshKey": {"privateKey": f"{SECRET} private", "publicKey": f"{SECRET} public"}},
            {"type": 9, "name": "of a kind to come", "account": {"iban": f"{SECRET} iban"}, "passwordHistory": [
                {"lastUsedDate": day, "password": f"{SECRET} old iban"}]}]}
    if form == "1password":
        def field(title, **value):
            return {"title": title, "id": "x", "value": value, "guarded": False, "multiline": False,
                    "inputTraits": {"keyboard": "default"}}

        def file(name):
            return {"fileName": name, "documentId": "d", "decryptedSize": 5}

        about = {"uuid": "u", "favIndex": 1, "createdAt": 1, "updatedAt": 2, "categoryUuid": "001"}
        return {"accounts": [{"vaults": [{"attrs": {"uuid": "v", "name": "vault one", "desc": "about the vault"}, "items": [
            {**about, "state": "active", "overview": {
                "title": "the login", "subtitle": "user", "pbe": 0.0, "url": "https://main", "tags": ["tag one", "tag two"],
                "urls": [{"label": "", "url": "https://one"}, {"label": "for the boss", "url": "https://two"}]},
             "details": {
                "loginFields": [
                    {"designation": "username", "name": "u", "value": "user", "fieldType": "T"},
                    {"designation": "password", "name": "p", "value": f"{SECRET} login", "fieldType": "P"},
                    {"designation": "", "name": "the third", "value": "third value", "fieldType": "T"}],
                "notesPlain": "note of the login", "sections": [
                    {"title": "Production", "name": "s1", "fields": [
                        field("password", concealed=f"{SECRET} production"), field("host", string="host one"),
                        field("code", totp=f"{SECRET} seed"), field("post", address={"street": "Long 1", "zip": "0815"})]},
                    {"title": "Staging", "name": "s2", "fields": [
                        field("password", concealed=f"{SECRET} staging"), field("mail", email={"email_address": "m@e"}),
                        field("card", creditCardNumber=f"{SECRET} card"), field("the contract", file=file("signed.pdf"))]},
                    {"title": "", "name": "s3", "fields": [field("plain", string="plain value"),
                                                          field("map.png", file=file("map.png"))]}],
                "passwordHistory": [{"value": f"{SECRET} before", "time": 1}, {"value": f"{SECRET} login", "time": 2}]}},
            {**about, "state": "archived", "overview": {"title": "the document"},
             "details": {"documentAttributes": file("scan.pdf")}},
            {**about, "state": "active", "overview": {"title": "one password"}, "details": {
                "password": f"{SECRET} alone", "passwordHistory": [{"value": f"{SECRET} old alone", "time": 1}]}},
        ]}]}]}
    root = group("all of mine")
    work = group("folder one", root, "about the folder")
    unnamed = group(None, work)

    def version(password, name="the login", **more):
        return kp_entry(group("folder two", unnamed), name, password, **{"icon": "1", "expires": True, **more})

    # KeePass keeps the oldest version first.
    return played(groups=[root, work, unnamed], entries=[version(
        f"{SECRET} login", username="user", url="https://one", notes="note of the login", tags=["tag one"],
        otp=f"{SECRET} seed", custom_properties={"field one": f"{SECRET} field", "empty": None},
        attachments=[SimpleNamespace(filename="now.pdf")], history=[
            version(f"{SECRET} long before", "older name", notes=f"{SECRET} old note", otp=f"{SECRET} old seed"),
            version(f"{SECRET} before", username=f"{SECRET} old user", url=f"{SECRET} old url", custom_properties={
                "field one": f"{SECRET} old field"}, attachments=[SimpleNamespace(filename="old.pdf")]),
            version(f"{SECRET} login", username="user")])])


def texts_of(content, silently, at=""):
    """Every text and number in a file, whatever is around it, but what is left out silently."""
    if isinstance(content, SimpleNamespace):
        content = vars(content)
    if isinstance(content, dict):
        for key, inner in content.items():
            if key not in silently and f"{at}.{key}" not in silently:
                yield from texts_of(inner, silently, key)
    elif isinstance(content, list):
        for inner in content:
            yield from texts_of(inner, silently, at)
    elif isinstance(content, (str, int, float)) and content not in ("", False, True):
        yield str(content)


@pytest.mark.parametrize("form", LEFT_OUT_SILENTLY)
def test_every_text_in_a_file_of_another_program_is_in_the_vault_or_named(alone, form):
    """The person deletes the other program and its file after the import. Red before: old passwords, a file attached to
    an entry of 1Password and the titles of its sections, the notes of a folder and the names of collections were gone,
    and the import was called complete."""
    content = everything(form)
    code, said = alone.put(form, content)
    found, open_text = [], []
    for path in held(alone.vault):
        entry = alone.vault.read_entry(entry_at(alone.vault, path))
        found += [path, *entry["tags"]]
        texts = [(field["key"].removeprefix("old "), field["value"]) for field in entry["fields"]]
        assert len(set(texts)) == len(texts)  # what it says today is not called old
        for field in entry["fields"]:
            found += [field["key"], field["value"]]
            open_text += [] if field["sensitive"] else [field["value"]]
    lost = {text for text in texts_of(content, LEFT_OUT_SILENTLY[form].split()) if not any(text in have for have in found)}
    files = {"bitwarden": set(), "1password": {"signed.pdf", "the contract", "map.png", "scan.pdf"},
             "keepass": {"now.pdf", "old.pdf"}}[form]
    assert lost == files and all(name in said.partition("NOT IMPORTED")[2] for name in files) and code == bool(files), said
    assert not [text for text in open_text if SECRET in text]
    assert alone.vault.read_entry(entry_at(alone.vault, {
        "bitwarden": "folder one/folder two/the login", "1password": "vault one/the login",
        "keepass": "all of mine/folder one/folder two/the login"}[form]))["fields"][0]["value"] == "user"


def test_everything_in_a_bitwarden_file_comes_in(alone):
    """Only logins came in, each with its first address: a note, a card, an identity, a key and the second address
    were left out without a word."""
    seed = "JBSWY3DPEHPK3PXP"
    login = {"username": "me", "password": SECRET, "totp": seed, "uris": [{"uri": "https://a"}, {"uri": None},
                                                                          {"uri": "https://b"}, None]}
    code, said = alone.put("bitwarden", {"encrypted": False, "folders": [
        {"id": "1", "name": "Web/Shops"}, {"id": "2", "name": None}], "items": [
        {"type": 1, "folderId": "1", "name": "shop", "notes": "n", "login": login, "fields": [
            {"name": "pin", "value": SECRET, "type": 1}, {"name": "door", "value": "left", "type": 0},
            {"name": None, "value": "no name", "type": 0}, {"name": "empty", "value": None, "type": 0}]},
        {"type": 1, "folderId": "2", "name": "keyed", "login": {"password": SECRET, "fido2Credentials": [{"keyValue": SECRET}]}},
        {"type": 2, "name": "note", "notes": "only text", "secureNote": {"type": 0}, "login": None, "fields": None},
        {"type": 3, "name": "card", "card": {"number": SECRET, "code": None, "brand": "V"}},
        {"type": 5, "name": None, "sshKey": {"privateKey": SECRET}},
    ]})
    assert (code, named(said)) == (1, ([], ["keyed"])) and "Its passkey stays in Bitwarden only" in said
    assert said.startswith("Imported 5 entries.\n")
    assert fields_of(alone.vault, "Web/Shops/shop") == [
        ("username", "me", False, None), ("password", SECRET, True, None), ("url", "https://a", False, None),
        ("url", "https://b", False, None), ("totp_secret", seed, True, "totp"), ("notes", "n", False, None),
        ("pin", SECRET, True, None), ("door", "left", False, None), ("field", "no name", False, None),
        ("empty", "", False, None)]
    assert fields_of(alone.vault, "keyed") == [("password", SECRET, True, None)]
    assert ("notes", "only text", False, None) in fields_of(alone.vault, "note")
    assert fields_of(alone.vault, "card") == [("number", SECRET, True, None), ("brand", "V", True, None)]
    assert fields_of(alone.vault, "Untitled") == [("privateKey", SECRET, True, None)]


def test_everything_in_a_1password_file_comes_in(alone):
    """The form 1Password publishes has nothing around an entry. The importer looked for an "item" there, so a real
    file gave "Imported 0 entries." and code 0. The older form is read as well."""
    def entry(title, details, **more):
        return {"overview": {"title": title, **more.pop("overview", {})}, "details": details, **more}

    code, said = alone.put("1password", {"accounts": [{"vaults": [{"attrs": {"name": "Home/office"}, "items": [
        entry("web", {"loginFields": [
            {"designation": "username", "name": "u", "value": "me", "fieldType": "T"},
            {"designation": "password", "name": "p", "value": SECRET, "fieldType": "P"},
            {"designation": "", "name": "second", "value": SECRET, "fieldType": "P"},
            {"designation": "", "name": "empty", "value": "", "fieldType": "T"}], "notesPlain": "n", "sections": [
            {"title": "", "fields": [
                {"title": "code", "id": "i", "value": {"totp": "JBSWY3DPEHPK3PXP"}},
                {"title": "", "id": "door", "value": {"concealed": SECRET}},
                {"title": "since", "value": {"date": 1}}, {"title": "old", "value": "as text"},
                {"title": "home", "value": {"address": {"street": "Long 1", "city": "Here", "zip": ""}}},
                {"title": "mail", "value": {"email": {"email_address": "m@e", "provider": None}}},
                {"title": "none", "value": {"string": ""}}, {"title": "nothing", "value": None}]}]},
              overview={"urls": [{"url": "https://a", "label": "website"}, {"url": "https://b"}], "tags": ["t"]}, state="active"),
        entry("single", {"password": SECRET}, state="archived"),
        entry("scan", {"documentAttributes": {"fileName": "scan.pdf"}}),
        entry("photo", {}, file={"attrs": {"fileName": "me.jpg"}}),
        {"trashed": False, "item": entry("older", {"loginFields": [{"designation": "password", "value": SECRET}]})},
        entry("thrown away", {"password": SECRET}, trashed=True)]}]}]})
    assert (code, named(said)) == (1, ([], ["Home/office/photo", "Home/office/scan"])), said
    assert said.startswith("Imported 5 entries.\n") and "Its file scan.pdf stays in 1Password only" in said
    [vault] = [n["id"] for n in alone.vault.list_nodes() if n["name"] == "Home/office"]  # one folder, not two
    found = {e["name"]: alone.vault.read_entry(e["id"]) for e in alone.vault.list_entries(vault)}
    assert set(found) == {"web", "single", "scan", "photo", "older"} and found["web"]["tags"] == ["t"]
    assert [(f["key"], f["value"], f["sensitive"], f.get("field_type")) for f in found["web"]["fields"]] == [
        ("username", "me", False, None), ("password", SECRET, True, None), ("second", SECRET, True, None),
        ("code", "JBSWY3DPEHPK3PXP", True, "totp"), ("door", SECRET, True, None), ("since", "1", False, None),
        ("old", "as text", False, None), ("home street", "Long 1", False, None), ("home city", "Here", False, None),
        ("mail", "m@e", False, None), ("url", "https://a", False, None), ("url", "https://b", False, None),
        ("notes", "n", False, None)]
    assert [(f["value"], f["sensitive"]) for name in ("single", "older") for f in found[name]["fields"]] == [
        (SECRET, True)] * 2
    nameless = {"accounts": [{"vaults": [{"attrs": {"name": None}, "items": [entry("on top", {
        "sections": [{"fields": [{"title": "", "value": {"file": {}}}]}]})]}]}]}
    code, said = alone.put("1password", nameless)
    assert (code, named(said)) == (1, ([], ["on top"])) and "Its file without a name (field) stays" in said
    empty = {"accounts": [{"vaults": [{"attrs": None, "items": None}]}, {"vaults": None}]}
    assert alone.put("1password", empty) == (0, "Imported 0 entries.\n")


def test_everything_in_a_keepass_file_comes_in(alone):
    """Left out without a word were: an entry without a name or without fields, a group called Root inside another,
    the files of an entry. A slash in a group's name made two folders, and one bad seed stopped the import."""
    top = group("Root")
    alone_group, inner, slash = group("Work", top), None, group("in/out", top)
    inner = group("root", alone_group)
    code, said = alone.put("keepass", [
        kp_entry(inner, "deep", SECRET, tags=["t"]), kp_entry(slash, None, SECRET), kp_entry(top, "name only"),
        kp_entry(top, "scan", attachments=[SimpleNamespace(filename="a.pdf"), SimpleNamespace(filename="b.pdf")]),
        kp_entry(top, "seed", custom_properties={"TimeOtp-Secret-Hex": "no hex", "Pin": SECRET}),
        kp_entry(top, "good", custom_properties={"TimeOtp-Secret-Hex": "48656c6c6f", "Pin": SECRET})])
    assert (code, named(said)) == (1, ([], ["scan"])) and "Its files (a.pdf, b.pdf) stay in KeePass only" in said
    assert said.startswith("Imported 6 entries.\n")
    assert held(alone.vault).keys() == {"Work/root/deep", "in/out/Untitled", "name only", "scan", "seed", "good"}
    assert {n["name"] for n in alone.vault.list_nodes()} == {"Work", "in/out"}
    assert alone.vault.read_entry(entry_at(alone.vault, "Work/root/deep"))["tags"] == ["t"]
    assert fields_of(alone.vault, "seed") == [("TimeOtp-Secret-Hex", "no hex", True, None), ("Pin", SECRET, True, None)]
    [seed, pin] = fields_of(alone.vault, "good")
    assert seed[0] == "totp_secret" and "secret=JBSWY3DP" in seed[1] and pin == ("Pin", SECRET, True, None)


def test_a_real_keepass_file(alone, tmp_path, monkeypatch):
    """Written by the library that reads it (CI installs it, "--extra import")."""
    for name in ("pykeepass", "pykeepass.exceptions"):
        monkeypatch.delitem(sys.modules, name)
    pykeepass = pytest.importorskip("pykeepass")
    book = pykeepass.create_database(str(tmp_path / "x.kdbx"), password=PASSWORD)
    inner = book.add_group(book.add_group(book.root_group, "Work", notes="about it"), "Mail")
    web = book.add_entry(inner, "web", "me", f"{SECRET} 0", url="https://a", notes="n", tags=["t"])
    web.save_history()
    web.password = f"{SECRET} 1"
    web.save_history()  # KeePass keeps this one too, and nothing in it is old
    scan = book.add_entry(book.root_group, "scan", "", "")
    scan.save_history()
    scan.history[0].add_attachment(book.add_binary(b"y"), "old.pdf")
    scan.add_attachment(book.add_binary(b"x"), "a.pdf")
    thrown = book.add_group(book.root_group, "thrown away", notes="gone")
    book.trash_group(thrown)
    book.save()
    code, said = sezam(alone.dir, monkeypatch, "import", tmp_path / "x.kdbx", "--format", "keepass")
    assert (code, named(said)) == (1, ([], ["scan"])) and "Its files (a.pdf, old.pdf) stay" in said, said
    assert held(alone.vault) == {"scan": [{}], "Work/Notes of this folder": [{"notes": "about it"}], "Work/Mail/web": [
        {"username": "me", "password": f"{SECRET} 1", "url": "https://a", "notes": "n", "old password": f"{SECRET} 0"}]}


@pytest.mark.parametrize("version", ["today", "before"])
def test_a_keepass_field_with_a_double_quote_in_its_name_comes_in(alone, tmp_path, monkeypatch, version):
    """The whole file was refused ("Invalid predicate"). KeePass keeps an entry as it was before each change, so to
    rename the field did not help."""
    for name in ("pykeepass", "pykeepass.exceptions"):
        monkeypatch.delitem(sys.modules, name)
    pykeepass = pytest.importorskip("pykeepass")
    book = pykeepass.create_database(str(tmp_path / "x.kdbx"), password=PASSWORD)
    mail = book.add_entry(book.root_group, "mail", "me", SECRET)
    mail.set_custom_property("door", "left")
    mail.save_history()
    for field in (mail if version == "today" else mail.history[0])._element.findall("String"):
        if field.findtext("Key") == "door":
            field.find("Key").text = 'the "old" door'
    book.save()
    code, said = sezam(alone.dir, monkeypatch, "import", tmp_path / "x.kdbx", "--format", "keepass")
    quoted = "the ”old” door"
    now, before = (quoted, "door") if version == "today" else ("door", quoted)
    assert (code, held(alone.vault)) == (0, {"mail": [{
        "username": "me", "password": SECRET, now: "left", f"old {before}": "left"}]}), said


def test_everything_in_a_csv_file_comes_in(alone):
    """A note longer than the csv module's own limit stopped the import, a line without a name or a key was left out
    without a word, and the blanks around a name of a file Sezam wrote itself were cut off."""
    assert alone.put("csv", HEAD + ",,,,,\nWork,,,,,\n") == (0, "Imported 0 entries.\n")
    long = "x\r\n" * 70_000  # a line break as Windows writes it stays one
    assert alone.put("csv", HEAD + f' Work , mail , password ,{SECRET},yes,\n,,,,,\nWork,mail,note,"{long}",no,\n'
                     f",,pin,{SECRET},1,\nWork,name only,,,,\nWork,mail,,no key,,\nWork,mail,note,again,,\n") == (
        0, "Imported 5 entries.\n")
    assert held(alone.vault) == {
        " Work /mail": [{"password": SECRET}], "Work/mail": [{"note": long, "field": "no key"}, {"note": "again"}],
        "Untitled": [{"pin": SECRET}], "Work/name only": [{}]}
    assert fields_of(alone.vault, " Work /mail") == [("password", SECRET, True, None)]
    assert alone.put("csv", "\ufeffname,field_key,field_value,entry\n mail , key ,1,7\n mail , key ,2,8\n")[0] == 0
    assert held(alone.vault)[" mail "] == [{" key ": "1"}, {" key ": "2"}]


def test_everything_in_a_plain_text_file_comes_in(alone):
    """The command read names with their fields below, the window a line for each entry, and each left out what the
    other reads. Now both read both."""
    code, said = alone.put("plaintext", f"""\ufeff# my list: 2026
mail:me:{SECRET}:with:colons
  shop : you
door::{SECRET}
# old: no entry
wifi

# at home
SSH server:
host: 10.0.0.1
Password: {SECRET}
behind the door
  \t
  Door: back
pin: {SECRET}
""")
    assert (code, said) == (0, "Imported 6 entries.\n")
    assert held(alone.vault) == {
        "mail": [{"username": "me", "password": f"{SECRET}:with:colons"}], "shop": [{"username": "you"}], "wifi": [{}],
        "door": [{"password": SECRET}],
        "SSH server": [{"host": "10.0.0.1", "Password": SECRET, "notes": "behind the door"}],
        "Door: back": [{"pin": SECRET}]}
    assert fields_of(alone.vault, "mail")[1][2] and fields_of(alone.vault, "SSH server") == [
        ("notes", "# at home", False, None), ("host", "10.0.0.1", False, None), ("Password", SECRET, True, None),
        ("notes", "behind the door", False, None)]


# ---- the window ----


@pytest.fixture
def wizard(alone, tmp_path, monkeypatch):
    """The window's import: ``go(form, content, conflict)`` clicks through it and gives what it shows at the end."""
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QMessageBox

    from sezam.gui.import_wizard import ImportWizardDialog

    app = QApplication.instance() or QApplication([])
    told = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: told.append(args[2]))

    def go(form, path, conflict="skip"):
        window = ImportWizardDialog(vault=alone.vault)
        window._format_combo.setCurrentIndex(window._format_combo.findData(form))
        window._file_path = str(path)
        window._keepass_pw_input.setText(PASSWORD)
        window._conflict_combo.setCurrentIndex(window._conflict_combo.findData(conflict))
        window._go_next()
        if window._stack.currentIndex() == 0:
            return window, told.pop()
        rows = [[window._preview_table.item(r, c).text() for c in range(4)] for r in range(window._preview_table.rowCount())]
        window._go_next()
        window.show()
        window.reject()
        assert window.isVisible()  # not while it runs: what it leaves out would never be seen
        end = time.monotonic() + 30
        while window._worker is not None:
            assert time.monotonic() < end, "the window waits for ever"
            app.processEvents()
        window.told = window._progress_status.toPlainText()
        window.titles = {window._title_label.text(), window._progress_title.text()}
        window.reject()
        assert not window.isVisible()
        return window, rows

    return go


def test_the_window_says_what_did_not_go_in_and_calls_only_a_whole_import_complete(alone, wizard, tmp_path):
    x = tmp_path / "x.csv"
    x.write_text(HEAD + GOOD + f"Work,<b>shop,password,{SECRET},1,\n")
    window, rows = wizard("csv", x)
    assert rows == [["Work", "mail", "password", "Tier 0"], ["Work", "<b>shop", "password", "Tier 1"]]
    assert (window.titles, window.told) == ({"Import Complete"}, "Imported 2 entries.")
    assert alone.vault.read_entry(entry_at(alone.vault, "Work/<b>shop"))["tier"] == 1  # as the window offered

    x.write_text(HEAD + "Work,mail,password,other,1,\nWork,new,password,1,1,\n")
    window, _ = wizard("csv", x)
    assert window.titles == {"Not Everything Was Imported"}
    assert window.told.startswith("Imported 1 entries.\nNOT IMPORTED: 1. ") and "\n  Work/mail\n" in window.told
    window, _ = wizard("csv", x, "duplicate")
    assert (window.titles, len(held(alone.vault)["Work/mail"])) == ({"Import Complete"}, 2)

    x.write_text(HEAD + "Work,mail,password,other,1,9\n")
    assert "Line 2: invalid tier" in wizard("csv", x)[1]
    x.write_text(HEAD)
    assert wizard("csv", x)[1] == "No entries found in the selected file."


def test_the_window_reads_every_format_and_says_when_an_import_stopped(alone, wizard, tmp_path, monkeypatch):
    for form, write in FILES.items():
        if write not in (csv_file, bitwarden_file):
            write(tmp_path / form, {f"{form}/mail": [{"password": SECRET}]})
    (tmp_path / "bitwarden").write_text(json.dumps({"items": [{"name": "mail", "login": {"password": SECRET}}]}))
    (tmp_path / "plaintext").write_text(f"list:me:{SECRET}")
    for form, name in (("keepass", "keepass/mail"), ("1password", "1password/mail"), ("bitwarden", "mail"),
                       ("plaintext", "list")):
        assert wizard(form, tmp_path / form)[0].titles == {"Import Complete"} and name in held(alone.vault), form

    def full(*_args, **_more):
        raise OSError("No space left on device")

    monkeypatch.setattr(Vault, "create_entry", full)
    (tmp_path / "x").write_text("new:me:1")
    window, _ = wizard("plaintext", tmp_path / "x")
    assert window.titles == {"Not Everything Was Imported"} and "No space left on device" in window.told


def test_the_main_window_shows_what_came_in_also_when_the_import_stopped(alone, wizard, monkeypatch):
    """The tree was read again, and "Import complete" stood below it, only after a window closed with OK. The import's
    window has no OK, so what came in was not seen until the next start."""
    from sezam.gui import main_window

    window = main_window.MainWindow(alone.dir)
    window._vault, work = alone.vault, alone.vault.create_node("Work")
    monkeypatch.setattr(window, "_run_dialog", lambda _dialog: alone.vault.create_entry(work, "came", _typed("1")) and False)
    window._show_import_wizard()
    assert window._statusbar_label.text() == "  1 entries"
    assert [window._tree.topLevelItem(n).text(0).strip() for n in range(window._tree.topLevelItemCount())] == ["Work"]
    monkeypatch.setattr(window, "_run_dialog", lambda _dialog: setattr(window, "_vault", None))  # locked meanwhile
    window._show_import_wizard()


# ---- a team: who may change what, and a device that cannot tell ----


@pytest.mark.parametrize("conflict", ["skip", "overwrite", "duplicate"])
def test_a_colleagues_entry_he_may_not_change_stays_and_his_copy_is_his_own(team, tmp_path, monkeypatch, conflict):  # noqa: F811
    """Bob writes in Ops, but what the admin made there only the admin changes. The admin gave it another text since
    Bob saved it. Bob gets the old text without touching the new one and without a second entry for everybody."""
    t = team
    item = t.admin.create_entry(t.ops, "theirs", _typed(f"{SECRET} old"))
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    cli._export_csv(t.bob, str(tmp_path / "x.csv"))
    t.admin.update_entry(item, fields=_typed(f"{SECRET} new"))
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    [ops] = [n["name"] for n in t.bob.list_nodes()]
    code, said = sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv",
                       "--on-conflict", conflict)
    old, new = [{"password": f"{SECRET} old"}], [{"password": f"{SECRET} new"}]
    assert in_order(held(t.bob)) == {f"{ops}/x": [{"password": "v1"}]} | {
        "skip": {f"{ops}/theirs": new}, "duplicate": {f"{ops}/theirs": new + old},
        "overwrite": {f"{ops}/theirs": new, f"{OWN}{ops}/theirs": old}}[conflict]
    assert named(said) == {"skip": ([], [f"{ops}/theirs"]), "duplicate": ([], []),
                           "overwrite": ([f"{OWN}{ops}/theirs"], [])}[conflict]
    assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()


def test_a_colleagues_entry_with_the_same_text_needs_no_change(team, tmp_path, monkeypatch):  # noqa: F811
    """The file closes it to an AI agent and the vault does not: only its maker decides that. Nothing is lost."""
    t = team
    t.admin.create_entry(t.ops, "theirs", _typed("same"), tier=1)
    assert t.client.push()["conflicts"] == []
    t.bobs.pull()
    [ops] = [n["name"] for n in t.bob.list_nodes()]
    (tmp_path / "x.csv").write_text(HEAD + f"{ops},theirs,password,same,1,0\n")
    before = held(t.bob)
    assert sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv", "--on-conflict",
                 "overwrite") == (0, "Imported 0 entries.\nIn the vault already, with the same text: 1.\n")
    assert held(t.bob) == before


@pytest.mark.parametrize("state, why", [
    ("DELETE FROM team_log", "is not downloaded yet; pull it first"),
    ("UPDATE team_log SET sig = 'AAAA'", "team log"),
])
def test_while_the_device_cannot_tell_who_may_write_his_own_folders_take_what_they_can(
        team, tmp_path, monkeypatch, state, why):  # noqa: F811
    """The list of the team is not here, or it is damaged. Then nothing goes into a folder outside his own ones, and
    each entry of one is named with the way out. His own folders wait for nothing."""
    t = team
    t.bob.create_entry(t.bob.create_node("Office"), "stays", _typed("1"))
    t.bob.create_personal_folder("His")
    before = held(t.bob)
    (tmp_path / "x.csv").write_text(HEAD + "Office,new,password,1,1,\nOffice,card,pin,2,1,2\nHis,bank,password,3,1,2\n"
                                    "Office,stays,password,1,1,2\n")
    with oplock.exclusive(t.bob.db.path):
        t.bob.db.execute(state)
    code, said = sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv")
    assert (code, named(said)) == (1, ([], ["Office/card", "Office/new"])) and why in said, said
    assert said.startswith("Imported 1 entries.\nIn the vault already, with the same text: 1.\n")
    code, said = sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x.csv", "--format", "csv",
                       "--on-conflict", "overwrite")
    assert code == 1 and "Office/new" in named(said)[1], said
    assert held(t.bob)["His/bank"] == [{"password": "3"}] and before["Office/stays"] == [{"password": "1"}]


def test_a_folder_called_personal_that_is_not_his_alone_takes_nothing_for_him(team, tmp_path, monkeypatch):  # noqa: F811
    """What an import puts into his own folder has to be his alone and has to reach his other devices."""
    office = team.bob.create_node("Personal")
    (tmp_path / "x").write_text(HEAD + ",card,pin,1,1,2\n")
    assert sezam(tmp_path / "bob", monkeypatch, "import", tmp_path / "x", "--format", "csv")[0] == 0
    assert team.bob.list_entries(office) == [] and held(team.bob)["Personal/card"] == [{"pin": "1"}]


def test_before_somebody_confirmed_who_founded_the_team_his_own_folders_take_what_they_can(team, tmp_path):  # noqa: F811
    bob = team.bob
    bob.create_node("Office"), bob.create_personal_folder("His")
    bob.db.execute("DELETE FROM vault_meta WHERE key = ?", (CONFIRMED_GENESIS_META,))
    bob.keypair.confirmed_genesis = None
    (tmp_path / "x.csv").write_text(HEAD + "Office,new,password,1,1,\nHis,bank,password,3,1,\n")
    report = import_items(bob, read_items("csv", tmp_path / "x.csv"))
    [(why, names)] = report.left_out.items()
    assert (report.imported, names) == (1, ["Office/new"]) and "compare their fingerprint" in why
