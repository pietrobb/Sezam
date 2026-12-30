"""R13 edit-vs-move (plan D4 (1), an honest server): a member's sent edit is
never replaced silently when another device moves its folder.

Alice (writes in Fin) sends "new" of y in Fin/Hers. A device of the admin that
has not pulled it moves Hers into Ops. The pull refuses her copy, sealed with
Fin's key, in Ops; every device of the admin that still holds the older y sent
that one above hers (the queued seal of a move is a write), and hers was on no
device any more. Red on d6bd6d5: "old" (or the admin's unsent "mine") is read
everywhere and no history holds "new".

One rule (vault/misplaced.py take_newer_contents, web buildWebRekeyBatch): the
newer contents go along; over a queued change that is not shown to be only a
new seal they go into the item's history (review 1 B1).
"""

from __future__ import annotations

import base64
import json
import os

import pytest

from sezam import cli
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from sezam.vault import misplaced, oplock, pending_states, revocation, trash
from sezam.vault.sealed import open_sealed
from tests.phone_device import flutter
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_r2_launder import _new_desktop, _page, _team
from tests.test_r13_r2_launder_phone import _phone
from tests.test_r13_r2_launder_review1 import _pw, _sealed, _serve
from tests.test_r13_r2_launder_review2 import _header
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)

NAME = json.dumps({"name": "n"}).encode()


class _Case:
    """Alice's Hers in Fin, with folder S and item y ("old", as the laptop
    holds it), and the admin's second desktop, which never saw y."""

    def __init__(self, url, db, tmp_path, writer="alice"):
        self.url, self.db, self.tmp_path = url, db, tmp_path
        self.t = t = _team(url, tmp_path)
        self.lap, self.alice = t["laptop"], t["alice"]
        self.client, self.members = _client(self.lap, url), _client(self.alice, url)
        self.hers = self.alice.create_node("Hers", parent_id=t["fin"])
        self.s = self.alice.create_node("S", parent_id=self.hers)
        self.members.push()
        self.second, self.second_client = _new_desktop(url, tmp_path, "second")
        self.y = self.alice.create_entry(self.hers, "y", _pw("first" if writer == "admin" else "old"))
        self.members.push()
        self.client.pull()
        if writer == "admin":  # who wrote the copy held decides nothing
            self.lap.update_entry(self.y, fields=_pw("old"))
            self.client.push()
            self.members.pull()

    def alice_edits(self, value="new"):
        self.alice.update_entry(self.y, fields=_pw(value))
        self.alice.rename_node(self.s, "Hers too")
        assert self.y in {done["id"] for done in self.members.push()["accepted"]}

    def moves(self, device):
        """``device`` moves Hers into Ops, not knowing Alice's edit."""
        vault, client = (self.lap, self.client) if device == "laptop" else (self.second, self.second_client)
        vault.move_node(self.hers, self.t["ops"])
        client._push()

    def syncs(self, times=2):
        for _ in range(times):
            self.client.pull()
            assert self.client.push()["conflicts"] == []
        assert not self.lap.db.fetchall(
            "SELECT 1 FROM outbox WHERE kind = 'write' UNION ALL SELECT 1 FROM sync_conflicts")

    def puts_y_where_it_is(self):
        """Package 3.2 B2: the user typed y for the readers of Fin, and another
        device took its folder into Ops. No program gives it to them by itself:
        it stays here, unsent and named, until the user moves it to where it is."""
        self.client.pull()
        before = _server_object(self.db, self.y)
        assert self.client.push()["reseal_waits"] == {self.y: misplaced.SEALED_FOR_OTHERS}
        assert _server_object(self.db, self.y) == before
        self.lap.move_entry(self.y, self.lap.db.fetchone("SELECT node_id FROM entries WHERE id = ?", (self.y,))[0])

    def removes(self, member):
        """The removal lands (D5 item 3): Fin has a new key."""
        old = _key_of(self.lap, self.t["fin"])
        revocation.revoke_member(self.lap, self.client, self.t[f"{member}_id"])
        assert _key_of(_new_desktop(self.url, self.tmp_path, f"after_{member}")[0], self.t["fin"]) != old

    def read(self, name="next"):
        """y on the laptop and on a new device of the admin."""
        new = _new_desktop(self.url, self.tmp_path, name)[0]
        return [_reads(vault, self.url, self.y) for vault in (self.lap, new)]

    def history(self):
        kept = [one["id"] for one in trash.list_history(self.lap, self.y)]
        assert not any(trash.read_history_name(self.lap, self.y, one) for one in kept)  # that is for two deletes
        return [trash.read_history(self.lap, self.y, one)[0]["value"] for one in kept]


@pytest.fixture
def case(server, tmp_path):  # noqa: F811
    return lambda **how: _Case(*server, tmp_path, **how)


@pytest.mark.parametrize("then", ["push", "carol", "alice"])
@pytest.mark.parametrize("writer, edits", [("alice", ["new"]), ("admin", ["newer", "new"])])
def test_the_device_that_moves_the_folder_sends_the_edit_along(case, writer, edits, then):
    """It holds "old", its push reports the conflict once; the next push, or
    removal (of Alice too), sealed "old" for Ops above the edit. The name of
    folder S goes the same way."""
    c = case(writer=writer)
    for value in edits:  # the last at, or above, the version the move is sealed at
        c.alice_edits(value)
    c.moves("laptop")
    c.client.pull()
    row = c.lap.db.fetchone("SELECT version, base_version, base_parent FROM entries WHERE id = ?", (c.y,))
    assert row["version"] > row["base_version"] == _server_object(c.db, c.y)["version"]
    assert row["base_parent"] == c.hers  # where the server has the copy it is built on
    if then != "push":
        c.removes(then)
    c.syncs()
    assert c.read() == ["new", "new"]
    assert _reads(c.t["bob"], c.url, c.y) == "new"  # Ops reads what the admin moved there
    assert c.lap.read_node(c.s)["name"] == "Hers too"


@pytest.mark.parametrize("then", ["push", "carol", "alice"])
@pytest.mark.parametrize("bob_in_fin", [False, True])
def test_a_device_that_follows_the_move_sends_the_edit_along(case, bob_in_fin, then):
    """The laptop holds y as the admin last wrote it, so it takes y home (or,
    with no new reader in Ops, along) by itself."""
    c = case(writer="admin")
    if bob_in_fin:
        _share_with_logged_member(c.url, c.lap, c.t["bob_id"], c.t["fin"], "read")
    c.alice_edits()
    c.moves("second")
    c.client.pull()
    if then != "push":
        c.removes(then)
    c.syncs()
    assert c.read() == ["new", "new"]


@pytest.mark.parametrize("then", ["push", "carol"])
@pytest.mark.parametrize("device", ["laptop", "second"])
def test_the_users_own_unsent_edit_goes_and_hers_is_in_the_history(case, device, then):
    c = case()
    c.alice_edits()
    c.lap.update_entry(c.y, fields=_pw("mine"))
    c.moves(device)
    if then != "push":
        c.removes(then)
    if device == "second":
        c.puts_y_where_it_is()
    c.syncs()
    assert c.read() == ["mine", "mine"]
    assert sorted(c.history()) == (["mine"] if device == "second" else []) + ["new", "old"]  # a move keeps one too


@pytest.mark.parametrize("device", ["laptop", "second"])
def test_an_unsent_delete_takes_her_edit_into_the_trash(case, monkeypatch, device):
    c = case()
    sent = _sent_by(c.client, monkeypatch)
    c.alice_edits()
    for delete, item in ((c.lap.delete_entry, c.y), (c.lap.delete_node, c.s)):
        delete(item)
    c.moves(device)
    c.syncs()
    row = c.lap.db.fetchone("SELECT * FROM entries WHERE id = ?", (c.y,))
    assert _server_object(c.db, c.y)["is_deleted"] and row["is_deleted"]
    key = c.lap.dek_mgr.unlock_dek(misplaced.header_key(row["encrypted_data"]))  # below the delete, as any client's
    assert open_sealed(row["encrypted_data"], key, c.y, row["version"] - 1, BlobKind.ENTRY_DATA, deleted=False)
    [delete] = [obj for obj in sent if obj["id"] == c.y and obj.get("is_deleted")][-1:]
    assert '"new"' in " ".join(_opened([delete], _keys(c, "laptop", "fin", "ops")))  # the others' trash has hers too
    trash.restore_node(c.lap, c.s)
    trash.restore_entry(c.lap, c.y)
    assert c.lap.read_node(c.s)["name"] == "Hers too"
    c.lap.move_entry(c.y, c.t["fin"])  # whose readers they are sealed for
    c.lap.move_node(c.s, c.t["fin"])
    c.syncs()
    assert c.read() == ["new", "new"]


def _keys(c, member, *folders):
    """The keys of ``folders`` that ``member`` holds now, and keeps when removed (D3)."""
    vault = c.t[member]
    _client(vault, c.url).pull()
    return {key: bytes(vault.dek_mgr.unlock_dek(key)) for key in (_key_of(vault, c.t[folder]) for folder in folders)}


def _sent_by(client, monkeypatch):
    """Every object ``client`` sends from now on."""
    real, sent = client._request, []

    def spy(method, path, *args, **kwargs):
        if (method, path) == ("POST", "/api/sync"):
            sent.extend(args[0]["objects"])
        return real(method, path, *args, **kwargs)

    monkeypatch.setattr(client, "_request", spy)
    return sent


def _opened(sent, keys):
    """What nobody removed may read, of what ``keys`` open in ``sent``."""
    texts = []
    for obj in sent:
        if obj["object_type"] in ("node", "entry"):
            row = misplaced.row_of(obj, "")
            for column, kind in (("encrypted_meta", BlobKind.ENTRY_META if "encrypted_data" in row else BlobKind.NODE_META),
                                 ("encrypted_data", BlobKind.ENTRY_DATA)):
                key = misplaced.header_key(row[column]) if column in row else None
                if key in keys:
                    texts.append(open_sealed(row[column], keys[key], obj["id"], obj["version"], kind,
                                             deleted=bool(obj.get("is_deleted")))[0].decode())
    return [text for text in texts if any(word in text for word in ('"new"', '"mine"', "Hers too"))]


def _second_removes(c, *members):
    c.second_client.pull()
    for member in members:
        revocation.revoke_member(c.second, c.second_client, c.t[f"{member}_id"])


@pytest.mark.parametrize("what, then", [
    ("entry", "push"), ("entry", "alice"), ("folder", "push"), ("folder", "alice"), ("entry", "fin_deleted"),
    ("own_edit", "push"), ("own_edit", "settled")])
def test_an_unsent_delete_gives_the_removed_member_nothing_new(case, monkeypatch, what, then):
    """Review 2 B1. The laptop deletes y (or folder S) offline; the second
    desktop removes Carol, Alice edits y under Fin's new key, and Hers goes
    into Ops. The delete kept the key Carol holds, as Ops has none for it, and
    took "new" (or the user's own "mine", review 2 N1) along under that one."""
    c = case()
    keys, sent = _keys(c, "carol", "fin", "ops"), _sent_by(c.client, monkeypatch)
    if what == "own_edit":
        c.lap.update_entry(c.y, fields=_pw("mine"))
    c.lap.delete_node(c.s) if what == "folder" else c.lap.delete_entry(c.y)
    _second_removes(c, "carol")
    if then != "settled":
        c.members.pull()
        c.alice_edits()
    c.moves("second")
    if then == "fin_deleted":
        c.second.delete_node(c.t["fin"])
        c.second_client._push()  # as in moves: the pull after it would take Alice's edit along, a question here
    c.client.pull()
    if then == "alice":
        c.removes("alice")
    if then == "settled":  # ended with FolderKeyNotHeld
        assert [one["id"] for one in c.client.push()["conflicts"]] == [c.y]
        c.client.resolve_conflict(c.y, "local")
    c.syncs()
    assert _server_object(c.db, c.s if what == "folder" else c.y)["is_deleted"]
    assert _opened(sent, keys) == []
    # And nobody, on whatever key: a delete carries the text the server had (package 3.2).
    assert not [text for text in _opened(sent, _keys(c, "laptop", "fin", "ops")) if '"mine"' in text]


def test_a_members_unsent_delete_gives_the_removed_member_nothing_new(case, monkeypatch):
    """The same on Alice's own second desktop, which the log gives no key of
    Ops. The server refuses the delete there, but it has seen it."""
    c = case()
    twin = _vault(c.tmp_path / "twin", "alice")
    cli._server_connect_flow(c.url, twin, PASSWORD)
    client = _client(twin, c.url)
    client.pull()
    keys, sent = _keys(c, "carol", "fin", "ops"), _sent_by(client, monkeypatch)
    twin.delete_entry(c.y)
    _second_removes(c, "carol")
    c.members.pull()
    c.alice_edits()
    c.moves("second")
    for _ in range(2):
        client.pull()
        assert c.y in [one["id"] for one in client.push()["conflicts"]]
    assert _opened(sent, keys) == []
    assert _reads(c.lap, c.url, c.y) == "new"


@pytest.mark.parametrize("device", ["laptop", "laptop, the newest key withheld", "alices"])
def test_a_delete_a_waiting_rekey_names_goes_under_the_newest_key_held(case, monkeypatch, device):
    """What a waiting re-key names goes out as it lies here (until package 3.3),
    so a pull seals it again: under Ops's key it cannot, and Carol holds the one it is on."""
    c = case()
    vault, client = c.lap, c.client
    if device == "alices":
        vault = _vault(c.tmp_path / "twin", "alice")
        cli._server_connect_flow(c.url, vault, PASSWORD)
        client = _client(vault, c.url)
        client.pull()
    vault.delete_entry(c.y)
    with oplock.exclusive(vault.db.path):
        pending_states.set_rekey_batch(vault.db, {"object_ids": [c.y]})
    keys = [_key_of(c.second, c.t["fin"])]
    for member in ("carol", "alice")[:1 if device == "alices" else 2]:
        _second_removes(c, member)
        keys.append(_key_of(c.second, c.t["fin"]))
    c.moves("second")
    if "withheld" in device:
        real = vault.dek_mgr.unlock_dek

        def unlock(key):
            if key == keys[-1]:
                raise KeyError(key)
            return real(key)

        monkeypatch.setattr(vault.dek_mgr, "unlock_dek", unlock)
    client.pull()
    held = vault.db.fetchone("SELECT encrypted_data FROM entries WHERE id = ?", (c.y,))["encrypted_data"]
    assert misplaced.header_key(held) == keys[-2 if "withheld" in device else -1]


@pytest.mark.parametrize("withheld", [False, True])
def test_an_unsent_delete_goes_under_the_newest_key_held(case, monkeypatch, withheld):
    """Two removals: Alice holds the key the first one made. The newest one
    withheld by the server: the newest the laptop opens is still not Carol's.

    Package 3.2 B2: the delete is not sealed again for that. It carries the copy
    the server has, whatever its key, and the row here keeps what was typed.
    That y is for the readers of Ops now is a question first."""
    c = case()
    c.lap.update_entry(c.y, fields=_pw("mine"))
    c.lap.delete_entry(c.y)
    keys, sent = _keys(c, "carol", "fin", "ops"), _sent_by(c.client, monkeypatch)
    _second_removes(c, "carol")
    if not withheld:
        keys = {**keys, **_keys(c, "alice", "fin")}
    _second_removes(c, "alice")
    newest = _key_of(c.second, c.t["fin"])
    c.moves("second")
    if withheld:
        real = c.lap.dek_mgr.unlock_dek

        def unlock(key):
            if key == newest:
                raise KeyError(key)
            return real(key)

        monkeypatch.setattr(c.lap.dek_mgr, "unlock_dek", unlock)
    c.client.pull()
    there = _server_object(c.db, c.y)
    assert [one["id"] for one in c.client.push()["conflicts"]] == [c.y]
    assert c.y not in [obj["id"] for obj in sent]
    c.client.resolve_conflict(c.y, "local")
    c.client.push()
    assert [obj["payload"] for obj in sent if obj["id"] == c.y] == [base64.b64encode(bytes(there["payload"])).decode()]
    assert _opened(sent, keys) == []
    trash.restore_entry(c.lap, c.y)
    assert c.lap.get_field_value(c.y, "password") == "mine"


def test_a_conflict_kept_before_is_no_licence_for_the_next_edit(case):
    """The user kept "mine" over Alice's first edit; her second one came with
    the move. What the user chose then says nothing about that one."""
    c = case()
    c.lap.update_entry(c.y, fields=_pw("mine"))
    c.alice_edits("first")
    c.client.pull()
    c.client.resolve_conflict(c.y, "local")
    for value in ("mine, too", "mine, again", "mine"):
        c.lap.update_entry(c.y, fields=_pw(value))
    c.alice_edits("second")
    c.moves("laptop")
    sent = c.lap.db.fetchone("SELECT version FROM entries WHERE id = ?", (c.y,))["version"]
    c.client.pull()  # nothing else goes under a version the server was sent
    assert c.lap.db.fetchone("SELECT version FROM entries WHERE id = ?", (c.y,))["version"] > sent
    c.syncs()
    assert c.read() == ["mine", "mine"]
    assert "second" in c.history()


@pytest.mark.parametrize("what", ["rename", "edit_then_delete"])
def test_what_else_is_a_change_of_the_users_own(case, what):
    c = case()
    c.alice_edits()
    if what == "rename":
        c.lap.update_entry(c.y, name="my name")
    else:
        c.lap.update_entry(c.y, fields=_pw("mine"))
        c.lap.delete_entry(c.y)
    c.moves("second")
    if what == "rename":
        c.puts_y_where_it_is()
    c.syncs()
    if what == "rename":
        assert c.lap.read_entry(c.y)["name"] == "my name"
    else:
        trash.restore_entry(c.lap, c.y)
        assert c.lap.get_field_value(c.y, "password") == "mine"
    assert "new" in c.history()


def _push_loses_its_answer(c, monkeypatch):
    real = c.client._request

    def lost(method, path, *args, **kwargs):
        answer = real(method, path, *args, **kwargs)
        if (method, path) == ("POST", "/api/sync"):
            raise OSError("the answer is lost")
        return answer

    with monkeypatch.context() as patch:
        patch.setattr(c.client, "_request", lost)
        with pytest.raises(OSError):
            c.client.push()


@pytest.mark.parametrize("mover", ["laptop", "second"])
def test_an_item_whose_first_answer_was_lost(case, monkeypatch, mover):
    """The laptop made z in Hers; the server took it and the answer was lost.
    Another desktop of the admin edited z since: the laptop knows no copy its
    queued z builds on, and holds it under Ops's key when it moves Hers itself."""
    c = case()
    c.y = c.lap.create_entry(c.hers, "z", _pw("mine"))
    _push_loses_its_answer(c, monkeypatch)
    third, third_client = _new_desktop(c.url, c.tmp_path, "third")
    third.update_entry(c.y, fields=_pw("new"))
    assert c.y in {done["id"] for done in third_client.push()["accepted"]}
    c.moves(mover)
    if mover == "second":
        c.puts_y_where_it_is()
    c.syncs()
    assert c.read() == ["mine", "mine"]
    assert sorted(c.history()) == (["mine"] if mover == "second" else []) + ["new"]  # a move keeps one too


@pytest.mark.parametrize("mover", ["laptop", "second"])
@pytest.mark.parametrize("own", [False, True])
def test_an_item_taken_into_hers_whose_answer_was_lost(case, monkeypatch, own, mover):
    """Review 1 B1. Alice writes in Fin and Ops. The laptop takes her item from
    Ops into Hers; the server has it, the answer is lost. She edits it there,
    then Hers goes into Ops. The laptop's queued copy was made on one under
    Ops's key, not under the key of her edit: "new" was nowhere, although
    (``own`` False) the admin edited nothing."""
    c = case()
    _share_with_logged_member(c.url, c.lap, c.t["alice_id"], c.t["ops"], "write")
    c.members.pull()
    c.y = c.alice.create_entry(c.t["ops"], "y2", _pw("old"))
    c.members.push()
    c.client.pull()
    c.lap.move_entry(c.y, c.hers)
    if own:
        c.lap.update_entry(c.y, fields=_pw("mine"))
    _push_loses_its_answer(c, monkeypatch)
    c.members.pull()
    c.alice_edits()
    c.moves(mover)
    if mover == "second":
        c.puts_y_where_it_is()
    c.syncs()
    assert c.read() == ["mine" if own else "old"] * 2
    assert c.history().count("new") == 1


@pytest.mark.parametrize("damaged", [False, True])
def test_a_copy_under_another_folders_key_replaces_nothing(case, monkeypatch, damaged):
    """The laptop only sealed y of Fin again (it moved Hers), or deleted it, and
    its copy is damaged. Carol, who writes in Ops, and the server show a copy
    under Ops's key: whether that is an edit of y nobody can tell."""
    c = case()
    if damaged:
        c.lap.delete_entry(c.y)
        c.lap.db.execute("UPDATE entries SET encrypted_data = ? WHERE id = ?", (b"no envelope", c.y))
    else:
        c.lap.move_node(c.hers, c.t["ops"])

        def no_server(*args, **kwargs):
            raise OSError("no server")

        with monkeypatch.context() as patch, pytest.raises(OSError):
            patch.setattr(c.client, "_request", no_server)
            c.client.push()
        assert c.lap.db.fetchone("SELECT version FROM entries WHERE id = ?", (c.y,))["version"] == 2  # sealed again
    payload = _sealed(c.t, c.y, _key_of(c.lap, c.t["ops"]), 9, NAME, json.dumps({"fields": _pw("planted")}).encode())
    _serve(c.db, c.t, c.y, "carol", c.t["fin"], 9, payload)
    c.client.pull()
    assert c.y in c.lap.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    c.client._reseal_under_successors()  # as the push begins
    if damaged:
        row = c.lap.db.fetchone("SELECT * FROM entries WHERE id = ?", (c.y,))
        assert bytes(row["encrypted_data"]) == b"no envelope"
        return
    c.syncs()
    assert c.read() == ["old", "old"]
    assert c.history() == ["planted"]


@pytest.mark.parametrize("what", ["damaged", "carols"])
def test_a_copy_that_is_no_edit_of_hers_stops_no_removal(case, what):
    """With the server: a newer copy of y that does not open, or one by Carol,
    who only reads Fin. The move sends what the laptop holds above it."""
    c = case()
    payload = _sealed(c.t, c.y, _key_of(c.lap, c.t["fin"]), 9, NAME, json.dumps({"fields": _pw("planted")}).encode())
    if what == "damaged":
        payload = payload[:-1] + bytes([payload[-1] ^ 1])
    _serve(c.db, c.t, c.y, "carol" if what == "carols" else "alice", c.hers, 9, payload)
    c.moves("laptop")
    c.removes("carol" if what == "damaged" else "alice")
    c.syncs()
    assert c.read() == ["old", "old"]
    assert c.history() == []


@pytest.mark.parametrize("damaged", ["before", "after"])
def test_what_does_not_open_here_stops_no_removal(case, damaged):
    """y is damaged on the laptop, before or after it was deleted there;
    Alice's copy is whole. Every push, so the removal too, ended with
    FolderKeyNotHeld."""
    c = case()
    c.alice_edits()

    def damage(blob):
        c.lap.db.execute("UPDATE entries SET encrypted_data = ? WHERE id = ?", (blob, c.y))

    if damaged == "before":
        blob = bytes(c.lap.db.fetchone("SELECT encrypted_data FROM entries WHERE id = ?", (c.y,))["encrypted_data"])
        damage(blob[:-1] + bytes([blob[-1] ^ 1]))
    c.lap.delete_entry(c.y)
    if damaged == "after":
        damage(b"no envelope")
    c.moves("second")
    c.removes("carol")
    c.syncs()
    assert _server_object(c.db, c.y)["is_deleted"]
    trash.restore_entry(c.lap, c.y)
    assert c.lap.get_field_value(c.y, "password") == "new"


# ── Wherever a change goes above a copy the pull refused (review 3) ──


@pytest.mark.parametrize("own", ["none", "edit", "delete"])
def test_the_rebase_of_a_re_key_takes_her_edit_along(case, monkeypatch, own):
    """Review 3 B1. The laptop moves Hers into Ops and removes Bob, who reads
    Ops only; the re-key never reaches the server. Alice's edit does: Fin gets
    no new key. The next push is refused once, and the pull after it applies
    nothing: the rebase sealed what the laptop holds above her edit."""
    c = case()
    if own == "edit":
        c.lap.update_entry(c.y, fields=_pw("mine"))
    if own == "delete":
        c.lap.delete_entry(c.y)
    c.lap.move_node(c.hers, c.t["ops"])
    real = c.client._request

    def lost(method, path, *args, **kwargs):
        if (method, path) == ("POST", "/api/sync"):
            raise OSError("no network")
        return real(method, path, *args, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(revocation.RekeyPending):
        patch.setattr(c.client, "_request", lost)
        revocation.revoke_member(c.lap, c.client, c.t["bob_id"])
    c.alice_edits()
    c.client.push()
    c.syncs()
    if own == "delete":
        assert _server_object(c.db, c.y)["is_deleted"]
        trash.restore_entry(c.lap, c.y)
        assert c.lap.get_field_value(c.y, "password") == "new"
        return
    assert c.read() == ["mine" if own == "edit" else "new"] * 2
    assert c.history().count("new") == (own == "edit")
    assert c.lap.read_node(c.s)["name"] == "Hers too"


@pytest.mark.parametrize("then", ["y_to_fin", "hers_back"])
def test_an_edit_and_a_move_that_land_while_the_removal_starts(case, monkeypatch, then):
    """Review 3 B1, the second way: both land between the pull of Carol's
    removal and its record. The laptop still has Hers in Fin when it pulls
    them. Each push names y and S; the user puts them back into Fin."""
    c, real, once = case(), revocation._send_removal, []

    def send(*args, **kwargs):
        if not once:
            once.append(1)
            c.alice_edits()
            c.moves("second")
        return real(*args, **kwargs)

    monkeypatch.setattr(revocation, "_send_removal", send)
    revocation.revoke_member(c.lap, c.client, c.t["carol_id"])
    c.client.pull()
    if then == "y_to_fin":
        c.lap.move_entry(c.y, c.t["fin"])
        c.lap.move_node(c.s, c.t["fin"])
    else:
        c.lap.move_node(c.hers, c.t["fin"])
    c.syncs()
    assert c.read() == ["new", "new"]
    assert c.lap.read_node(c.s)["name"] == "Hers too"


def test_an_edit_moved_into_a_folder_not_known_here_is_read_at_once(case):
    """The end of the pull takes it, not only the next change that goes above
    it: Alice edits y in a new folder in Hers, which the laptop never takes."""
    c = case()
    c.alice.move_entry(c.y, c.alice.create_node("New", parent_id=c.hers))
    c.alice_edits()
    c.moves("second")
    c.client.pull()
    assert c.lap.get_field_value(c.y, "password") == "new"


@pytest.mark.parametrize("keep", ["local", "server"])
@pytest.mark.parametrize("own", ["edit", "delete"])
def test_a_folder_moved_elsewhere_that_is_a_conflict_here(case, own, keep):
    """No re-key: the laptop renamed Hers, so the move is a conflict there and
    the laptop still has Hers in Fin. The push sent its change of y above her
    edit, as over any copy the pull refused, and named only Hers."""
    c = case()
    c.lap.rename_node(c.hers, "my name")
    c.lap.update_entry(c.y, fields=_pw("mine")) if own == "edit" else c.lap.delete_entry(c.y)
    c.alice_edits()
    c.moves("second")
    for _ in range(2):
        c.client.pull()
        c.client.push()
    assert [row["object_id"] for row in c.lap.db.fetchall("SELECT object_id FROM sync_conflicts")] == [c.hers]
    c.client.resolve_conflict(c.hers, keep)
    c.client.push()
    if own == "edit" and keep == "server":
        c.puts_y_where_it_is()
    c.syncs()
    if own == "delete":
        assert _server_object(c.db, c.y)["is_deleted"]
        trash.restore_entry(c.lap, c.y)
        assert c.lap.get_field_value(c.y, "password") == "new"
    else:
        assert c.read() == ["mine", "mine"]
        assert c.history().count("new") == 1


def test_a_folder_sent_again_for_what_is_in_it_keeps_her_name(case):
    """The same with an item in S: her copy of it waits below her copy of S,
    which the pull refused, so the push sends the laptop's S above that one
    first. S keeps the name she gave it, and the item is a named conflict."""
    c = case()
    c.y = c.alice.create_entry(c.s, "y3", _pw("old"))
    c.members.push()
    c.client.pull()
    c.lap.rename_node(c.hers, "my name")
    c.lap.update_entry(c.y, fields=_pw("mine"))
    c.alice_edits()
    c.moves("second")
    for _ in range(3):
        c.client.push()
        c.client.pull()
    assert {row["object_id"] for row in c.lap.db.fetchall("SELECT object_id FROM sync_conflicts")} == {c.hers, c.y}
    for object_id in (c.hers, c.y):
        c.client.resolve_conflict(object_id, "local")
    c.client.push()
    c.syncs()
    assert c.lap.read_node(c.s)["name"] == "Hers too"
    assert _new_desktop(c.url, c.tmp_path, "next")[0].read_node(c.s)["name"] == "Hers too"
    assert c.read("last") == ["mine", "mine"]


# ── The page and the phone ──


@pytest.mark.parametrize("device", ["web", "web_ends", "laptop"])
def test_the_removal_of_the_writer_sends_her_last_edit_home(case, device):
    """Alice edited y and took it from Fin/A into Hers, which then went into
    Ops; she is the one removed. The page, with y still in A, sealed "old" for
    Fin above it: a copy by who is removed counted as one to write over. Also
    when it never gets the answer and is not opened again (review 1 B2: left
    out of the batch, y was on no new device, and gone with a full resync)."""
    c = case()
    a = c.alice.create_node("A", parent_id=c.t["fin"])
    c.alice.move_entry(c.y, a)
    c.alice.move_node(c.s, a)
    c.members.push()
    c.client.pull()
    old = _key_of(c.lap, c.t["fin"])
    tab = _page(c.url, c.tmp_path) if device != "laptop" else None
    c.alice.move_entry(c.y, c.hers)
    c.alice.move_node(c.s, c.hers)
    c.alice_edits()
    c.moves("second")
    if tab:
        try:
            if device == "web":
                assert tab.do("revoke", user_id=c.t["alice_id"])["error"] is None
            else:
                assert tab.do("revoke", user_id=c.t["alice_id"], fail={
                    "method": "POST", "path": "/api/sync", "mode": "after"})["failure"]["fired"]
        finally:
            tab.kill()
        assert _header(c.db, c.y) != old  # the re-key took it along
    else:
        c.client.pull()
        c.removes("alice")
    c.syncs()
    assert c.read() == ["new", "new"]
    assert c.lap.read_node(c.s)["name"] == "Hers too"
    c.client.full_resync(confirmed=True)
    c.syncs()
    assert c.read("after_resync") == ["new", "new"]


def test_her_edit_for_another_folder_stays_out_of_the_batch(case):
    """Review 2 N4. Alice (writes in Fin and Ops) takes y from Fin/A into Ops/H
    and edits it there; H goes into a third team folder. The page still holds y
    in Fin/A and removes her: Fin's readers never get what she wrote for Ops."""
    c = case()
    _share_with_logged_member(c.url, c.lap, c.t["alice_id"], c.t["ops"], "write")
    third = c.lap.create_node("Third")
    c.client.push()
    c.members.pull()
    a, h = c.alice.create_node("A", parent_id=c.t["fin"]), c.alice.create_node("H", parent_id=c.t["ops"])
    c.alice.move_entry(c.y, a)
    c.members.push()
    c.second_client.pull()
    tab = _page(c.url, c.tmp_path)
    try:
        c.alice.move_entry(c.y, h)
        c.alice_edits("for ops")
        c.second.move_node(h, third)
        c.second_client._push()
        assert tab.do("revoke", user_id=c.t["alice_id"])["error"] is None
    finally:
        tab.kill()
    new = _new_desktop(c.url, c.tmp_path, "next")[0]
    assert _header(c.db, c.y) == _key_of(new, c.t["fin"])
    assert _reads(c.t["carol"], c.url, c.y) == "old"  # Carol reads Fin


@pytest.mark.parametrize("what", ["over", "no_fields"])
def test_a_last_edit_no_client_seals_again_stops_no_removal_on_the_page(case, what):
    """Alice and the server: her newer copy of y, elsewhere, is over the size
    limit once it has the padding she left out, or holds no fields. The copy
    the page took goes above it, on Fin's new key, and the page names nothing
    left behind."""
    c = case()
    old = _key_of(c.lap, c.t["fin"])
    tab = _page(c.url, c.tmp_path)
    try:
        payload = _sealed(c.t, c.y, old, 9, NAME, json.dumps({"none": 1}).encode())
        if what == "over":
            name, fields = (encrypt(b"\0\0" + part, bytes(c.lap.dek_mgr.unlock_dek(old)), ulid_to_bytes(old),
                                    ulid_to_bytes(c.y), version=9, blob_kind=kind, enable_padding=False)
                            for kind, part in ((BlobKind.ENTRY_META, NAME), (
                                BlobKind.ENTRY_DATA, json.dumps({"fields": _pw("A" * 1_000_000)}).encode())))
            payload = len(name).to_bytes(4, "big") + name + fields
        _serve(c.db, c.t, c.y, "alice", c.t["ops"], 9, payload)
        assert tab.do("refresh")["error"] is None
        assert tab.do("revoke", user_id=c.t["alice_id"])["error"] is None  # nor an alert that names y
    finally:
        tab.kill()
    row = _server_object(c.db, c.y)
    assert (row["parent_ref"], row["version"]) == (c.hers, 10)
    assert _header(c.db, c.y) != old
    assert c.read()[1] == "old"


def test_a_page_whose_own_copy_does_not_open_takes_her_edit(case):
    """The copy of y the page took in Fin is damaged; the last edit of Alice,
    who is removed, is whole, and it is in Ops by now."""
    c = case()
    key = _key_of(c.lap, c.t["fin"])
    payload = [_sealed(c.t, c.y, key, version, NAME, json.dumps({"fields": _pw("new")}).encode()) for version in (8, 9)]
    _serve(c.db, c.t, c.y, "alice", c.t["fin"], 8, payload[0][:-1] + bytes([payload[0][-1] ^ 1]))
    tab = _page(c.url, c.tmp_path)
    try:
        _serve(c.db, c.t, c.y, "alice", c.hers, 9, payload[1])
        c.moves("second")
        assert tab.do("revoke", user_id=c.t["alice_id"], fail={
            "method": "POST", "path": "/api/sync", "mode": "after"})["failure"]["fired"]
    finally:
        tab.kill()
    row = _server_object(c.db, c.y)
    assert (row["parent_ref"], row["version"]) == (c.t["fin"], 10)
    assert _reads(_new_desktop(c.url, c.tmp_path, "next")[0], c.url, c.y) == "new"


def test_the_phone_names_the_conflict(case):
    """The phone moves no folder and re-keys none. Its unsent edit of y waits,
    named, and is never sent above Alice's by itself. (Package 3.2: typed for
    the readers of Fin, it is not sent to those of Ops at all; before, the
    server's refusal of it was the question.)"""
    if flutter() is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    c = case()
    phone = _phone(c.url, c.tmp_path)
    try:
        assert phone.do("pull")["error"] is None
        c.alice_edits()
        phone.do("edit_entry", id=c.y, name="y", value="mine")
        c.moves("second")
        for _ in range(2):
            phone.do("pull")
            answer = phone.do("push")
        assert answer["error"].startswith(f"push: {c.y}: has no place"), answer
        assert answer["pushed"] == [] and answer["view"]["dirty"] == [c.y], answer
        assert "mine" in [e["value"] for e in answer["view"]["entries"] if e["id"] == c.y], answer
    finally:
        phone.close()
    row = _server_object(c.db, c.y)
    assert (row["version"], row["signature_user_id"]) == (2, c.t["alice_id"])
