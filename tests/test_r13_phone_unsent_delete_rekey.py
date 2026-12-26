"""I8 (plan D4 (2), ordinary use): the phone's unsent delete and a removal.

On the phone an item is edited, then deleted, both unsent. Another device
removes Carol and Fin gets a new key. A delete takes the item's contents along
into the trash, the unsent edit among them. The phone sealed its unsent edits
again under the new key, but no delete: "keep my changes" sent it under the key
Carol keeps (D3), and she reads "mine". Without a conflict too, for an item
made and deleted offline. The desktop's rule for it is misplaced.newest_held;
the cases a server cannot make are in
mobile/test/r13_phone_unsent_delete_rekey_test.dart.
"""

from __future__ import annotations

import copy
import sqlite3

import pytest

from sezam.crypto.aead import BlobKind
from sezam.vault import revocation
from sezam.vault.sealed import open_sealed
from tests.phone_device import PhoneDevice
from tests.test_cross_client_password_change import _phone as flutter_test
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _sync
from tests.test_r13_r2_launder import _new_desktop, _page, _team
from tests.test_r13_r2_launder_phone import _needs_flutter  # noqa: F401  (autouse)
from tests.test_r13_restore_requeued_rekey import _restored
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _server_object


def _sealed(kind, payload):
    """(the key's id, the envelope, its kind) of each envelope of a payload."""
    payload = bytes(payload)
    cut = 4 + int.from_bytes(payload[:4], "big")
    parts = ([(payload, BlobKind.NODE_META)] if kind == "node" else
             [(payload[4:cut], BlobKind.ENTRY_META), (payload[cut:], BlobKind.ENTRY_DATA)])
    return [(blob[3:29].decode().rstrip("\0"), blob, blob_kind) for blob, blob_kind in parts]


class _Phone:
    """``user``'s phone, offline since her item y was edited to "mine" and
    deleted, "new" made and deleted beside it, and a folder "mine too" too."""

    def __init__(self, server, tmp_path, user="admin"):  # noqa: F811
        self.url, self.db = server
        self.tmp_path = tmp_path
        self.t = t = _team(self.url, tmp_path)
        self.lap, self.client = t["laptop"], _client(t["laptop"], self.url)
        self.carols = {key: bytes(t["carol"].dek_mgr.unlock_dek(key))
                       for key in (_key_of(t["carol"], t["fin"]), _key_of(t["carol"], t["ops"]))}
        self.first = _key_of(self.lap, t["fin"])
        assert self.first in self.carols
        writer = t["laptop" if user == "admin" else user]
        # The server takes a member's new item in Fin itself, not in the admin's Sub.
        place = t["sub" if user == "admin" else "fin"]
        _client(writer, self.url).push()  # what joining the account left to send
        self.y = writer.create_entry(place, "y", [{"key": "password", "value": "old", "sensitive": True}])
        assert self.y in {done["id"] for done in _client(writer, self.url).push()["accepted"]}
        self.client.pull()
        self.phone = PhoneDevice(self.url, tmp_path / "phone")
        try:
            self.do("connect", username=user, password=PASSWORD)
            self.do("pull")
            self.do("edit_entry", id=self.y, name="y", value="mine")
            self.do("delete_entry", id=self.y)
            view = self.do("create_entry", parent=place, name="new", value="mine")["view"]
            self.new = next(e["id"] for e in view["entries"] if e["value"] == "mine")
            self.do("delete_entry", id=self.new)
            before = {n["id"] for n in view["nodes"]}
            view = self.do("create_folder", parent=place, name="mine too")["view"]
            [self.folder] = {n["id"] for n in view["nodes"]} - before
            self.do("delete_folder", id=self.folder)
        except BaseException:
            self.phone.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.phone.close()

    def do(self, action, **step):
        answer = self.phone.do(action, **step)
        assert answer["error"] is None, answer
        return answer

    def removes(self, member):
        """Another device removes ``member``; the key Fin has then."""
        old = _key_of(self.lap, self.t["fin"])
        revocation.revoke_member(self.lap, self.client, self.t[f"{member}_id"])
        new = _key_of(self.lap, self.t["fin"])
        assert new != old
        return new

    def moves(self):
        self.lap.move_node(self.t["sub"], self.t["ops"])
        assert self.client.push()["conflicts"] == []

    def deletes_fin(self):
        self.lap.delete_node(self.t["fin"])
        assert self.client.push()["conflicts"] == []

    def queued(self):
        """The key of every write that waits on the phone: a push the server
        refuses has shown it, so none may be Carol's."""
        [path] = (self.tmp_path / "phone").rglob("*.db")
        db = sqlite3.connect(path)
        try:
            rows = db.execute("SELECT v.id, v.object_type, v.payload FROM vault_objects v "
                              "JOIN outbox o ON o.kind = 'write' AND o.object_id = v.id").fetchall()
        finally:
            db.close()
        return {row[0]: {key for key, _, _ in _sealed(row[1], row[2])} for row in rows}

    def keeps_mine(self):
        """Push, the conflict on y, "keep my changes"; all is sent then."""
        self.phone.do("push")
        self.phone.do("sync", keep="mine")
        view = self.do("sync")["view"]
        assert view["dirty"] == [] and view["conflicts"] == [], view

    def sent(self):
        """The key each deleted object is under at the server; Carol opens none."""
        keys, read = {}, []
        for obj_id in (self.y, self.new, self.folder):
            row = _server_object(self.db, obj_id)
            assert row["is_deleted"], row
            for key, blob, kind in _sealed(row["object_type"], row["payload"]):
                keys.setdefault(obj_id, set()).add(key)
                if key in self.carols:
                    read.append(open_sealed(blob, self.carols[key], obj_id, row["version"], kind, deleted=True)[0].decode())
        assert read == []
        return keys


def test_which_key_an_unsent_delete_goes_under(tmp_path):
    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/r13_phone_unsent_delete_rekey_test.dart")


@pytest.mark.parametrize("then", ["stays", "moved", "moved_fin_deleted", "fin_deleted"])
def test_an_unsent_delete_gives_the_removed_member_nothing(server, tmp_path, then):  # noqa: F811
    with _Phone(server, tmp_path) as p:
        current = p.removes("carol")
        if then.startswith("moved"):
            p.moves()
        if then.endswith("fin_deleted"):
            p.deletes_fin()
        p.do("pull")
        waiting = p.queued()
        assert {p.y, p.new, p.folder} <= set(waiting)
        assert set().union(*waiting.values()) == {current}
        p.keeps_mine()
        assert p.sent() == {obj_id: {current} for obj_id in (p.y, p.new, p.folder)}
    # The user's own words are in the trash, for who may read Fin.
    new, _ = _new_desktop(p.url, tmp_path)
    row = _server_object(p.db, p.y)
    [_, (_, blob, kind)] = _sealed("entry", row["payload"])
    assert b'"mine"' in open_sealed(blob, new.dek_mgr.unlock_dek(current), p.y, row["version"], kind, deleted=True)[0]


def test_nor_does_a_members_phone(server, tmp_path):  # noqa: F811
    """Alice holds Fin's key by the admin's envelope only, and the pull that
    brings the new one takes it away: the phone keeps it for her deletes."""
    with _Phone(server, tmp_path, user="alice") as p:
        current = p.removes("carol")
        p.do("pull")
        assert set().union(*p.queued().values()) == {current}
        p.keeps_mine()
        assert set().union(*p.sent().values()) == {current}


@pytest.mark.parametrize("moved", [True, False])
def test_the_current_key_withheld(server, tmp_path, moved):  # noqa: F811
    """Two removals, and the server holds the newest key back. Moved, a delete
    goes under the newest one held, which is not Carol's. In Fin it is sent as
    before and waits for nothing (R18-H3)."""
    with _Phone(server, tmp_path) as p:
        second = p.removes("carol")
        newest = p.removes("alice")
        if moved:
            p.moves()
        objects = p.db._storage["vault_objects"]
        [kept] = [row for row in objects if row["id"] == newest]
        objects.remove(kept)
        p.do("pull")
        assert set().union(*p.queued().values()) == {second if moved else p.first}
        p.keeps_mine()
        if moved:
            assert set().union(*p.sent().values()) == {second}
        assert _server_object(p.db, p.y)["is_deleted"]
        assert _server_object(p.db, p.new)["is_deleted"]


@pytest.mark.parametrize("user, fin", [("admin", "live"), ("admin", "deleted"), ("alice", "live")])
def test_the_phones_unsent_delete_goes_under_the_key_made_over_the_lost_one(  # noqa: F811
        server, tmp_path, user, fin):
    """A page removed Carol (K1 to K2) and the server went back to a backup from
    before: the laptop makes K3 from K1, of the deleted Fin too (d26-sa)."""
    with _Phone(server, tmp_path, user=user) as p:
        if fin == "deleted":
            p.deletes_fin()
        backup = copy.deepcopy(p.db._storage)
        page = _page(p.url, tmp_path)
        try:
            assert page.do("revoke", user_id=p.t["carol_id"])["error"] is None
        finally:
            page.kill()
        bob = _client(p.t["bob"], p.url)
        bob.pull()
        _restored(p, backup)
        for client in (bob, p.client):
            client.full_resync(confirmed=True)
        for _ in range(2):
            _sync(p.lap, p.url)
        current = _key_of(p.lap, p.t["fin"])
        assert current not in p.carols
        p.do("pull")
        assert set().union(*p.queued().values()) == {current}
        p.keeps_mine()
        assert set().union(*p.sent().values()) == {current}
