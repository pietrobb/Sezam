"""I8 (plan D4 (2), ordinary use): the phone's unsent delete and a removal.

On the phone an item is edited, then deleted, both unsent. Another device
removes Carol and Fin gets a new key. A delete took what was typed into the
trash, under the key Carol keeps (D3), and she read "mine". Since package 3.2 a
delete carries the bytes the server has, whatever happened to the folder or to
its key, and what never left the phone leaves its queue at once. Each case by
itself: "a delete" in mobile/test/phone_unsent_edit_test.dart.
"""

from __future__ import annotations

import copy

import pytest

from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_phone_unsent_edit import Phone, keys_of, reads
from tests.test_r13_d15_sa_web_lost_rekey import _sync
from tests.test_r13_r2_launder import _page
from tests.test_r13_r2_launder_phone import _needs_flutter  # noqa: F401  (autouse)
from tests.test_r13_restore_requeued_rekey import _restored
from tests.test_r13_web_rebase_over_a_forged_move import _key_of


class _Phone(Phone):
    """Offline since the item y was edited to "mine" and deleted, an item made
    and deleted beside it, and a folder "mine too" as well."""

    def __init__(self, server, tmp_path, user="admin"):  # noqa: F811
        super().__init__(server, tmp_path, user=user)
        [self.y] = self.items
        self.first = self.key(self.y)
        assert self.first in self.carols
        try:
            self.edits(self.y, "mine")
            self.do("delete_entry", id=self.y)
            self.new = self.creates("mine")
            self.do("delete_entry", id=self.new)
            before = {n["id"] for n in self.view["nodes"]}
            self.do("create_folder", parent=self.place, name="mine too")
            [self.folder] = {n["id"] for n in self.view["nodes"]} - before
            self.do("delete_folder", id=self.folder)
            assert self.view["dirty"] == [self.y]
        except BaseException:
            self.phone.close()
            raise

    def moves(self):
        self.lap.move_node(self.t["sub"], self.t["ops"])
        assert self.client.push()["conflicts"] == []

    def deletes_fin(self):
        self.lap.delete_node(self.t["fin"])
        assert self.client.push()["conflicts"] == []

    def ends(self):
        """A push, "keep my changes" where it asks, a sync: all is sent. Then y
        is deleted, the server never heard of the others, and nobody, whoever
        he is, reads in the requests what was typed; Carol nothing at all in
        the server's copy but what she had."""
        self.tries("push")
        self.tries("sync", keep="mine")
        self.do("sync")
        self.settled()
        assert self.row(self.y)["is_deleted"]
        assert {self.new, self.folder}.isdisjoint(o["id"] for o in self.db._storage["vault_objects"])
        assert {self.new, self.folder}.isdisjoint(o["id"] for o in self.pushed)
        everybodys = {**self.carols, **keys_of(self.lap), **keys_of(self.t["alice"]), **keys_of(self.t["bob"])}
        said = "".join(reads(everybodys, self.pushed + [self.row(self.y)]))
        assert "old" in said and "mine" not in said


@pytest.mark.parametrize("then", ["stays", "moved", "moved_fin_deleted", "fin_deleted"])
def test_an_unsent_delete_gives_the_removed_member_nothing(server, tmp_path, then):  # noqa: F811
    with _Phone(server, tmp_path) as p:
        p.removes("carol")
        if then.startswith("moved"):
            p.moves()
        if then.endswith("fin_deleted"):
            p.deletes_fin()
        answer = p.tries("push")
        # Only the key is new, or it is deleted there too: nothing to ask. In
        # Ops other people read it.
        assert answer["pulled_conflicts"] == ([p.y] if then.startswith("moved") else []), answer
        p.ends()


def test_nor_does_a_members_phone(server, tmp_path):  # noqa: F811
    with _Phone(server, tmp_path, user="alice") as p:
        p.removes("carol")
        p.do("push")
        p.settled()
        p.ends()


@pytest.mark.parametrize("moved", [True, False])
def test_the_current_key_withheld(server, tmp_path, moved):  # noqa: F811
    """Two removals, and the server holds the newest key back: the server's copy
    does not open here, so the phone asks; the answer needs no key (R18-H3)."""
    with _Phone(server, tmp_path) as p:
        p.removes("carol")
        newest = p.removes("alice")
        if moved:
            p.moves()
        objects = p.db._storage["vault_objects"]
        [kept] = [row for row in objects if row["id"] == newest]
        objects.remove(kept)
        p.tries("pull")
        assert p.view["conflicts"] == [p.y]
        p.ends()


@pytest.mark.parametrize("user, fin", [("admin", "live"), ("admin", "deleted"), ("alice", "live")])
def test_a_key_made_over_the_lost_one(server, tmp_path, user, fin):  # noqa: F811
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
        assert _key_of(p.lap, p.t["fin"]) not in p.carols
        p.ends()
