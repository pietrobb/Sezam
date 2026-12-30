"""Package 3.2, the page: the sender alone gives an unsent change its number, key and signature.

A change was sealed again whenever a pull saw a new folder key, a question was
answered or a set-aside record came back, each with a rule of its own, and one
of them sealed a private text with the key of a folder shared since. Now what
was typed lies as it was typed; right before the request the sender looks for
whom it was typed (the key its header names), whether the folder it lies in is
still for the same readers, and which key that folder has now.

The tests look into the request itself (a step's ``bodies``): what is in it
opens with the key of nobody who must not have the text, and a delete carries
the server's copy, never what was typed.
"""

from __future__ import annotations

import base64
import json

import pytest

from nacl.exceptions import CryptoError

from sezam.crypto.aead import BlobKind, decrypt, parse_envelope
from sezam.models import bytes_to_ulid, ulid_to_bytes
from sezam.vault import revocation
from sezam.vault.crud import Vault
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_r2_launder import _new_desktop
from tests.test_r13_web_rebase_over_a_forged_move import _forge
from tests.test_r13_web_rebase_over_rekey import _remove_bob
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_unsent_until_pulled import (  # noqa: F401
    ANSWER_LOST,
    NO_PULL,
    REQUEST_LOST,
    _edit,
    _fields,
    _shown,
    alone,
    reader_deletes,
)
from tests.web_tab import WebTab

NEW_PASSWORD = "another-password-of-the-same-person"


def _sent(step, object_id=None):
    """The folders and items the step's pushes held (those of ``object_id``)."""
    return [o for call in step["calls"] for o in call.get("sent", [])
            if o["object_type"] in ("node", "entry") and object_id in (None, o["id"])]


def _parts(obj):
    """(kind, sealed part) of a sent folder or item."""
    payload = base64.b64decode(obj["payload"])
    if obj["object_type"] == "node":
        return [(BlobKind.NODE_META, payload)]
    cut = 4 + int.from_bytes(payload[:4], "big")
    return [(BlobKind.ENTRY_META, payload[4:cut]), (BlobKind.ENTRY_DATA, payload[cut:])]


def _key_of(obj):
    (key,) = {bytes_to_ulid(parse_envelope(part).dek_id) for _kind, part in _parts(obj)}
    return key


def _held(it, object_id):
    """The server's copy, in the form of a sent one."""
    row = _server_object(it.db, object_id)
    return {**row, "payload": base64.b64encode(bytes(row["payload"]))}


def _opened(obj, raw):
    """What `raw` opens of a sent object: its plain texts, or None."""
    out = []
    for kind, part in _parts(obj):
        for version in range(int(obj["version"]), 0, -1):
            try:
                out.append(decrypt(part, bytes(raw), ulid_to_bytes(obj["id"]), version, expected_blob_kind=kind))
                break
            except (CryptoError, ValueError):
                continue
        else:
            return None
    return b"".join(out)


class Team:
    """The admin's desktop with a folder Ops, which Alice writes and Bob reads;
    the page of `user`, and the item vpn that user made in Ops."""

    def __init__(self, url, db, tmp_path, user, level="write"):
        self.url, self.db, self.tmp, self.user = url, db, tmp_path, user
        from sezam import cli

        self.laptop = _vault(tmp_path / "laptop", "admin")
        self.folder = self.laptop.create_node("Ops")
        cli._server_connect_flow(url, self.laptop, PASSWORD)
        self.alice_id, alice = _logged_member(url, tmp_path, self.laptop, "alice", keep=True)
        alice.lock()
        self.bob_id = _logged_member(url, tmp_path, self.laptop, "bob")
        _share_with_logged_member(url, self.laptop, self.alice_id, self.folder, level)
        _share_with_logged_member(url, self.laptop, self.bob_id, self.folder)
        self.tabs = []
        self.tab = self.open()
        self.entry = self.make("vpn", self.folder, "v1")
        assert self.desk_value(self.entry) == "v1"

    def make(self, name, folder, value):
        made = self.tab.do("save_object", mode="entry", name=name, parent=folder, fields=_fields(value))
        assert made["error"] is None and made["view"]["dirty"] == [], made
        return next(e["id"] for e in made["view"]["entries"] if e["name"] == name)

    def open(self, idb=None, password=PASSWORD, **step):
        tab = WebTab(self.url, self.tmp / f"{self.user}{len(self.tabs)}.log", idb)
        self.tabs.append(tab)
        self.signed_in = tab.do("login", username=self.user, password=password, **step)
        assert self.signed_in["error"] is None, self.signed_in
        return tab

    def reopen(self, **step):
        self.tab = self.open(self.tab.close(), **step)
        return self.signed_in["view"]

    def key(self, dek_id):
        return bytes(self.laptop.dek_mgr.unlock_dek(dek_id))

    def folder_key(self, folder=None):
        return self.laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder or self.folder,))[0]

    def remove_bob(self):
        return _remove_bob(self.laptop, self.url, self.folder, self.folder_key(), self.bob_id)[1]

    def desk_value(self, entry):
        _client(self.laptop, self.url).pull()
        return self.laptop.get_field_value(entry, "password")

    def close(self):
        for tab in self.tabs:
            tab.kill()
        self.laptop.lock()


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    made = []

    def make(user, **kwargs):
        made.append(Team(*server, tmp_path, user, **kwargs))
        return made[-1]

    yield make
    for it in made:
        it.close()


def test_a_change_and_a_new_item_go_out_under_the_new_key_of_the_next_day(team):
    """Alice edits an item and makes one with no network, closes the tab; the
    admin removes Bob; one sign-in and one Retry: both are on the server once,
    under the new key, and nothing is asked or left."""
    it = team("alice")
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    made = it.tab.do("save_object", mode="entry", name="new one", parent=it.folder, fields=_fields("made"),
                     fail=REQUEST_LOST)
    (new,) = [i for i in made["view"]["dirty"] if i != it.entry]
    old_key = it.key(it.folder_key())
    new_dek = it.remove_bob()
    view = it.reopen(bodies=True)
    assert _shown(view, it.entry) == "typed" and _shown(view, new) == "made" and not view["conflicts"], view
    sent = it.tab.do("retry", bodies=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["conflicts"] == [], sent
    out = _sent(it.signed_in) + _sent(sent)
    assert sorted(o["id"] for o in out) == sorted([it.entry, new])  # each once
    for obj in out:
        assert _key_of(obj) == new_dek and _opened(obj, old_key) is None and _opened(obj, it.key(new_dek))
    assert it.desk_value(it.entry) == "typed" and it.desk_value(new) == "made"


def test_everything_that_waits_goes_out_once(team):
    """All that can wait in the queue at once: a changed item, one whose answer
    was lost, one moved to another folder, a deleted one, and a new folder with
    an item in it; a private item too. The admin gives the shared folder a new
    key meanwhile. One sign-in and one Retry: each went out once, all of it is
    on the server, and nobody is asked. (tests/test_phone_unsent_edit.py, the phone.)"""
    it = team("admin")
    own = it.laptop.create_node("Own")
    sub = it.laptop.create_node("Sub", it.folder)
    _client(it.laptop, it.url).push()
    assert it.tab.do("refresh")["error"] is None
    changed, lost, moved, gone = (it.make(name, it.folder, "old") for name in ("changed", "lost", "moved", "gone"))
    private = it.make("private", own, "old")
    steps = [_edit(it.tab, lost, "answer lost", fail=ANSWER_LOST, bodies=True)]
    _edit(it.tab, changed, "changed", fail=REQUEST_LOST)
    _edit(it.tab, private, "private", fail=REQUEST_LOST)
    it.tab.do("save_object", mode="entry", id=moved, parent=sub, fields=_fields("moved"), fail=REQUEST_LOST)
    _edit(it.tab, gone, "typed and then deleted", fail=REQUEST_LOST)
    it.tab.do("delete_entry", id=gone, fail=REQUEST_LOST)
    before = set(it.tab.do("view")["view"]["dirty"])
    made = it.tab.do("save_object", mode="folder", name="New folder", parent=it.folder, fail=REQUEST_LOST)
    (folder,) = set(made["view"]["dirty"]) - before
    made = it.tab.do("save_object", mode="entry", name="new", parent=folder, fields=_fields("new"), fail=REQUEST_LOST)
    (new,) = set(made["view"]["dirty"]) - before - {folder}
    assert before == {changed, lost, moved, gone, private}
    now = it.remove_bob()
    it.reopen(bodies=True)
    steps += [it.signed_in, it.tab.do("retry", bodies=True)]
    view = steps[-1]["view"]
    assert steps[-1]["error"] is None and view["dirty"] == [] and view["conflicts"] == [], steps[-1]
    out = [o for step in steps for o in _sent(step)]
    assert sorted(o["id"] for o in out) == sorted([*before, folder, new])
    typed = {changed: "changed", lost: "answer lost", moved: "moved", private: "private", new: "new"}
    assert {i: _shown(view, i) for i in typed} == {i: it.desk_value(i) for i in typed} == typed
    assert {i for i in typed if _key_of(_held(it, i)) == now} == set(typed) - {private}
    assert it.laptop.read_entry(moved)["node_id"] == sub and it.laptop.read_entry(new)["node_id"] == folder
    assert _server_object(it.db, gone)["is_deleted"] and gone not in {e["id"] for e in view["entries"]}


@pytest.mark.parametrize("shared", ["the folder it was in", "the folder it is in"])
def test_a_private_text_goes_under_the_key_of_the_folder_it_is_in_now(team, shared):
    """A folder made on the page has no key of its own: what is in it lies under
    the key of the folder above. The admin types in it on the page, his desktop
    moves it into another folder of his, and then one of the two is shared with
    Bob. His key opens the text only where he may read it, and a new desktop of
    the admin shows it. An item with a key of its own (tier 2) keeps that one."""
    it = team("admin")
    desk = _client(it.laptop, it.url)
    mine, other = it.laptop.create_node("Mine"), it.laptop.create_node("Other")
    plain = it.laptop.create_node("Plain", parent_id=mine, create_dek=False)
    item, own = (it.laptop.create_entry(plain, name, _fields("before"), tier=tier) for name, tier in (("diary", 0), ("own", 2)))
    assert desk.push()["conflicts"] == []
    assert it.tab.do("refresh")["error"] is None
    kept = _key_of(_held(it, own))
    for one in (item, own):
        assert _edit(it.tab, one, "for me alone", fail=REQUEST_LOST)["error"]
    it.laptop.move_node(plain, other)
    assert desk.push()["conflicts"] == []
    sent = it.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert (_key_of(_held(it, item)), _key_of(_held(it, own))) == (it.folder_key(other), kept)

    desk.pull()
    his = shared == "the folder it is in"
    if his:  # no item with a key of its own goes into a shared folder
        it.laptop.move_entry(own, mine)
    _share_with_logged_member(it.url, it.laptop, it.bob_id, other if his else mine)
    assert desk.push()["conflicts"] == []
    view = it.tab.do("refresh")["view"]
    assert (_shown(view, item), _shown(view, own)) == ("for me alone", "for me alone"), view
    was_there = _opened(_held(it, item), it.key(it.folder_key(mine)))
    assert was_there is None, was_there
    third, _client_of_it = _new_desktop(it.url, it.tmp, "third")
    try:
        assert third.get_field_value(item, "password") == "for me alone"
    finally:
        third.lock()


def test_a_folder_named_under_its_own_key_keeps_it(team):
    """A personal folder is one by the key it is named under. Renamed on the page
    with no network it goes out under that key, and so does an item in it."""
    it = team("admin")
    personal = it.laptop.create_personal_folder("Personal")
    item = it.laptop.create_entry(personal, "diary", _fields("before"))
    assert _client(it.laptop, it.url).push()["conflicts"] == []
    assert it.tab.do("refresh")["error"] is None
    keys = _key_of(_held(it, personal)), _key_of(_held(it, item))
    it.tab.do("save_object", mode="folder", id=personal, name="For me alone", fail=REQUEST_LOST)
    _edit(it.tab, item, "typed", fail=REQUEST_LOST)
    sent = it.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert (_key_of(_held(it, personal)), _key_of(_held(it, item))) == keys
    (node,) = [n for n in sent["view"]["nodes"] if n["id"] == personal]
    assert (node["name"], node["personal"]) == ("For me alone", True), node
    assert it.desk_value(item) == "typed"


def test_a_private_text_is_not_sealed_for_a_folder_shared_since(team):
    """In a private folder the admin makes a new one with an item in it, with no
    network; meanwhile his desktop, which does not know the new folder, shares
    the one above it with Bob. The text was typed for nobody but him: it stays
    here, readable and named, and nothing of it leaves; moved to a place of his
    own it goes."""
    it = team("admin")
    mine = it.laptop.create_node("Mine")
    _client(it.laptop, it.url).push()
    assert it.tab.do("refresh")["error"] is None
    made = it.tab.do("save_object", mode="folder", name="Box", parent=mine, fail=REQUEST_LOST)
    (box,) = [n["id"] for n in made["view"]["nodes"] if n["name"] == "Box"]
    made = it.tab.do("save_object", mode="entry", name="diary", parent=box, fields=_fields("only mine"),
                     fail=REQUEST_LOST)
    (item,) = [e["id"] for e in made["view"]["entries"] if e["name"] == "diary"]
    _share_with_logged_member(it.url, it.laptop, it.bob_id, mine)
    bobs = it.key(it.folder_key(mine))
    view = it.reopen(bodies=True)
    assert _shown(view, item) == "only mine", view
    sent = it.tab.do("retry", bodies=True)
    assert "sync.pending.no_place" in sent["error"] and item in sent["error"], sent["error"]
    assert item in sent["view"]["dirty"] and _shown(sent["view"], item) == "only mine", sent["view"]
    assert not [o for o in _sent(it.signed_in, item) + _sent(sent, item)], "the text left"
    moved = it.tab.do("save_object", mode="entry", id=item, parent="ROOT", fields=_fields("only mine"), bodies=True)
    assert moved["error"] is None and item not in moved["view"]["dirty"], moved
    (out,) = _sent(moved, item)
    assert _opened(out, bobs) is None
    assert it.desk_value(item) == "only mine"


def test_a_private_text_does_not_follow_its_folder_to_new_readers(team):
    """Another desktop of the admin made the folder Box, with a key of its own,
    in his private folder Mine; his first one, which had not seen Box, gave Mine
    to Bob and then sealed Box anew for the readers of Mine. What the page typed
    into Box before that was typed for him alone, and Keep my changes makes it
    nobody else's."""
    it = team("admin")
    mine = it.laptop.create_node("Mine")
    desk = _client(it.laptop, it.url)
    desk.push()
    second, client = _new_desktop(it.url, it.tmp, "second")
    try:
        box = second.create_node("Box", mine)
        item = second.create_entry(box, "diary", _fields("old"))
        assert client.push()["conflicts"] == []
    finally:
        second.lock()
    assert it.tab.do("refresh")["error"] is None
    _edit(it.tab, item, "only mine", fail=REQUEST_LOST)
    with pytest.MonkeyPatch.context() as mp:  # Box reached the server right after this desktop's pull
        mp.setattr(revocation, "unlogged_folder_keys", lambda *_: [])
        _share_with_logged_member(it.url, it.laptop, it.bob_id, mine)
    desk.pull()
    assert desk.push()["conflicts"] == []
    bobs = it.key(it.folder_key(mine))
    assert _opened({**_server_object(it.db, item), "payload": base64.b64encode(
        bytes(_server_object(it.db, item)["payload"]))}, bobs), "the desktop did not seal Box anew"
    view = it.reopen(bodies=True)
    # The server's copy says the same as before, but for other readers: he is asked.
    assert _shown(view, item) == "only mine" and view["conflicts"] == [item], view
    sent = it.tab.do("keep_mine", confirm=True, bodies=True)
    out = [o for step in (it.signed_in, sent) for o in _sent(step, item)]
    assert not any(b"only mine" in (_opened(o, bobs) or b"") for o in out), "Bob can read it"
    assert not out and "sync.pending.no_place" in sent["error"], sent["error"]
    assert sent["view"]["dirty"] == [item] and _shown(sent["view"], item) == "only mine", sent["view"]
    assert it.desk_value(item) == "old"
    # Nor does typing on: it is refused with a word, and what is queued stays.
    more = _edit(it.tab, item, "more of it", bodies=True)
    assert "move it into a folder first" in more["error"] and not _sent(more, item), more["error"]
    assert more["view"]["dirty"] == [item] and _shown(more["view"], item) == "only mine", more["view"]


def test_the_three_keys_an_unsent_change_can_have(team):
    """Section 4, step 4, by the request: a shared folder's text goes under the
    key the log says now, a private one under its own key as it lies."""
    it = team("admin")
    own = it.laptop.create_node("Own")
    item = it.laptop.create_entry(own, "diary", _fields("old"))
    _client(it.laptop, it.url).push()
    assert it.tab.do("refresh")["error"] is None
    before = it.folder_key()
    _edit(it.tab, it.entry, "for the team", fail=REQUEST_LOST)
    _edit(it.tab, item, "for me", fail=REQUEST_LOST)
    now = it.remove_bob()
    sent = it.tab.do("retry", bodies=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    # (This page had not heard of the removal: the server refused its first try.)
    ours, (mine,) = _sent(sent, it.entry)[-1], _sent(sent, item)
    assert _key_of(ours) == now != before
    assert _key_of(mine) == it.folder_key(own) and _opened(mine, it.key(now)) is None
    # Nothing was sealed again without a need: the bytes are the typed ones.
    assert mine["version"] == 2


def _withheld(it, new_dek):
    """The key of the new day has not reached Alice; the answer lets it arrive."""
    rows, counter = it.db._storage["vault_objects"], it.db._storage["commit_counter"][0]
    late = [o for o in rows if o["object_type"] == "envelope" and o.get("parent_ref") == new_dek
            and o.get("target_user_id") == it.alice_id]
    assert late
    for row in late:
        rows.remove(row)

    def arrives():
        rows.extend(late)
        for row in late:
            row["commit_seq"] = counter["next_seq"]
            counter["next_seq"] += 1
    return arrives


def test_it_waits_for_the_new_key_and_says_who_has_it(team):
    """Bob is removed and the new key has not reached Alice: her texts stay,
    readable, and she reads who can hold the key. Nothing goes out under the
    old key she still has, not after Keep my changes either (red on the parent:
    Keep left it unsent without a word who has the key)."""
    it = team("alice")
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    made = it.tab.do("save_object", mode="entry", name="new one", parent=it.folder, fields=_fields("made"),
                     fail=REQUEST_LOST)
    (new,) = [i for i in made["view"]["dirty"] if i != it.entry]
    new_dek = it.remove_bob()
    arrives = _withheld(it, new_dek)
    view = it.reopen(bodies=True)
    assert _shown(view, it.entry) == "typed" and _shown(view, new) == "made", view
    # The server's copy of vpn lies under the new key and does not open here: a question.
    assert view["conflicts"] == [it.entry] and not _sent(it.signed_in), view
    kept = it.tab.do("keep_mine", confirm=True, bodies=True)
    for item in (it.entry, new):
        assert (f'sync.pending.waits_for_key {{"id":"{item}","folder":"{it.folder}","who":"admin.badge"}}'
                in kept["error"]), kept["error"]
    assert sorted(kept["view"]["dirty"]) == sorted([it.entry, new]) and not _sent(kept), kept
    # Typing on while it waits: on top of it, under the key it lies under.
    for item, value in ((it.entry, "typed on"), (new, "made on")):
        more = _edit(it.tab, item, value, bodies=True)
        assert _shown(more["view"], item) == value and not _sent(more), more
    view = it.reopen(bodies=True)
    assert _shown(view, it.entry) == "typed on" and _shown(view, new) == "made on", view
    assert not view["conflicts"] and not _sent(it.signed_in), view
    arrives()
    sent = it.tab.do("retry", bodies=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["conflicts"] == [], sent
    assert {_key_of(o) for o in _sent(sent)} == {new_dek}
    assert it.desk_value(it.entry) == "typed on" and it.desk_value(new) == "made on"


@pytest.mark.parametrize("way_out", ["keep", "the server's version"])
def test_who_may_only_read_now_keeps_what_she_typed_and_gets_a_way_out(team, way_out):
    """Alice typed while she could write in Ops; since then she only reads it.
    Her text is taken nowhere: it stays readable, she reads why and can save it
    in the safety file, until she takes the server's version herself."""
    it = team("alice")
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    _share_with_logged_member(it.url, it.laptop, it.alice_id, it.folder, "read")
    revocation.push_with_queued_revocations(it.laptop, _client(it.laptop, it.url))
    sent = it.tab.do("retry", bodies=True)
    if not sent["view"]["conflicts"]:
        sent = it.tab.do("retry", bodies=True)
    assert sent["view"]["dirty"] == sent["view"]["conflicts"] == [it.entry], sent
    assert _shown(sent["view"], it.entry) == "typed" and sent["keep_offered"], sent
    view = it.reopen()
    assert view["conflicts"] == [it.entry] and _shown(view, it.entry) == "typed", view
    if way_out == "the server's version":
        left = it.tab.do("use_server", confirm=True)
        assert left["error"] is None and left["view"]["dirty"] == [], left
        assert _shown(left["view"], it.entry) == "v1"
    else:
        kept = it.tab.do("keep_mine", confirm=True)
        assert _shown(kept["view"], it.entry) == "typed" and kept["view"]["dirty"] == [it.entry], kept
        assert it.entry in kept["error"] and "gives no write access" in kept["error"] and not _sent(kept), kept
        assert it.entry in [o["id"] for o in json.loads(it.tab.do("export_unsent")["downloads"][0])["objects"]]
    assert it.desk_value(it.entry) == "v1"


def test_a_delete_carries_the_servers_copy_and_nothing_typed(alone):
    """Red on the parent: the delete held what had been typed, sealed anew."""
    copy = dict(_server_object(alone.db, alone.entry))
    _edit(alone.tab, alone.entry, "typed secret", fail=REQUEST_LOST)
    gone = alone.tab.do("delete_entry", id=alone.entry, fail=REQUEST_LOST)
    assert gone["view"]["dirty"] == [alone.entry] and gone["view"]["entries"] == [], gone
    (file,) = alone.tab.do("export_unsent")["downloads"]
    assert [o["payload_hash"] for o in json.loads(file)["objects"]] == [copy["payload_hash"]], "queued with what was typed"
    assert alone.reopen()["entries"] == []
    sent = alone.tab.do("retry", bodies=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["entries"] == [], sent
    (out,) = _sent(sent)
    assert out["is_deleted"] and base64.b64decode(out["payload"]) == bytes(copy["payload"]), out
    assert out["parent_ref"] == copy["parent_ref"] and out["version"] > copy["version"]
    assert _server_object(alone.db, alone.entry)["is_deleted"]


def test_a_delete_uses_no_number_twice_with_other_bytes(team):
    """The request got lost; until the next one the folder got a new key, and
    with it the copy the delete carries: another content, another number."""
    it = team("alice")
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    lost = it.tab.do("delete_entry", id=it.entry, fail=REQUEST_LOST, bodies=True)
    it.remove_bob()
    gone = it.tab.do("retry", bodies=True)
    assert gone["error"] is None and gone["view"]["dirty"] == [], gone
    sent = {(o["version"], o["payload_hash"]) for step in (lost, gone) for o in _sent(step, it.entry)}
    assert len(sent) > 1 and len(sent) == len({number for number, _hash in sent}), sent


def test_what_i_typed_is_in_the_tree_when_its_folder_was_deleted(team):
    """Alice cannot bring the folder back: her texts wait here, and nobody
    found them, for the tree left out what lies in no folder."""
    it = team("alice")
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    new = it.tab.do("save_object", mode="entry", name="new", parent=it.folder, fields=_fields("typed too"), fail=REQUEST_LOST)
    waiting = set(new["view"]["dirty"])
    desk = _client(it.laptop, it.url)
    desk.pull()
    it.laptop.delete_node(it.folder)
    assert desk.push()["conflicts"] == []
    assert set(it.tab.do("retry")["view"]["dirty"]) == waiting and len(waiting) == 2
    assert waiting <= set(it.tab.do("tree")["data"])
    assert set(it.reopen()["dirty"]) == waiting <= set(it.tab.do("tree")["data"])


def test_an_item_never_sent_is_deleted_here_alone(alone):
    """Red on the parent: it was sent, with what was typed, to be deleted there."""
    made = alone.tab.do("save_object", mode="entry", name="draft", parent=alone.folder, fields=_fields("typed"),
                        die_at=1)  # queued, and the browser dies before the request
    assert made.get("died") and not made["calls"], made
    alone.tab.kill()
    (draft,) = alone.reopen(made["idb"])["dirty"]
    gone = alone.tab.do("delete_entry", id=draft, bodies=True)
    assert gone["error"] is None and gone["view"]["dirty"] == [], gone
    assert draft not in [e["id"] for e in gone["view"]["entries"]] and not _sent(gone), gone
    view = alone.reopen()
    assert view["dirty"] == [] and draft not in [e["id"] for e in view["entries"]], view
    assert all(o["id"] != draft for o in alone.db._storage["vault_objects"])


def test_sent_once_and_never_seen_again_it_is_deleted_on_the_server_too(alone):
    """The answer to the new item was lost: it may be there, so its delete is sent."""
    made = alone.tab.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("typed"),
                        fail=ANSWER_LOST)
    (item,) = made["view"]["dirty"]
    gone = alone.tab.do("delete_entry", id=item)
    if gone["error"] or gone["view"]["dirty"]:
        gone = alone.tab.do("retry")
    assert gone["error"] is None and gone["view"]["dirty"] == [] and gone["view"]["conflicts"] == [], gone
    assert _server_object(alone.db, item)["is_deleted"]


def test_a_folder_under_the_key_of_yesterday_is_moved_like_any_other(team):
    """Its unsent new name lies under the key before the admin's re-key; in
    another folder of the same shared one it is no change of the readers."""
    it = team("admin")
    sub, other = it.laptop.create_node("Sub", it.folder), it.laptop.create_node("Other", it.folder)
    _client(it.laptop, it.url).push()
    assert it.tab.do("refresh")["error"] is None
    it.tab.do("save_object", mode="folder", id=sub, name="Sub two", fail=REQUEST_LOST)
    now = it.remove_bob()
    waits = {"method": "POST", "path": "/api/sync", "mode": "before", "always": True}
    assert it.reopen(fail=waits)["dirty"] == [sub], it.signed_in
    moved = it.tab.do("save_object", mode="folder", id=sub, name="Sub two", parent=other, bodies=True)
    assert moved["error"] is None and moved["view"]["dirty"] == [], moved
    assert _key_of(_sent(moved, sub)[-1]) == now
    row = _server_object(it.db, sub)
    assert row["parent_ref"] == other


def test_an_item_moved_and_deleted_is_deleted_where_the_server_has_it(team):
    """An item of the team moved into a private folder and deleted before the
    move went out: the delete carries the team's copy and place, so it is
    allowed there, and says nothing of the other place."""
    it = team("admin")
    home = it.laptop.create_node("Own")
    _client(it.laptop, it.url).push()
    assert it.tab.do("refresh")["error"] is None
    item = it.entry
    copy = dict(_server_object(it.db, item))
    moved = it.tab.do("save_object", mode="entry", id=item, parent=home, fields=_fields("private words"), fail=REQUEST_LOST)
    assert moved["view"]["dirty"] == [item], moved
    it.tab.do("delete_entry", id=item, fail=REQUEST_LOST)
    it.reopen()
    sent = it.tab.do("retry", bodies=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    (out,) = _sent(sent)
    assert out["is_deleted"] and out["parent_ref"] == it.folder
    assert base64.b64decode(out["payload"]) == bytes(copy["payload"])
    assert _server_object(it.db, item)["is_deleted"]


def _bob_deleted(it, bob):
    reader_deletes(it.db, it.entry, bob, it.bob_id)


def _bob_wrote(it, bob):
    key = it.key(it.folder_key())
    _forge(it.db, bob, it.bob_id, dict(_server_object(it.db, it.entry)), key, key, it.folder_key(), it.folder)


@pytest.mark.parametrize("typed", [True, False])
@pytest.mark.parametrize("bobs, seen", [(_bob_deleted, True), (_bob_deleted, False), (_bob_wrote, True), (_bob_wrote, False)])
def test_my_delete_goes_above_a_copy_the_log_refuses_with_the_text_from_before_it(team, bobs, seen, typed):
    """Bob may only read there, so no device takes his copy. The server has it:
    his delete has the text of mine and may have its number, and ended mine
    here, while the item lived on. Not one byte of what he wrote goes out with
    my signature. (What he wrote is asked about, if I had not seen it.)"""
    it = team("admin")
    before = dict(_server_object(it.db, it.entry))
    bob = Vault(it.tmp / "bob")
    bob.unlock(PASSWORD)
    bobs(it, bob)
    bob.lock()
    if seen:
        view = it.tab.do("refresh")["view"]
        assert _shown(view, it.entry) == "v1" and view["dirty"] == [], view
    if typed:
        _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    gone = [it.tab.do("delete_entry", id=it.entry, fail=REQUEST_LOST)]
    assert it.reopen(bodies=True)["entries"] == []
    gone += [it.signed_in, it.tab.do("retry", bodies=True)]
    if bobs is _bob_wrote and not seen:
        assert gone[-1]["view"]["conflicts"] == [it.entry] and gone[-1]["view"]["entries"] == [], gone[-1]
        gone.append(it.tab.do("keep_mine", confirm=True, bodies=True))
    assert gone[-1]["error"] is None and gone[-1]["view"]["dirty"] == [] and gone[-1]["view"]["conflicts"] == [], gone[-1]
    row = _server_object(it.db, it.entry)
    assert row["is_deleted"] and row["signature_user_id"] == it.laptop.db.get_meta("user_id"), "the item lives on"
    out = [o for step in gone for o in _sent(step, it.entry)]
    assert out and {(o["parent_ref"], base64.b64decode(o["payload"])) for o in out} == {(it.folder, bytes(before["payload"]))}
    assert it.reopen()["entries"] == [] and it.signed_in["view"]["dirty"] == []


def test_my_delete_that_arrived_before_i_might_only_read_has_ended(team):
    """The answer to it was lost. The log takes no write of Alice since, but
    what the server has is her own delete: nothing waits here for good."""
    it = team("alice")
    lost = it.tab.do("delete_entry", id=it.entry, fail=ANSWER_LOST)
    assert lost["view"]["dirty"] == [it.entry] and _server_object(it.db, it.entry)["is_deleted"], lost
    _share_with_logged_member(it.url, it.laptop, it.alice_id, it.folder, "read")
    revocation.push_with_queued_revocations(it.laptop, _client(it.laptop, it.url))
    view = it.reopen()
    assert view["dirty"] == [] and view["conflicts"] == [] and view["entries"] == [], view


def _saved_under_a_key_of_its_own(it):
    """vpn's unsent text in a saved file, under the key before a re-key."""
    old = it.folder_key()
    _edit(it.tab, it.entry, "typed", fail=REQUEST_LOST)
    new = it.remove_bob()
    asked = it.tab.do("refresh")
    assert asked["view"]["dirty"] == [it.entry], asked["view"]
    (file,) = it.tab.do("export_unsent")["downloads"]
    body = json.loads(file)
    (row,) = [o for o in body["objects"] if o["id"] == it.entry]
    assert _key_of(row) == old and old in body["keys"], "the text lies under a key the file does not hold"
    it.tab.close()
    return file, old, new


def _no_longer_served(it, dek_id):
    """The server has the key no more: whoever does not hold it gets it from nobody."""
    rows = it.db._storage["vault_objects"]
    rows[:] = [o for o in rows if o["object_type"] != "dek_archive" and (
        dek_id not in (o["id"], o.get("parent_ref")) or o["object_type"] not in ("dek", "envelope"))]


def test_the_safety_file_opens_in_another_browser(team):
    """Red on the parent: the file named no key, and what lay under a key only
    this browser held stayed shut everywhere else. A new browser that takes
    the file shows the text before it sends it, and sends it under the key of now."""
    it = team("alice")
    file, old, new_dek = _saved_under_a_key_of_its_own(it)
    _no_longer_served(it, old)
    it.tab = it.open()  # another browser: nothing of the old one
    taken = it.tab.do("import_unsent", text=file, fail=REQUEST_LOST)
    assert taken["error"] is None and taken["view"]["dirty"] == [it.entry], taken
    view = it.reopen()
    assert view["dirty"] == [it.entry], view
    if view["conflicts"]:  # the file's base is not signed: the user answers
        assert view["conflicts"] == [it.entry]
        assert _shown(view, it.entry) == "typed", view
        sent = it.tab.do("keep_mine", confirm=True)
    else:
        assert _shown(view, it.entry) == "typed", view
        sent = it.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert _server_entry_dek(it.db, it.entry) == new_dek and it.desk_value(it.entry) == "typed"


def test_the_safety_file_asks_for_the_password_of_its_day(team):
    """Its keys are sealed under the password of the day it was saved. Without
    that one nothing is taken in, and the user reads why; with it the text is
    there and goes out."""
    it = team("admin")
    file, old, new_dek = _saved_under_a_key_of_its_own(it)
    change_keys(it.laptop, PASSWORD, NEW_PASSWORD)
    it.laptop.unlock(NEW_PASSWORD)
    _client(it.laptop, it.url).push()
    _no_longer_served(it, old)
    it.tab = it.open(password=NEW_PASSWORD)
    left = it.tab.do("import_unsent", text=file, confirm=True, cancel_password=True)
    assert 'sync.import_unsent_keys_left {"count":1}' in left["error"] and left["view"]["dirty"] == [], left
    taken = it.tab.do("import_unsent", text=file, confirm=True, takeover_password=PASSWORD, fail=REQUEST_LOST)
    assert taken["error"] is None and taken["view"]["dirty"] == [it.entry], taken
    read = it.tab.do("refresh")
    assert _shown(read["view"], it.entry) == "typed", read["view"]
    sent = it.tab.do("keep_mine" if read["view"]["conflicts"] else "retry", confirm=True)
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert _server_entry_dek(it.db, it.entry) == new_dek


def _new_password(it, meanwhile=lambda tab: None):
    """The desktop changes the account's password; the page signs in with it,
    finds its queue sealed under the old one, and gives it back."""
    change_keys(it.laptop, PASSWORD, NEW_PASSWORD)
    it.laptop.unlock(NEW_PASSWORD)
    _client(it.laptop, it.url).push()
    it.tab = WebTab(it.url, it.tmp / "after.log", it.tab.close())
    it.tabs.append(it.tab)
    signed_in = it.tab.do("login", username="admin", password=NEW_PASSWORD)
    assert signed_in["error"] is None and signed_in["view"]["set_aside"], signed_in
    meanwhile(it.tab)
    return it.tab.do("restore_set_aside", password=PASSWORD, bodies=True)


def test_after_a_password_change_what_was_sent_is_still_known(alone):
    """The server had taken "first" and the answer was lost; "second" was typed
    on top; then the password was changed. Red on the parent: the queue came
    back without what had been sent, and my own text was asked about as a
    colleague's."""
    _edit(alone.tab, alone.entry, "first", fail=ANSWER_LOST)
    before = _server_object(alone.db, alone.entry)["version"]
    _edit(alone.tab, alone.entry, "second", fail=REQUEST_LOST)
    back = _new_password(alone)
    assert back["error"] is None and back["view"]["dirty"] == [] and back["view"]["conflicts"] == [], back
    assert _shown(back["view"], alone.entry) == "second"
    assert _server_object(alone.db, alone.entry)["version"] == before + 1
    assert alone.desk_value() == "second"


def test_after_a_password_change_an_open_question_is_still_open(alone):
    """Red on the parent: the queue came back without its question."""
    _edit(alone.tab, alone.entry, "mine", fail=REQUEST_LOST)
    alone.desk_edit("theirs")
    assert alone.tab.do("refresh")["view"]["conflicts"] == [alone.entry]
    back = _new_password(alone)
    assert back["view"]["conflicts"] == [alone.entry] and back["view"]["dirty"] == [alone.entry], back
    assert _shown(back["view"], alone.entry) == "mine" and not _sent(back), back
    kept = alone.tab.do("keep_mine", confirm=True)
    assert kept["error"] is None and kept["view"]["dirty"] == [], kept
    assert alone.desk_value() == "mine"


def test_after_a_password_change_the_question_still_knows_what_mine_was_made_on(alone):
    """The server says again, whole, what mine was made on: there is nothing
    left to ask. A question that came back without that copy stays for good."""
    before = alone.desk_texts()
    _edit(alone.tab, alone.entry, "mine", fail=REQUEST_LOST)
    alone.desk_edit("theirs")
    assert alone.tab.do("refresh")["view"]["conflicts"] == [alone.entry]
    assert _new_password(alone)["view"]["conflicts"] == [alone.entry]
    alone.desk_same_text(before)
    asked = alone.tab.do("refresh")
    assert asked["error"] is None and asked["view"]["conflicts"] == [], asked
    sent = alone.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert alone.desk_value() == "mine"


def test_a_text_older_than_the_one_typed_since_goes_into_a_file(alone):
    """Both were typed, one before the password change and one after it. The
    page said "restored" and the older one was nowhere."""
    _edit(alone.tab, alone.entry, "before", fail=REQUEST_LOST)
    restored = _new_password(alone, lambda tab: _edit(tab, alone.entry, "after", fail=REQUEST_LOST))
    assert "sync.set_aside_in_file" in restored["error"] and restored["view"]["set_aside"] == [], restored
    assert _shown(restored["view"], alone.entry) == "after" and restored["view"]["dirty"] == []
    (file,) = restored["downloads"]
    given = alone.tab.do("import_unsent", text=file)
    assert given["error"] is None and given["view"]["conflicts"] == [alone.entry], given
    assert _shown(alone.tab.do("refresh")["view"], alone.entry) == "before"


def test_the_server_went_back_and_what_i_sent_goes_up_again(alone):
    """The server took my text, no pull came, and the server was restored to an
    older day: the text goes up again. A colleague's text under the number mine
    had is another text, so it is a question."""
    rows = alone.db._storage["vault_objects"]
    day = [dict(o) for o in rows]
    for theirs in (None, "theirs"):
        value = f"typed over {theirs}"
        saved = _edit(alone.tab, alone.entry, value, fail=NO_PULL)
        assert saved["view"]["dirty"] == [alone.entry], saved
        rows[:] = [dict(o) for o in day]
        if theirs:
            alone.desk_edit(theirs)
        view = alone.reopen()
        assert _shown(view, alone.entry) == value and view["dirty"] == [alone.entry], view
        assert view["conflicts"] == ([alone.entry] if theirs else []), view
        sent = alone.tab.do("keep_mine" if theirs else "retry", confirm=True)
        assert sent["error"] is None and sent["view"]["dirty"] == [], sent
        assert alone.desk_value() == value
        day = [dict(o) for o in rows]


def test_the_browser_killed_at_every_write_of_a_send_under_a_new_key(team):
    """Two texts wait, the admin gives the folder a new key, and the browser dies
    at each write of the sign-in and of the Retry in turn: between the pull and
    what it settles, before a request, between the two. Both texts are there
    after each, nothing is asked, and each is on the server once."""
    it = team("alice")
    other = it.make("other", it.folder, "o1")
    rounds = 0
    for step in range(30):
        _edit(it.tab, it.entry, f"one {step}", fail=REQUEST_LOST)
        _edit(it.tab, other, f"two {step}", fail=REQUEST_LOST)
        before = [_server_object(it.db, i)["version"] for i in (it.entry, other)]
        idb = it.tab.close()
        if step == 0:
            it.remove_bob()  # the texts of the first round lie under the old key
            before = [_server_object(it.db, i)["version"] for i in (it.entry, other)]
        died = False
        for action in ("login", "retry"):
            tab = it.tab = WebTab(it.url, it.tmp / f"cut{len(it.tabs)}.log", idb)
            it.tabs.append(tab)
            if action == "retry":
                tab.do("login", username="alice", password=PASSWORD)
            cut = (tab.do("login", username="alice", password=PASSWORD, die_at=step) if action == "login"
                   else tab.do("retry", die_at=step))
            if cut.get("died"):
                died, idb = True, cut["idb"]
                tab.kill()
            else:
                idb = tab.close()
        it.tab = it.open(idb)
        view = it.signed_in["view"]
        assert view["conflicts"] == [], (step, view)
        assert (_shown(view, it.entry), _shown(view, other)) == (f"one {step}", f"two {step}"), (step, view)
        sent = it.tab.do("retry")
        assert sent["error"] is None and sent["view"]["dirty"] == [], (step, sent)
        assert [_server_object(it.db, i)["version"] for i in (it.entry, other)] == [v + 1 for v in before], step
        assert (it.desk_value(it.entry), it.desk_value(other)) == (f"one {step}", f"two {step}")
        rounds += 1
        if not died:
            break
    assert rounds > 4, rounds


def test_the_browser_killed_while_the_servers_version_is_taken(alone):
    """Within "use the server's version": the question as it was, or their text."""
    for step in range(30):
        _edit(alone.tab, alone.entry, f"mine {step}", fail=REQUEST_LOST)
        alone.desk_edit(f"theirs {step}")
        assert alone.tab.do("refresh")["view"]["conflicts"] == [alone.entry]
        taken = alone.tab.do("use_server", die_at=step)
        if not taken.get("died"):
            assert _shown(taken["view"], alone.entry) == f"theirs {step}" and taken["view"]["dirty"] == [], taken
            break
        alone.tab.kill()
        view = alone.reopen(taken["idb"])
        asked = view["conflicts"] == [alone.entry]
        assert _shown(view, alone.entry) == (f"mine {step}" if asked else f"theirs {step}"), (step, view)
        assert view["dirty"] == view["conflicts"], (step, view)
        if asked:
            assert alone.tab.do("use_server")["view"]["dirty"] == []
    assert step > 0


def test_the_browser_killed_at_every_write_of_a_password_change(alone):
    """The text is there under whichever password the server knows, at once or
    given back with the old one."""
    password, step = PASSWORD, 0
    for step in range(40):
        value, new = f"typed {step}", f"password-number-{step}-of-many"
        saved = _edit(alone.tab, alone.entry, value, fail=REQUEST_LOST)
        assert saved["view"]["dirty"] == [alone.entry], saved
        cut = alone.tab.do("change_password", password=password, new_password=new, die_at=step)
        idb = cut["idb"] if cut.get("died") else alone.tab.close()
        alone.tab.kill()
        for known in (new, password):
            alone.tab = WebTab(alone.url, alone.tmp / f"pw{len(alone.tabs)}.log", idb)
            alone.tabs.append(alone.tab)
            signed_in = alone.tab.do("login", username="admin", password=known, old_password=password)
            if signed_in["error"] is None and signed_in["view"]["userId"]:
                break
            idb = alone.tab.close()
        else:
            pytest.fail(f"no password signs in after write {step}: {signed_in}")
        back = signed_in
        if signed_in["view"]["set_aside"]:
            back = alone.tab.do("restore_set_aside", password=password)
        assert _shown(back["view"], alone.entry) == value and back["view"]["conflicts"] == [], (step, back)
        sent = alone.tab.do("retry")
        assert sent["error"] is None and sent["view"]["dirty"] == [], (step, sent)
        assert _shown(sent["view"], alone.entry) == value, (step, sent)
        password = known
        if not cut.get("died"):
            break
    assert step > 2
