"""The sender alone gives an unsent edit its number, its key and its place
(package 3.2, part B2; vault/sync_send.py, vault/sync_collect.py).

Looked at here is the request: nobody finds a text in it that was not typed for
him, and no delete carries what was typed. An edit whose key is not here, or
whose folder belongs to other readers now, stays on the device, readable, and is
named.
"""

from __future__ import annotations

import base64

import pytest
from nacl.exceptions import CryptoError

from sezam import cli
from sezam.crypto.aead import BlobKind, decrypt, encrypt_dek_wrap
from sezam.models import ulid_to_bytes
from sezam.vault import outbox, pending_states, revocation
from sezam.vault.misplaced import SEALED_FOR_OTHERS, header_key
from sezam.vault.sync_client import SyncClient
from sezam.vault.team_log_local import TeamLogMismatch
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_r2_launder import _new_desktop


def _typed(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _parts(obj):
    """[(sealed blob, its kind)] of a folder's or item's object, from a request or the server."""
    payload = obj["payload"]
    payload = base64.b64decode(payload) if isinstance(payload, str) else bytes(payload)
    if obj["object_type"] == "node":
        return [(payload, BlobKind.NODE_META)]
    size = int.from_bytes(payload[:4], "big")
    return [(payload[4:4 + size], BlobKind.ENTRY_META), (payload[4 + size:], BlobKind.ENTRY_DATA)]


def _opened(obj, key):
    """What ``key`` opens of a sent object, b"" when nothing."""
    out = b""
    for blob, kind in _parts(obj):
        for version in (obj["version"], obj["version"] - 1):
            try:
                out += decrypt(blob, key, ulid_to_bytes(obj["id"]), version, kind)
            except CryptoError:
                continue
    return out


@pytest.fixture
def requests(monkeypatch):
    """Every folder and item in a request of any device, as it was sent."""
    sent, send = [], SyncClient._send_push

    def recorded(self, objects, *args, **kwargs):
        sent.extend(dict(o) for o in objects if o["object_type"] in ("node", "entry"))
        return send(self, objects, *args, **kwargs)

    monkeypatch.setattr(SyncClient, "_send_push", recorded)
    return sent


def _unsent(vault):
    return outbox.queued_ids(vault.db, "entries") | outbox.queued_ids(vault.db, "nodes")


def _held(vault, url, item):
    return next((o for o in _client(vault, url)._fetch_pull_pages(0, full_resync=True)["objects"]
                 if o["id"] == item), None)


def _row(vault, item, table="entries"):
    return dict(vault.db.fetchone(f"SELECT * FROM {table} WHERE id = ?", (item,)))


def _value(vault, item):
    return vault.get_field_value(item, "password")


class Team:
    """Ops, shared with Bob (writes) and Carol (reads), holds Bob's x and Sub; Mine is the admin's own.
    ``second`` is another desktop of the admin."""

    def __init__(self, url, tmp_path):
        self.url, self.tmp_path = url, tmp_path
        self.admin = _vault(tmp_path / "admin", "admin")
        self.ops, self.mine = self.admin.create_node("Ops"), self.admin.create_node("Mine")
        cli._server_connect_flow(url, self.admin, PASSWORD)
        for name in ("bob", "carol"):
            member_id, vault = _logged_member(url, tmp_path, self.admin, name, keep=True)
            setattr(self, name, vault)
            setattr(self, f"{name}_id", member_id)
        _share_with_logged_member(url, self.admin, self.bob_id, self.ops, "write")
        _share_with_logged_member(url, self.admin, self.carol_id, self.ops, "read")
        self.sub = self.admin.create_node("Sub", parent_id=self.ops)
        self.own = self.admin.create_entry(self.mine, "own", _typed("mine alone"))
        self.client = _client(self.admin, url)
        assert self.client.push()["conflicts"] == []
        self.bobs = _client(self.bob, url)
        self.bobs.pull()
        self.x = self.bob.create_entry(self.ops, "x", _typed("v1"))
        assert self.bobs.push()["conflicts"] == []
        self.client.pull()
        self.second, self.second_client = _new_desktop(url, tmp_path, "second")

    def key(self, vault, folder):
        key_id, key = vault.dek_mgr.get_dek_for_node(folder)
        return key_id, bytes(key)


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    url, _db = server
    t = Team(url, tmp_path)
    yield t
    for vault in (t.admin, t.second, t.bob, t.carol):
        vault.lock()


# ---- step 3: the place is still of the same area ----


def test_private_text_does_not_go_to_the_readers_the_folder_above_got_meanwhile(team, requests):
    """Typed in my new folder Box, while my other desktop, which does not know Box,
    gives Mine, the folder above it, to Carol. It went out sealed for her, on the next push."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine)
    typed = t.admin.create_entry(box, "typed", _typed("typed for me alone"))
    t.admin.update_entry(t.own, fields=_typed("typed on"))  # directly in Mine: as before, until step 4.2
    _share_with_logged_member(t.url, t.second, t.carol_id, t.mine, "read")
    t.client.pull()
    requests.clear()
    result = t.client.push()

    carols = _client(t.carol, t.url)
    carols.pull()
    theirs = t.key(t.carol, t.mine)[1]
    assert not [o["id"] for o in requests if b"typed" in _opened(o, theirs) and o["id"] == typed]
    assert _held(t.admin, t.url, typed) is None and typed in _unsent(t.admin)
    assert result["reseal_waits"][typed] == SEALED_FOR_OTHERS
    assert _value(t.admin, typed) == "typed for me alone"
    assert typed not in {e["id"] for n in t.carol.list_nodes() for e in t.carol.list_entries(n["id"])}


# ---- steps 4 and 5: today's key, the next number, the whole text sealed once ----


@pytest.mark.parametrize("pulled_first", [False, True])
def test_the_new_key_of_the_folder_is_given_by_the_sender_in_one_push(team, requests, pulled_first):
    """Bob changes x and makes a new item offline; the admin removes Carol.
    Sent before Bob knows that, the server refuses it, and the next round of
    the same push seals it for who reads Ops now."""
    t = team
    t.bob.update_entry(t.x, fields=_typed("bobs change"))
    new = t.bob.create_entry(t.ops, "bobs new", _typed("bobs new value"))
    typed = {i: _row(t.bob, i) for i in (t.x, new)}
    old_id, old = t.key(t.bob, t.ops)
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    requests.clear()
    if pulled_first:
        t.bobs.pull()
        assert {i: _row(t.bob, i) for i in typed} == {
            i: {**row, **{k: _row(t.bob, i)[k] for k in ("base_version", "base_hash")}} for i, row in typed.items()}
    result = t.bobs.push()

    new_id, now = t.key(t.bob, t.ops)
    assert new_id != old_id and result["conflicts"] == [] and "reseal_waits" not in result
    if pulled_first:
        assert not [o["id"] for o in requests if b"bobs" in _opened(o, old)]
    assert sorted(o["id"] for o in requests if b"bobs" in _opened(o, now)) == sorted((t.x, new))  # each once
    for item in (t.x, new):
        assert b"bobs" in _opened(_held(t.admin, t.url, item), now)
        assert header_key(_row(t.bob, item)["encrypted_meta"]) == new_id
    assert _unsent(t.bob) == set() and t.bobs.get_pull_conflicts() == []
    t.client.pull()
    assert (_value(t.admin, t.x), _value(t.admin, new)) == ("bobs change", "bobs new value")


def test_everything_that_waits_goes_out_once(team, requests, monkeypatch):
    """All that can wait on a desktop at once: a changed item, one whose answer
    was lost, a deleted one, a private one, and a new folder with a new item in
    it and one that was moved there. The admin removes Carol meanwhile. One pull
    and one push: each went out once, all of it is on the server, and nobody is
    asked. (tests/test_phone_unsent_edit.py and test_web_sender.py: the same.)"""
    t = team
    mine = t.bob.create_personal_folder("Bobs own")
    changed, lost, moved, gone = (t.bob.create_entry(t.ops, name, _typed("old"))
                                  for name in ("changed", "lost", "moved", "gone"))
    private = t.bob.create_entry(mine, "private", _typed("old"))
    assert t.bobs.push()["conflicts"] == []
    requests.clear()
    send = t.bobs._send_push

    def no_answer(*args, **kwargs):
        send(*args, **kwargs)
        raise ConnectionError("no answer")

    t.bob.update_entry(lost, fields=_typed("answer lost"))
    with monkeypatch.context() as cut:
        cut.setattr(t.bobs, "_send_push", no_answer)
        with pytest.raises(ConnectionError):
            t.bobs.push()
    for item, value in ((changed, "changed"), (private, "private"), (gone, "typed and then deleted")):
        t.bob.update_entry(item, fields=_typed(value))
    t.bob.delete_entry(gone)
    folder = t.bob.create_node("New folder", parent_id=t.ops)
    t.bob.move_entry(moved, folder)
    new = t.bob.create_entry(folder, "new", _typed("new"))
    waited = {changed, lost, moved, gone, private, folder, new}
    assert _unsent(t.bob) == waited
    revocation.revoke_member(t.admin, t.client, t.carol_id)

    assert [o["id"] for o in requests].count(lost) == 2, "Bob's request and the admin's new key"
    requests.clear()
    t.bobs.pull()
    assert _unsent(t.bob) == waited - {lost}
    result = t.bobs.push()
    assert result["conflicts"] == [] and "reseal_waits" not in result and t.bobs.get_pull_conflicts() == []
    assert _unsent(t.bob) == set() and sorted(o["id"] for o in requests) == sorted(waited - {lost})
    texts = {changed: "changed", lost: "answer lost", moved: "old", new: "new"}
    now = t.key(t.bob, t.ops)[0]
    t.client.pull()
    for item, value in texts.items():
        assert _value(t.bob, item) == _value(t.admin, item) == value
        assert {header_key(blob) for blob, _kind in _parts(_held(t.admin, t.url, item))} == {now}
    assert t.admin.read_entry(moved)["node_id"] == t.admin.read_entry(new)["node_id"] == folder
    assert _held(t.admin, t.url, gone)["is_deleted"] and _value(t.bob, private) == "private"


def test_the_note_of_the_key_an_item_was_left_on_goes_when_it_gets_another(team):
    """A re-key that could not seal an item notes its old key, and the item is read under the key noted."""
    t = team
    t.bob.update_entry(t.x, fields=_typed("bobs change"))
    old_id = t.key(t.bob, t.ops)[0]
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    t.bobs.pull()
    t.bob.db.execute("UPDATE entries SET dek_id = (SELECT id FROM deks WHERE id = ?) WHERE id = ?", (old_id, t.x))
    assert _row(t.bob, t.x)["dek_id"] == old_id and _value(t.bob, t.x) == "bobs change"
    assert t.bobs._push()["conflicts"] == []  # no pull has written the row anew yet
    assert header_key(_row(t.bob, t.x)["encrypted_meta"]) != old_id and _row(t.bob, t.x)["dek_id"] is None
    assert _value(t.bob, t.x) == "bobs change"
    t.bobs.pull()
    assert _unsent(t.bob) == set() and _value(t.bob, t.x) == "bobs change"


def _without_key(vault, key_id):
    """As if this device had not got key ``key_id`` yet; the answer brings it."""
    db, named = vault.db, ulid_to_bytes(key_id)
    db.execute("DROP TRIGGER IF EXISTS key_store_no_delete")
    kept = {place: [tuple(r) for r in db.fetchall(f"SELECT * FROM {place}")]
            for place in (f"key_store WHERE id = '{key_id}'", "dek_archive")}  # an archive has an id of its own
    foreign = db.get_meta_json("foreign_dek_ids") or []
    wraps = [(t, tuple(r)) for t in ("deks", "access_envelopes") for r in db.fetchall(
        f"SELECT encrypted_dek, id FROM {t} WHERE {'id' if t == 'deks' else 'dek_id'} = ?", (key_id,))]
    assert next(iter(kept.values())) and wraps

    def put(rows, wrapped, foreign_ids):
        with db.transaction(immediate=True):
            db.set_meta_json("foreign_dek_ids", foreign_ids)
            for place in kept:
                db.execute(f"DELETE FROM {place}")
                for row in rows.get(place, []):
                    db.execute(f"INSERT INTO {place.split()[0]} VALUES ({','.join('?' * len(row))})", row)
            for table, (wrap, row_id) in wraps:
                db.execute(f"UPDATE {table} SET encrypted_dek = ? WHERE id = ?", (wrapped or wrap, row_id))
        vault.dek_mgr._forget_cached(key_id)

    put({}, encrypt_dek_wrap(bytes(32), bytes(32), named, named), [*foreign, key_id])
    return lambda: put(kept, None, foreign)


def test_a_pulled_move_seals_nothing_that_was_typed(team, requests):
    """My other desktop takes Sub out of Ops into Mine; typed here meanwhile: an item in Sub, a name of a folder in it."""
    t = team
    deep, inside = t.admin.create_node("Deep", parent_id=t.sub), t.admin.create_entry(t.sub, "inside", _typed("v1"))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.admin.rename_node(deep, "Deep, typed")
    t.admin.update_entry(inside, fields=_typed("typed"))
    here = _row(t.admin, deep, "nodes"), _row(t.admin, inside)
    t.second.move_node(t.sub, t.mine)
    assert t.second_client._push()["conflicts"] == []
    t.client.pull()
    assert t.admin.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t.sub,))["parent_id"] == t.mine
    for before, now in zip(here, (_row(t.admin, deep, "nodes"), _row(t.admin, inside))):
        assert [now[k] for k in ("version", "encrypted_meta")] == [before[k] for k in ("version", "encrypted_meta")]
    assert {c["id"] for c in t.client.get_pull_conflicts()} == {deep, inside}  # both are under the key of Mine there
    assert (t.admin.read_node(deep)["name"], _value(t.admin, inside)) == ("Deep, typed", "typed")


def test_what_a_pulled_move_leaves_at_home_takes_along_what_was_typed_as_it_lies(team, requests):
    """My other desktop removes Carol and takes Box out of Ops into Dave's folder; it does not know Inner in it.
    Inner goes back into Ops, under its new key, and what was typed in it gets that key when it is sent."""
    t = team
    dave_id, dave = _logged_member(t.url, t.tmp_path, t.admin, "dave", keep=True)
    dave.lock()
    daves = t.admin.create_node("Dave's", parent_id=t.admin.db.get_meta("root_node_id"))
    box = t.admin.create_node("Box", parent_id=t.ops)
    assert t.client.push()["conflicts"] == []
    _share_with_logged_member(t.url, t.admin, dave_id, daves, "read")
    t.second_client.pull()
    inner = t.admin.create_node("Inner", parent_id=box)
    item = t.admin.create_entry(inner, "item", _typed("v1"))
    assert t.client.push()["conflicts"] == []
    t.admin.update_entry(item, fields=_typed("typed"))
    before, old = _row(t.admin, item), t.key(t.admin, t.ops)[1]
    t.second_client.pull = lambda: {"pulled": 0}
    revocation.revoke_member(t.second, t.second_client, t.carol_id)
    t.second.move_node(box, daves)
    assert t.second_client._push()["conflicts"] == []
    t.client.pull()
    assert _row(t.admin, inner, "nodes")["parent_id"] == t.ops
    assert [_row(t.admin, item)[k] for k in ("version", "encrypted_data")] == [before[k] for k in ("version", "encrypted_data")]
    requests.clear()
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    [sent] = [o for o in requests if o["id"] == item]
    assert b"typed" in _opened(sent, t.key(t.admin, t.ops)[1])
    assert not _opened(sent, old) and not _opened(sent, t.key(t.admin, daves)[1])
    assert _value(t.admin, item) == "typed"


@pytest.mark.parametrize("here", ["key_missing", "folder_still_on_the_old_key", "text_does_not_open"])
def test_nothing_goes_out_under_the_key_a_removed_member_holds(team, requests, here):
    """The log says that Ops has a new key. That this device cannot use it, that
    its folder is still bound to the old one, or that the text does not open here
    is a reason to wait, never one to send it as it lies."""
    t = team
    t.bob.update_entry(t.x, fields=_typed("bobs change"))
    new = t.bob.create_entry(t.ops, "bobs new", _typed("bobs new value"))
    old_id, _old = t.key(t.bob, t.ops)
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    t.bobs.pull()
    new_id, _now = t.key(t.bob, t.ops)
    back = _without_key(t.bob, old_id if here == "text_does_not_open" else new_id)
    if here == "folder_still_on_the_old_key":
        t.bob.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (old_id, t.ops))
    requests.clear()
    before = {i: _row(t.bob, i) for i in (t.x, new)}
    result = t.bobs.push()
    assert not [o["id"] for o in requests if header_key(_parts(o)[0][0]) == old_id]
    assert set(result["reseal_waits"]) == {t.x, new} <= _unsent(t.bob) and result["conflicts"] == []
    assert {i: _row(t.bob, i) for i in before} == before
    if here != "text_does_not_open":
        assert all(t.client._user_id in why for why in result["reseal_waits"].values()), result["reseal_waits"]
        assert (_value(t.bob, t.x), _value(t.bob, new)) == ("bobs change", "bobs new value")

    back()
    result = t.bobs.push()
    assert _unsent(t.bob) == set() and "reseal_waits" not in result and result["conflicts"] == []
    t.client.pull()
    assert (_value(t.admin, t.x), _value(t.admin, new)) == ("bobs change", "bobs new value")
    assert header_key(_parts(_held(t.admin, t.url, new))[0][0]) == new_id


def test_only_the_log_is_here_so_nothing_goes_until_the_pull_brings_the_key(team, requests):
    """Bob's device has read that Ops has a new key, and nothing else. It sent
    both under the old one, which the server refused; now it asks for nothing
    that has to be refused, and the pull of the same push brings the key."""
    t = team
    t.bob.update_entry(t.x, fields=_typed("bobs change"))
    new = t.bob.create_entry(t.ops, "bobs new", _typed("bobs new value"))
    old_id, _old = t.key(t.bob, t.ops)
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    t.bobs._refresh_team_log()
    requests.clear()
    result = t.bobs.push()
    assert not [o["id"] for o in requests if header_key(_parts(o)[0][0]) == old_id]
    _new_id, now = t.key(t.bob, t.ops)
    assert sorted(o["id"] for o in requests if b"bobs" in _opened(o, now)) == sorted((t.x, new))
    assert _unsent(t.bob) == set() and "reseal_waits" not in result and result["conflicts"] == []


def test_a_new_folder_that_waits_keeps_back_what_lies_in_it(team, requests):
    """The name of my new Box lies under Mine's key, which is not here now. What
    is in Box has Box's own key; sent alone, the server refused it for want of its folder."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine)
    inner = t.admin.create_node("Inner", parent_id=box)
    typed = t.admin.create_entry(inner, "typed", _typed("in the new folder"))
    keys = {t.key(t.admin, folder)[0] for folder in (box, inner)}
    objects = []
    send = SyncClient._send_push

    def recorded(self, sent, *args, **kwargs):
        objects.extend(o["id"] for o in sent)
        return send(self, sent, *args, **kwargs)

    back = _without_key(t.admin, t.key(t.admin, t.mine)[0])
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SyncClient, "_send_push", recorded)
        result = t.client.push()
    assert set(result["reseal_waits"]) == {box, inner, typed} <= _unsent(t.admin) and result["conflicts"] == []
    assert not {box, inner, typed, *keys} & set(objects)
    assert _value(t.admin, typed) == "in the new folder"

    back()
    result = t.client.push()
    assert result["conflicts"] == [] and "reseal_waits" not in result and _unsent(t.admin) == set()
    t.second_client.pull()
    assert _value(t.second, typed) == "in the new folder"


@pytest.mark.parametrize("number", ["free", "taken"])
def test_while_the_log_is_refused_the_teams_text_lies_as_it_was_typed(team, requests, number):
    """Only my own tree goes out then; what I typed for others gets no key and no number."""
    t = team
    mine = t.bob.create_personal_folder("mine")
    assert t.bobs.push()["conflicts"] == []
    t.bob.update_entry(t.x, fields=_typed("for the team"))
    if number == "free":
        revocation.revoke_member(t.admin, t.client, t.carol_id)
        t.bobs.pull()
    else:  # the admin wrote it too, and Bob kept his own: the next number is the sender's to give
        t.admin.update_entry(t.x, fields=_typed("theirs"))
        t.client.push()
        t.bobs.pull()
        t.bobs.resolve_conflict(t.x, "local")
        assert _row(t.bob, t.x)["version"] == _row(t.bob, t.x)["base_version"]
    own = t.bob.create_entry(mine, "own", _typed("for me"))
    with t.bob.db.transaction(immediate=True):
        t.bob.db.execute("UPDATE team_log SET hash = ? WHERE seq = (SELECT MAX(seq) FROM team_log)", ("00" * 32,))
    before = _row(t.bob, t.x)
    requests.clear()
    with pytest.raises(TeamLogMismatch):
        t.bobs.push()
    assert {o["id"] for o in requests} == {own}
    assert _row(t.bob, t.x) == before and _value(t.bob, t.x) == "for the team"


@pytest.mark.parametrize("carol", ["stays", "removed"])
def test_while_the_log_is_refused_nothing_goes_out_under_the_key_of_the_folder_it_came_from(team, requests, carol):
    """The admin role is Bob's now. His other desktop took Sub out of Ops into his own tree, the only one that
    goes out while the log is refused. What he typed in Sub lies under the key of Ops: Carol has it, removed or not."""
    t = team
    hand_over_admin(t.admin, t.client, t.bob_id, lambda _fingerprint: True)
    t.bobs.pull()
    mine = t.bob.create_personal_folder("mine")
    assert t.bobs.push()["conflicts"] == []
    other = _vault(t.tmp_path / "other", "bob")
    cli._server_connect_flow(t.url, other, PASSWORD)
    others = _client(other, t.url)
    others.pull()
    old = t.key(t.bob, t.ops)[1]
    typed = t.bob.create_entry(t.sub, "typed", _typed("typed in Sub"))
    own = t.bob.create_entry(mine, "own", _typed("typed in mine"))
    if carol == "removed":
        revocation.revoke_member(other, others, t.carol_id)
    other.move_node(t.sub, mine)
    assert others.push()["conflicts"] == []
    other.lock()
    t.bobs.pull()
    assert t.bob.read_node(t.sub)["parent_id"] == mine
    with t.bob.db.transaction(immediate=True):
        t.bob.db.execute("UPDATE team_log SET hash = ? WHERE seq = (SELECT MAX(seq) FROM team_log)", ("00" * 32,))
    before = _row(t.bob, typed)
    requests.clear()
    with pytest.raises(TeamLogMismatch):
        t.bobs.push()
    assert own in {o["id"] for o in requests} and not [o["id"] for o in requests if _opened(o, old)]
    assert _row(t.bob, typed) == before and _value(t.bob, typed) == "typed in Sub"


def lose_the_new_key(patch):
    """Every request with a new folder key is lost: the re-key waits here."""
    send = SyncClient._send_push

    def lost(self, objects, *args, **kwargs):
        if any(o["object_type"] == "dek" for o in objects):
            raise ConnectionError("the request was lost")
        return send(self, objects, *args, **kwargs)

    patch.setattr(SyncClient, "_send_push", lost)


def test_what_is_typed_beside_a_waiting_new_key_goes_with_that_key(team, requests):
    """Carol is removed; the request with the folder's new key was lost. The log still names the old key, which
    she has, as the folder's. What is typed into the folder now goes out with the new one."""
    t = team
    old_id, old = t.key(t.admin, t.ops)
    with pytest.MonkeyPatch.context() as patch:
        lose_the_new_key(patch)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(t.admin, t.client, t.carol_id)
        new_id, now = t.key(t.admin, t.ops)
        assert new_id != old_id and pending_states.rekey_batch(t.admin.db)["object_ids"]
        beside = t.admin.create_entry(t.ops, "beside", _typed("typed beside it"))
        t.admin.update_entry(t.own, fields=_typed("typed on"))
        before = _row(t.admin, beside)
        with pytest.raises(ConnectionError):  # lost once more
            t.client.push()
        assert _row(t.admin, beside) == before and header_key(before["encrypted_meta"]) == new_id
    requests.clear()
    result = t.client.push()
    assert result["conflicts"] == [] and "reseal_waits" not in result and _unsent(t.admin) == set()
    assert not [o["id"] for o in requests if b"typed" in _opened(o, old)]
    assert b"typed beside it" in _opened(_held(t.admin, t.url, beside), now)


def test_the_key_change_after_keep_mine_goes_above_the_copy_kept_over(team, requests):
    """'Keep mine' leaves the number as it is. The new key of the folder, which
    numbers what it seals itself, takes one above the copy the change builds on."""
    t = team
    t.admin.update_entry(t.x, fields=_typed("mine"))
    t.admin.rename_node(t.sub, "Sub mine")
    for value in ("theirs", "theirs again"):
        t.bob.update_entry(t.x, fields=_typed(value))
        t.second.rename_node(t.sub, f"Sub {value}")
        assert t.bobs.push()["conflicts"] == [] == t.second_client.push()["conflicts"]
    t.client.pull()
    for item, table in ((t.x, "entries"), (t.sub, "nodes")):
        t.client.resolve_conflict(item, "local")
        assert (_row(t.admin, item, table)["version"], _row(t.admin, item, table)["base_version"]) == (2, 3)
    requests.clear()
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    assert {o["version"] for o in requests if o["id"] in (t.x, t.sub)} == {4}
    assert t.client.push()["conflicts"] == [] and t.client.get_pull_conflicts() == []
    assert _held(t.admin, t.url, t.x)["version"] == _held(t.admin, t.url, t.sub)["version"] == 4
    t.bobs.pull()
    assert _value(t.bob, t.x) == "mine"
    assert "Sub mine" in {n["name"] for n in t.bob.list_nodes(t.ops)}
