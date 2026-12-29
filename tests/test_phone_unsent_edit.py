"""Package 3.2: what is typed on the phone, until a pull has brought it back.

The phone gives an unsent text its number, key and signature when it sends it,
and only a pull ends it. So a cut anywhere leaves one state, "unsent", and the
next synchronisation goes on from there. Each rule by itself:
mobile/test/phone_unsent_edit_test.dart; here the whole way, with a server, a
desktop that is somebody else, and a look at what the phone's requests hold.
"""

from __future__ import annotations

import base64
import copy

import pytest

from sezam import key_vouchers
from sezam.crypto.aead import BlobKind
from sezam.vault import revocation
from sezam.vault.sealed import open_sealed
from tests.phone_device import PhoneDevice
from tests.test_cross_client_password_change import _phone as _flutter_test
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _share_with_logged_member,
    server,
)
from tests.test_r13_r2_launder import _team
from tests.test_r13_r2_launder_phone import _needs_flutter  # noqa: F401  (autouse)
from tests.test_r13_restore_requeued_rekey import _restored
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _server_object


def _password(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def sealed(kind, payload):
    """(the key's id, the envelope, its kind) of each envelope of a payload."""
    payload = bytes(payload)
    cut = 4 + int.from_bytes(payload[:4], "big")
    parts = ([(payload, BlobKind.NODE_META)] if kind == "node" else
             [(payload[4:cut], BlobKind.ENTRY_META), (payload[cut:], BlobKind.ENTRY_DATA)])
    return [(blob[3:29].decode().rstrip("\0"), blob, blob_kind) for blob, blob_kind in parts]


def keys_of(vault):
    """Every folder key ``vault`` opens now."""
    out = {}
    for row in vault.db.fetchall("SELECT id FROM deks"):
        try:
            out[row["id"]] = bytes(vault.dek_mgr.unlock_dek(row["id"]))
        except Exception:  # noqa: BLE001 - a key of somebody else
            continue
    return out


def reads(keys, objects):
    """All that who holds ``keys`` reads in ``objects``, whatever they claim to be sealed under."""
    text = []
    for obj in objects:
        if obj["object_type"] not in ("node", "entry"):
            continue
        payload = obj["payload"] if isinstance(obj["payload"], (bytes, bytearray)) else base64.b64decode(obj["payload"])
        for _, blob, kind in sealed(obj["object_type"], payload):
            for key in keys.values():
                try:
                    text.append(open_sealed(blob, key, obj["id"], obj["version"], kind,
                                            deleted=bool(obj["is_deleted"]))[0].decode())
                except Exception:  # noqa: BLE001 - not under this key
                    continue
    return text


class Phone:
    """``user``'s phone in step with the server; the laptop is the admin's."""

    def __init__(self, server, tmp_path, user="alice", items=1):  # noqa: F811
        self.url, self.db = server
        self.tmp_path, self.user = tmp_path, user
        self.t = t = _team(self.url, tmp_path)
        self.lap, self.client = t["laptop"], _client(t["laptop"], self.url)
        self.writer = t["laptop" if user == "admin" else user]
        # The server takes a member's new item in Fin itself, not in the admin's Sub.
        self.place = t["sub" if user == "admin" else "fin"]
        _client(self.writer, self.url).push()  # what joining the account left to send
        self.items = [self.writer.create_entry(self.place, f"item{n}", _password("old")) for n in range(items)]
        assert set(self.items) <= {done["id"] for done in _client(self.writer, self.url).push()["accepted"]}
        self.client.pull()
        for member in ("bob", "carol"):
            _client(t[member], self.url).pull()
        self.carols = keys_of(t["carol"])
        self.pushed = []
        self.phone = PhoneDevice(self.url, tmp_path / "phone")
        try:
            self.do("connect", username=user, password=PASSWORD)
            self.do("pull")
        except BaseException:
            self.phone.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.phone.close()

    def tries(self, action, **step):
        answer = self.phone.do(action, **step)
        assert not (answer["error"] or "").startswith("threw:"), answer
        self.pushed += [obj for request in answer.get("pushed") or [] for obj in request]
        self.view = answer["view"]
        return answer

    def do(self, action, **step):
        answer = self.tries(action, **step)
        assert answer["error"] is None, answer
        return answer

    def edits(self, item, value):
        self.do("edit_entry", id=item, name="mine", value=value)

    def creates(self, value, parent=None):
        before = {e["id"] for e in self.view["entries"]}
        self.do("create_entry", parent=parent or self.place, name="new", value=value)
        [new] = {e["id"] for e in self.view["entries"]} - before
        return new

    def shows(self, item):
        return next((e["value"] for e in self.view["entries"] if e["id"] == item), None)

    def row(self, item):
        return _server_object(self.db, item)

    def says(self, item):
        """What the laptop reads in the server's copy of ``item``."""
        self.client.pull()
        return self.lap.get_field_value(item, "password")

    def key(self, item):
        """The one key the server's copy of ``item`` is under."""
        row = self.row(item)
        [key] = {key for key, _, _ in sealed(row["object_type"], row["payload"])}
        return key

    def removes(self, member):
        """The admin's laptop removes ``member``; the key Fin has then."""
        old = _key_of(self.lap, self.t["fin"])
        revocation.revoke_member(self.lap, self.client, self.t[f"{member}_id"])
        new = _key_of(self.lap, self.t["fin"])
        assert new != old
        return new

    def colleague(self, item, value):
        """The admin changes the item on the laptop, from what the server has."""
        self.client.pull()
        self.lap.update_entry(item, fields=_password(value))
        assert self.client.push()["conflicts"] == []

    def settled(self):
        assert self.view["dirty"] == [] and self.view["conflicts"] == [], self.view


@pytest.mark.parametrize(
    "rules", ["phone_unsent_edit", "push_edit_during_push", "review13_phone_sync", "stale_form_keeps_text"])
def test_the_phones_rules(tmp_path, rules):
    _flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, f"test/{rules}_test.dart")


def test_one_push_after_a_removal(server, tmp_path):  # noqa: F811
    """Alice changes an item and makes one offline, the admin removes Carol,
    and Alice pushes once: both are on the server once, under the new key,
    nobody is asked, and nothing she sent opens with a key of Carol's."""
    with Phone(server, tmp_path) as p:
        [y] = p.items
        p.edits(y, "mine")
        new = p.creates("mine too")
        current = p.removes("carol")
        answer = p.do("push")
        p.settled()
        assert answer["pulled_conflicts"] == [] and not answer["not_confirmed"]
        assert [p.shows(y), p.shows(new)] == ["mine", "mine too"]
        assert sorted(o["id"] for o in p.pushed if o["object_type"] == "entry") == sorted([y, new])
        assert reads(p.carols, p.pushed) == []
        assert {p.key(y), p.key(new)} == {current}
        # The admin's re-key was version 2.
        assert (p.row(y)["version"], p.row(new)["version"]) == (3, 1)
        assert [p.says(y), p.says(new)] == ["mine", "mine too"]


def test_each_text_goes_out_once(server, tmp_path):  # noqa: F811
    """All that can wait on the phone at once: a changed item, one whose answer
    was lost, a deleted one, a new one, and a new private folder with an item in
    it. The admin changes the folder's key meanwhile. One push: each of them
    went out once, everything is on the server, and nobody is asked."""
    with Phone(server, tmp_path, items=3) as p:
        [changed, lost, deleted] = p.items
        p.edits(lost, "answer lost")
        assert p.tries("push", fault={"drop": "/api/sync"})["error"]
        p.edits(changed, "changed")
        new = p.creates("new")
        p.do("create_personal", name="Alice only")
        [folder] = [n["id"] for n in p.view["nodes"] if n["name"] == "Alice only"]
        own = p.creates("own", parent=folder)
        p.edits(deleted, "typed and then deleted")
        p.do("delete_entry", id=deleted)
        assert set(p.view["dirty"]) >= {changed, lost, deleted, new, folder, own}
        current = p.removes("carol")
        before = len(p.pushed)
        assert p.do("push")["pulled_conflicts"] == []
        p.settled()
        sent = [o["id"] for o in p.pushed if o["object_type"] in ("node", "entry")]
        assert sorted(sent) == sorted([changed, lost, deleted, new, folder, own])
        assert reads(p.carols, p.pushed[before:]) == []
        assert {p.key(item) for item in (changed, lost, new)} == {current}
        assert p.row(deleted)["is_deleted"] and p.shows(deleted) is None
        assert [p.shows(item) for item in (changed, lost, new, own)] == ["changed", "answer lost", "new", "own"]
        assert [p.says(item) for item in (changed, lost, new)] == ["changed", "answer lost", "new"]
        _client(p.writer, p.url).pull()  # her own desktop
        assert p.writer.get_field_value(own, "password") == "own"


def test_keep_mine_while_the_new_key_is_not_here(server, tmp_path):  # noqa: F811
    """The question ends without the key; the text waits, readable, and goes
    out with the first sync that brings the key."""
    with Phone(server, tmp_path) as p:
        [y] = p.items
        p.edits(y, "mine")
        current = p.removes("carol")
        p.colleague(y, "hers")
        objects = p.db._storage["vault_objects"]
        [envelope] = [o for o in objects if o["object_type"] == "envelope" and o["parent_ref"] == current
                      and o["target_user_id"] == p.t["alice_id"]]
        objects.remove(envelope)
        answer = p.tries("sync", keep="mine")
        assert answer["resolved"] == [y]
        assert p.view["conflicts"] == [] and p.view["dirty"] == [y]
        assert p.shows(y) == "mine"
        answer = p.tries("push")
        assert "waits for the key" in answer["error"] and p.t["admin_id"] in answer["error"]
        p.edits(y, "mine, typed on")
        assert reads(p.carols, p.pushed) == [] and not [o for o in p.pushed if o["id"] == y]
        [counter] = p.db._storage["commit_counter"]
        envelope["commit_seq"] = counter["next_seq"]
        counter["next_seq"] += 1
        objects.append(envelope)
        p.do("sync")
        p.settled()
        assert p.key(y) == current
        assert p.says(y) == p.shows(y) == "mine, typed on"


CUTS = {
    "the request is lost": {"down": ["/api/sync"]},
    "the answer is lost": {"drop": "/api/sync"},
    "accepted, and the pull fails": {"refuse": {"path": "/api/sync", "method": "GET", "status": 503}},
}


def test_a_cut_while_sending(server, tmp_path):  # noqa: F811
    """Three cuts that are one state here; then nothing more happens, or the
    user types on, or a colleague changes the item, or the admin the key."""
    with Phone(server, tmp_path, items=12) as p:
        items = iter(p.items)
        rekeyed = []
        for cut, fault in CUTS.items():
            taken = cut != "the request is lost"
            for then in ("nothing", "typed on", "a colleague", "another key"):
                item = next(items)
                p.edits(item, f"mine {item}")
                answer = p.tries("push", fault=fault)
                where = f"{cut}, then {then}: {answer}"
                assert answer["not_confirmed"] == (answer["error"] is None) == (cut.startswith("accepted")), where
                assert p.row(item)["version"] == 1 + taken, where
                assert item in p.view["dirty"] and p.shows(item) == f"mine {item}", where
                if then == "another key":
                    rekeyed.append(item)
                    continue
                if then == "typed on":
                    p.edits(item, "typed on")
                if then == "a colleague":
                    p.colleague(item, "hers")
                answer = p.tries("sync", keep="mine")
                assert item not in p.view["dirty"] and p.view["conflicts"] == [], where
                mine = "typed on" if then == "typed on" else f"mine {item}"
                assert answer["pulled_conflicts"] == ([item] if then == "a colleague" else []), where
                assert p.says(item) == p.shows(item) == mine, where
                # "Already there" makes no new copy; typed on goes above what was sent.
                # Hers is above what the server had; mine goes above hers.
                assert p.row(item)["version"] == {
                    "nothing": 2, "typed on": 3, "a colleague": 3 + taken}[then], where
        current = p.removes("carol")
        p.do("sync")
        p.settled()
        for item in rekeyed:
            assert p.key(item) == current
            assert p.says(item) == p.shows(item) == f"mine {item}"


def test_the_server_went_back_after_it_took_mine(server, tmp_path):  # noqa: F811
    """Mine goes up again, a folder made here with its key; after a colleague
    used the same number I am asked."""
    with Phone(server, tmp_path, items=2) as p:
        backup = copy.deepcopy(p.db._storage)
        for item in p.items:
            p.edits(item, "mine")
        before = {n["id"] for n in p.view["nodes"]}
        p.do("create_personal", name="Own")
        [own] = {n["id"] for n in p.view["nodes"]} - before
        in_own = p.creates("my own", parent=own)
        p.do("push", fault=CUTS["accepted, and the pull fails"])
        assert p.row(in_own)
        assert {p.row(i)["version"] for i in p.items} == {2}
        _restored(p, backup)
        assert {p.row(i)["version"] for i in p.items} == {1}
        p.colleague(p.items[1], "hers")
        assert p.row(p.items[1])["version"] == 2
        answer = p.tries("push")
        assert f"{p.items[1]}: changed on another device too; choose" in answer["error"], answer
        assert answer["pulled_conflicts"] == [p.items[1]]
        assert p.view["dirty"] == p.view["conflicts"] == [p.items[1]]
        assert [p.shows(i) for i in p.items] == ["mine", "mine"]
        assert [p.says(i) for i in p.items] == ["mine", "hers"]
        assert p.row(own) and p.row(p.key(in_own))["object_type"] == "dek"
        p.tries("sync", keep="mine")
        p.settled()
        assert [p.says(i) for i in p.items] == ["mine", "mine"]


def test_what_a_colleague_typed_on_the_restored_server_stays(server, tmp_path):  # noqa: F811
    """What I typed was sent and confirmed, twice; the server went back to a
    backup, and a colleague typed in one of the two items there. I download
    again and open the file the phone saved: my text goes above the older copy
    that is mine; beside hers it is an item of its own. Neither is gone."""
    with Phone(server, tmp_path, items=2) as p:
        y, z = p.items
        backup = copy.deepcopy(p.db._storage)
        for text in ("mine", "mine, typed on"):
            p.edits(y, text)
            p.edits(z, text)
            p.do("sync")
            p.settled()
        _restored(p, backup)
        p.colleague(y, "hers")
        p.do("full_resync")
        assert [p.shows(y), p.shows(z)] == ["hers", "old"]
        others = {e["id"] for e in p.view["entries"]}
        p.do("import_unsent")
        p.do("sync")
        p.settled()
        [beside] = {e["id"] for e in p.view["entries"]} - others
        assert [p.says(i) for i in (y, z, beside)] == ["hers", "mine, typed on", "mine, typed on"]


@pytest.mark.parametrize("edited", [True, False])
def test_the_new_log_is_here_and_not_the_new_key(server, tmp_path, edited):  # noqa: F811
    """The admin removed Carol, and the first pull of the push fails: what is
    the phone's own goes, Fin's waits for the pull, and none of it goes out
    under the key Carol holds."""
    with Phone(server, tmp_path) as p:
        [y] = p.items
        before = {n["id"] for n in p.view["nodes"]}
        p.do("create_personal", name="Own")
        [own] = {n["id"] for n in p.view["nodes"]} - before
        in_own = p.creates("my own", parent=own)
        if edited:
            p.edits(y, "mine")
        new = p.creates("mine too")
        current = p.removes("carol")
        answer = p.do("push", fault=CUTS["accepted, and the pull fails"])
        first, second = ({o["id"] for o in request} for request in answer["pushed"])
        assert {own, in_own} <= first and second == ({y, new} if edited else {new})
        assert reads(p.carols, p.pushed) == []
        p.settled()
        assert {p.key(y), p.key(new)} == {current}
        assert [p.says(y), p.says(new)] == ["mine" if edited else "old", "mine too"]


def test_private_text_under_a_folder_shared_meanwhile(server, tmp_path):  # noqa: F811
    """What was typed in a private subfolder made offline, when the folder above
    is shared meanwhile: it is not sent, named, and stays readable. The new
    reader opens nothing of what goes out but the subfolder's name, which was
    typed in the shared folder itself."""
    with Phone(server, tmp_path, user="admin") as p:
        p.do("create_folder", parent=None, name="Private")
        [folder] = [n["id"] for n in p.view["nodes"] if n["name"] == "Private"]
        old = p.creates("old", parent=folder)
        p.do("sync")
        p.do("create_folder", parent=folder, name="Below")
        [below] = [n["id"] for n in p.view["nodes"] if n["name"] == "Below"]
        new = p.creates("for me alone", parent=below)
        p.client.pull()
        _share_with_logged_member(p.url, p.lap, p.t["bob_id"], folder, "read")
        assert p.client.push()["conflicts"] == []
        bob = p.t["bob"]
        _client(bob, p.url).pull()
        assert bob.get_field_value(old, "password") == "old"
        p.pushed.clear()
        answer = p.tries("push")
        assert f"{new}: has no place" in answer["error"], answer
        assert [o["id"] for o in p.pushed if o["object_type"] in ("node", "entry")] == [below]
        [name] = reads({**keys_of(bob), **p.carols}, p.pushed)
        assert "Below" in name
        assert new in p.view["dirty"]
        assert p.shows(new) == "for me alone"


@pytest.mark.parametrize("above, shared", [
    ("Mine", "the folder it was in"), ("Mine", "the folder it is in"), ("the top", "the folder it is in")])
def test_private_text_goes_under_the_key_of_the_folder_it_is_in(server, tmp_path, above, shared):  # noqa: F811
    """A folder made on the page or a phone has no key of its own: what is in
    it lies under the key of the folder above. I type in it on the phone, my
    laptop moves it, and then one of the two folders above is shared. The new
    reader opens what I typed only where he may, and my phone goes on showing
    it. A tier-2 item keeps its own key wherever it lies."""
    with Phone(server, tmp_path, user="admin") as p:
        mine, other = p.t["mine"], p.lap.create_node("Other")
        plain = p.lap.create_node("Plain", parent_id=None if above == "the top" else mine, create_dek=False)
        item = p.lap.create_entry(plain, "p", _password("p1"))
        own_key = p.lap.create_entry(plain, "own", _password("o1"), tier=2)
        assert p.client.push()["conflicts"] == []
        p.do("pull")
        p.edits(item, "for me alone")
        p.edits(own_key, "for me alone too")
        kept = p.key(own_key)
        p.lap.move_node(plain, other)
        assert p.client.push()["conflicts"] == []
        assert p.do("push")["pulled_conflicts"] == []
        p.settled()
        assert (p.key(item), p.key(own_key)) == (_key_of(p.lap, other), kept)
        p.client.pull()
        his = shared == "the folder it is in"
        if his:  # (No tier-2 item goes into a shared folder.)
            p.lap.move_entry(own_key, mine)
        _share_with_logged_member(p.url, p.lap, p.t["bob_id"], other if his else mine, "read")
        assert p.client.push()["conflicts"] == []
        p.do("sync")
        assert (p.shows(item), p.shows(own_key)) == ("for me alone", "for me alone too")
        assert (p.says(item), p.says(own_key)) == ("for me alone", "for me alone too")
        bob = p.t["bob"]
        _client(bob, p.url).pull()
        assert any("for me alone" in text for text in reads(keys_of(bob), [p.row(item)])) == his


def test_a_new_key_just_before_the_request(server, tmp_path):  # noqa: F811
    """The admin removes Carol after the phone looked at the team log: the
    server refuses what was made offline, the pull brings the new key, and it
    goes again in the same push."""
    with Phone(server, tmp_path) as p:
        new = p.creates("mine")
        log = p.client.team_state()
        current = p.removes("carol")
        as_before = {"head": {"seq": log.head_seq, "hash": log.head_hash}}
        answer = p.do("push", fault={"patch": {"path": "/api/team-log", "fields": as_before}})
        assert [[o["id"] for o in request] for request in answer["pushed"]] == [[new], [new]]
        p.settled()
        assert p.key(new) == current and p.says(new) == "mine"


@pytest.mark.parametrize("typed", [True, False])
@pytest.mark.parametrize("pulled_first", [True, False])
def test_a_delete_over_a_strangers_delete(server, tmp_path, pulled_first, typed):  # noqa: F811
    """Carol, who only reads there, deleted the item: her delete has the bytes
    mine has, and every device refuses it. Under the same number the server
    says "already there" to mine and means hers. Mine goes above it, nobody is
    asked, and it carries nothing that was typed."""
    with Phone(server, tmp_path) as p:
        [y] = p.items
        had = copy.deepcopy(p.row(y))
        signature = p.t["carol"].keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
            y, "entry", had["parent_ref"], None, 1, 2, had["payload_hash"])).signature
        [counter] = p.db._storage["commit_counter"]
        p.row(y).update(version=2, is_deleted=1, commit_seq=counter["next_seq"], signature_user_id=p.t["carol_id"],
                        client_signature=signature)
        counter["next_seq"] += 1
        if pulled_first:
            p.do("pull")
            assert p.shows(y) == "old"
        if typed:
            p.edits(y, "typed, then deleted")
        p.do("delete_entry", id=y)
        if pulled_first and not typed:  # cut before it goes: the next pull still agrees with this phone
            assert p.tries("push", fault=CUTS["the request is lost"])["error"] and p.view["dirty"] == [y]
            p.do("pull")
        assert p.do("push")["pulled_conflicts"] == []
        p.settled()
        now = p.row(y)
        assert (now["version"], bool(now["is_deleted"]), now["signature_user_id"]) == (3, True, p.t["alice_id"])
        assert {base64.b64decode(o["payload"]) for o in p.pushed if o["id"] == y} == {bytes(had["payload"])}
        p.client.pull()
        assert not p.lap.db.fetchall("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (y,))
        p.do("sync")
        p.settled()


@pytest.mark.parametrize("user", ["alice", "admin"])
def test_my_very_bytes_under_a_strangers_name(server, tmp_path, user):  # noqa: F811
    """The server took what was typed, the pull after it failed. Now it shows
    those very copies signed by Carol, who may not write there. No device takes
    hers, so nothing has arrived: each text stays unsent and readable, in the
    private area as in Fin, and the next push puts it above hers, also above her
    delete with those bytes. A delete too: else the item lives on on every other
    device. And what had arrived before stays in sight."""
    with Phone(server, tmp_path, user=user, items=2) as p:
        me = p.t[f"{user}_id"]
        [counter] = p.db._storage["commit_counter"]
        carol = p.t["carol"].keypair.to_nacl_signing_key()

        def shows_again(obj_id, **lie):
            row = p.row(obj_id)
            row.update(lie, commit_seq=counter["next_seq"])
            counter["next_seq"] += 1
            return row

        def new_folder(name):
            before = {n["id"] for n in p.view["nodes"]}
            p.do("create_personal", name=name)
            [folder] = {n["id"] for n in p.view["nodes"]} - before
            return folder

        own = new_folder("Own")
        changed, deleted, arrived = (p.creates("old", parent=own) for _ in range(3))
        p.do("sync")
        p.settled()
        if user == "admin":  # Whose item it is only the server says (an admin edits every one): typed here, it is mine.
            shows_again(changed, owner_id=p.t["carol_id"])
            p.do("pull")
            p.row(changed)["owner_id"] = me
        for item in (*p.items, changed):
            p.edits(item, f"mine {item}")
        p.do("delete_entry", id=deleted)
        new, folder = p.creates("mine new", parent=own), new_folder("Own too")
        in_folder = p.creates("in it", parent=folder)
        typed = {**{item: f"mine {item}" for item in (*p.items, changed)}, new: "mine new"}
        shown = {**typed, in_folder: "in it", arrived: "old"}
        waits = {*typed, deleted, folder}
        assert p.do("push", fault=CUTS["accepted, and the pull fails"])["not_confirmed"]
        took = {}
        for obj_id in (*waits, arrived):
            deleted_too = obj_id in (deleted, p.items[1])
            row = shows_again(obj_id, signature_user_id=p.t["carol_id"], is_deleted=int(deleted_too))
            took[obj_id] = row["version"]
            row["client_signature"] = carol.sign(key_vouchers.signed_message(
                obj_id, row["object_type"], row["parent_ref"], None, row["is_deleted"], row["version"],
                row["payload_hash"])).signature

        def still_there(when):
            # (The key of the folder that waits goes with it.)
            texts = set(p.view["dirty"]) - {p.key(in_folder)}
            assert texts == waits and p.view["conflicts"] == [], when
            assert {item: p.shows(item) for item in shown} == shown and p.shows(deleted) is None, when
            assert {own, folder} <= {n["id"] for n in p.view["nodes"]}, when

        # What is in the folder has arrived: it is mine by name too.
        assert p.do("pull")["pulled_conflicts"] == []
        still_there("pulled")
        p.do("lock")
        p.do("unlock_offline", password=PASSWORD, fault=CUTS["the request is lost"])
        still_there("the app opened again")
        p.do("pull")
        still_there("pulled again")  # and it agrees with what this phone counted
        assert p.do("push")["pulled_conflicts"] == []
        p.settled()
        for obj_id in waits:
            row = p.row(obj_id)
            assert (row["version"], row["signature_user_id"]) == (took[obj_id] + 1, me), obj_id
        assert {item: p.shows(item) for item in shown} == shown
        assert p.key(folder) == p.key(in_folder)  # a personal folder's name stays under its own key
        _client(p.writer, p.url).pull()
        del shown[arrived]  # (which nothing here sent again)
        assert {item: p.writer.get_field_value(item, "password") for item in shown} == shown
        assert not p.writer.db.fetchall("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (deleted,))
        p.do("sync")
        p.settled()
        p.do("full_resync")
        assert p.shows(arrived) == "old"


def test_who_types_all_the_time_gets_three_rounds(server, tmp_path):  # noqa: F811
    with Phone(server, tmp_path) as p:
        [y] = p.items
        p.edits(y, "mine")
        answer = p.do("push", fault={"type_on": y})
        assert len(answer["pushed"]) == 3
        assert p.view["dirty"] == [y] and p.view["conflicts"] == []
        p.do("push")
        p.settled()
        assert p.says(y) == "mine"


def test_the_first_copy_asked_about_stays(server, tmp_path):  # noqa: F811
    """The server shows another copy under the number I am asked about, then an
    older one: the question stays about the first, and the pull says that the
    server showed two versions. Older than what a change was made on: no
    question, and the next pull still agrees with this one."""
    with Phone(server, tmp_path, items=2) as p:
        y, z = p.items
        old, old_z = copy.deepcopy(p.row(y)), copy.deepcopy(p.row(z))
        backup = copy.deepcopy(p.db._storage)
        p.edits(y, "mine")
        p.colleague(y, "hers")
        first = p.row(y)["payload_hash"]
        assert p.tries("pull")["pulled_conflicts"] == [y]
        asked = p.view["asked_about"]
        assert asked == {y: [2, first]}
        # A second laptop writes from the old state, under the same number.
        now = copy.deepcopy(p.db._storage)
        _restored(p, backup)
        p.t["alice"].update_entry(y, fields=_password("other"))
        _client(p.t["alice"], p.url).push()
        other = copy.deepcopy(p.row(y))
        assert other["version"] == 2 and other["payload_hash"] != first

        def shows(shown):
            [counter] = p.db._storage["commit_counter"]
            for obj in p.db._storage["vault_objects"]:
                if obj["id"] == shown["id"]:
                    obj.clear()
                    obj.update({**shown, "commit_seq": counter["next_seq"]})
            counter["next_seq"] += 1

        for shown in (other, old):
            _restored(p, now)
            shows(shown)
            answer = p.tries("pull")
            assert p.view["asked_about"] == asked and p.shows(y) == "mine", answer
            assert bool(answer["equivocations"]) == (shown is other), answer
        # A push of something else, whose first pull sees it: the push says so.
        p.edits(z, "mine")
        revocation.grant_member(p.lap, p.client, p.t["bob_id"], p.t["ops"], "write", confirm_fingerprint=lambda _f: True)
        revocation.push_with_queued_revocations(p.lap, p.client)
        shows(other)
        answer = p.tries("push")
        assert [o["id"] for request in answer["pushed"] for o in request] == [z]
        assert answer["equivocations"] and p.view["asked_about"] == asked, answer
        # An older copy than the one a change was made on: nothing of it counts.
        p.edits(z, "typed on")
        shows(old_z)
        for _ in range(2):
            p.do("pull")
            assert p.view["asked_about"] == asked and p.shows(z) == "typed on"
