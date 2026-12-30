"""Package 3.2, the page: only a pull ends an unsent change, and what was typed is always readable.

The page took a change out of its queue when the server's answer said
"accepted". When the pull after it failed, or the answer never came, the page
and the server disagreed about what had arrived: a change typed next was made
on a copy the page had never read (state.acceptedBases), and a colleague's
later write or a new folder key could stand between them.

Now the answer is only noted. The change stays, marked unsent, until a pull
brings it back: the very copy, or one that says the same under another key.
Each row of the cut table (docs/SYNC_SINGLE_SOURCE.md, "What ends an unsent
change") is one test here, most of them with the tab closed at that moment.
"""

from __future__ import annotations

import base64
import copy
from types import SimpleNamespace

import pytest

from sezam import cli
from sezam.crypto.aead import BlobKind, encrypt
from sezam.key_vouchers import signed_message
from sezam.models import ulid_to_bytes
from sezam.vault import outbox
from sezam.vault.sealed import open_sealed
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD,
    _client,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_web_rebase_over_rekey import _remove_bob, _shared
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_unknown_fields_are_kept import _key, _row
from tests.web_tab import WebTab

NO_PULL = {"method": "GET", "path": "/api/sync", "mode": "before", "always": True}
REQUEST_LOST = {"method": "POST", "path": "/api/sync", "mode": "before", "then": {"dead": True}}
ANSWER_LOST = {"method": "POST", "path": "/api/sync", "mode": "after", "then": {"dead": True}}
SENT_NOT_READ = "sync.sent_not_read_back"


def _fields(value):
    return [{"key": "password", "value": value}]


def _edit(tab, entry, value, **step):
    return tab.do("save_object", mode="entry", id=entry, fields=_fields(value), **step)


def _shown(view, entry):
    found = [e for e in view["entries"] if e["id"] == entry]
    assert len(found) == 1, view["entries"]
    return found[0]["password"]


class Alone:
    """One account's desktop and its page on one server."""

    def __init__(self, url, db, tmp_path):
        self.url, self.db, self.tmp = url, db, tmp_path
        self.laptop = _vault(tmp_path / "laptop", "admin")
        self.folder = self.laptop.create_node("Ops")
        self.entry = self.laptop.create_entry(self.folder, "vpn", _fields("v1"))
        cli._server_connect_flow(url, self.laptop, PASSWORD)
        self.first = dict(_server_object(db, self.entry))
        self.tabs = []
        self.tab = self.open()

    def open(self, idb=None, **step):
        tab = WebTab(self.url, self.tmp / f"tab{len(self.tabs)}.log", idb)
        self.tabs.append(tab)
        self.signed_in = tab.do("login", username="admin", password=PASSWORD, **step)
        assert self.signed_in["error"] is None, self.signed_in
        return tab

    def reopen(self, idb=None):
        self.tab = self.open(idb if idb is not None else self.tab.close())
        return self.signed_in["view"]

    def desk_edit(self, value, **more):
        desk = _client(self.laptop, self.url)
        desk.pull()
        self.laptop.update_entry(self.entry, fields=_fields(value), **more)
        assert desk.push()["conflicts"] == []

    def desk_texts(self):
        """What the server's copy says, whole."""
        _client(self.laptop, self.url).pull()
        row = _row(self.laptop, self.entry)
        return [(column, kind, open_sealed(
            row[column], _key(self.laptop, row[column])[1], self.entry, row["version"], kind, deleted=False)[0])
            for column, kind in (("encrypted_meta", BlobKind.ENTRY_META), ("encrypted_data", BlobKind.ENTRY_DATA))]

    def desk_same_text(self, texts=None):
        """The server's text once more (or ``texts``), one number up, as a re-key seals it."""
        texts = texts or self.desk_texts()
        desk = _client(self.laptop, self.url)
        db, row = self.laptop.db, _row(self.laptop, self.entry)
        with db.transaction():
            outbox.queue_write(db, self.entry)
            for column, kind, text in texts:
                raw_id, key = _key(self.laptop, row[column])
                db.execute(f"UPDATE entries SET {column} = ?, version = ? WHERE id = ?", (encrypt(
                    text, key, raw_id, ulid_to_bytes(self.entry), row["version"] + 1, blob_kind=kind),
                    row["version"] + 1, self.entry))
        assert desk.push()["conflicts"] == []

    def desk_value(self):
        _client(self.laptop, self.url).pull()
        return self.laptop.get_field_value(self.entry, "password")

    def close(self):
        for tab in self.tabs:
            tab.kill()
        self.laptop.lock()


@pytest.fixture
def alone(server, tmp_path):  # noqa: F811
    it = Alone(*server, tmp_path)
    yield it
    it.close()


def test_taken_by_the_server_and_not_read_back_stays_unsent(alone):
    """Red on the parent: the queue was empty after "accepted", with nothing said of the failed pull."""
    saved = _edit(alone.tab, alone.entry, "typed", fail=NO_PULL)
    assert saved["error"] is None, saved  # sent: no error of the save
    assert any(SENT_NOT_READ in said for said in saved["alerts"]), saved["alerts"]
    assert saved["view"]["dirty"] == [alone.entry] and _shown(saved["view"], alone.entry) == "typed", saved["view"]
    version = _server_object(alone.db, alone.entry)["version"]
    read = alone.tab.do("refresh")
    assert read["error"] is None and read["view"]["dirty"] == [] and read["view"]["conflicts"] == [], read
    assert _shown(read["view"], alone.entry) == "typed"
    assert _server_object(alone.db, alone.entry)["version"] == version  # sent once
    assert alone.desk_value() == "typed"


@pytest.mark.parametrize("lost", [REQUEST_LOST, ANSWER_LOST], ids=["request lost", "answer lost"])
@pytest.mark.parametrize("closed", [False, True], ids=["tab open", "tab closed"])
def test_a_lost_request_or_answer_keeps_the_text(alone, lost, closed):
    before = _server_object(alone.db, alone.entry)["version"]
    saved = _edit(alone.tab, alone.entry, "typed", fail=lost)
    assert saved["error"] and saved["view"]["dirty"] == [alone.entry], saved
    # Shown at once, though no pull could follow (red on the parent: the old text).
    assert _shown(saved["view"], alone.entry) == "typed", saved["view"]
    view = alone.reopen() if closed else alone.tab.do("refresh")["view"]
    assert _shown(view, alone.entry) == "typed" and view["conflicts"] == [], view
    assert view["dirty"] == ([alone.entry] if lost is REQUEST_LOST else []), view
    sent = alone.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent
    assert _server_object(alone.db, alone.entry)["version"] == before + 1
    assert alone.desk_value() == "typed"


@pytest.mark.parametrize("texts", [("typed",), ("typed", "typed on")], ids=["once", "twice"])
def test_what_a_colleague_typed_on_the_restored_server_is_asked_about(server, tmp_path, texts):  # noqa: F811
    """The server went back to a backup and Alice typed there. This page
    downloads again and opens the file it saved: its own text, which the server
    lost, is there again, and neither takes the other's place unasked. Red on
    the parent with two texts: the file named hers as the copy mine was made on,
    and mine went over it without a word."""
    url, db = server
    laptop, alice, alice_id, _bob_id, folder, _entry, _dek, tab = _shared(url, tmp_path)
    try:
        _share_with_logged_member(url, laptop, alice_id, folder, "write")
        hers = _client(alice, url)
        hers.pull()
        entry = alice.create_entry(folder, "Alice's", _fields("before"))
        assert hers.push()["conflicts"] == []
        assert tab.do("refresh")["error"] is None
        backup = copy.deepcopy(db._storage)
        for text in texts:
            assert _edit(tab, entry, text)["view"]["dirty"] == []
        db._storage.clear()
        db._storage.update(backup)
        alice.update_entry(entry, fields=_fields("hers"))
        assert hers.push()["conflicts"] == []

        taken = tab.do("refresh", confirm=True)
        assert _shown(taken["view"], entry) == "hers", taken
        back = tab.do("import_unsent", text=taken["downloads"][0])
        assert back["error"] is None and back["view"]["conflicts"] == [entry], back
        tab.do("retry")
        hers.pull()
        assert alice.get_field_value(entry, "password") == "hers"
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and kept["view"]["dirty"] == [], kept
        hers.pull()
        assert alice.get_field_value(entry, "password") == texts[-1]
    finally:
        tab.kill()
        laptop.lock()
        alice.lock()


@pytest.mark.parametrize("lost", [NO_PULL, ANSWER_LOST], ids=["not read back", "answer lost"])
def test_typing_on_after_it_sends_only_the_newer_text_on_top(alone, lost):
    _edit(alone.tab, alone.entry, "first", fail=lost)
    before = _server_object(alone.db, alone.entry)["version"]
    _edit(alone.tab, alone.entry, "second", fail=REQUEST_LOST)
    view = alone.reopen()
    assert _shown(view, alone.entry) == "second" and view["conflicts"] == [], view
    sent = alone.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["conflicts"] == [], sent
    assert _server_object(alone.db, alone.entry)["version"] == before + 1
    assert alone.desk_value() == "second"


def test_a_colleagues_later_text_is_asked_about(alone):
    """Red on the parent: the queue was empty, so their text took the place of mine without a word."""
    _edit(alone.tab, alone.entry, "typed", fail=NO_PULL)
    alone.desk_edit("theirs")
    view = alone.reopen()
    assert view["conflicts"] == [alone.entry] and view["dirty"] == [alone.entry], view
    assert _shown(view, alone.entry) == "typed", view
    kept = alone.tab.do("retry")
    assert "Sync conflict" in kept["error"] and _shown(kept["view"], alone.entry) == "typed", kept
    assert not [c for c in kept["calls"] if c["method"] == "POST" and c["path"] == "/api/sync"], kept["calls"]
    assert alone.desk_value() == "theirs"  # never over it by itself
    mine = alone.tab.do("keep_mine", confirm=True)
    assert mine["error"] is None and mine["view"]["dirty"] == [] and mine["view"]["conflicts"] == [], mine
    assert alone.desk_value() == "typed"


def test_what_a_colleague_typed_in_my_new_item_is_asked_about(alone):
    """The answer to my new item was lost, a colleague changed it, and I typed
    on. Nothing here says what mine was made on, so nobody guesses it from the
    numbers: hers is a question. (Red on the parent: "one number below mine"
    was taken for that copy, and mine went over hers without a word.)"""
    made = alone.tab.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("first"),
                        fail=ANSWER_LOST)
    (alone.entry,) = made["view"]["dirty"]
    for value in ("second", "third"):
        _edit(alone.tab, alone.entry, value, fail=REQUEST_LOST)
    alone.desk_edit("theirs")
    view = alone.reopen()
    assert view["conflicts"] == view["dirty"] == [alone.entry] and _shown(view, alone.entry) == "third", view
    alone.tab.do("retry")
    assert alone.desk_value() == "theirs"
    kept = alone.tab.do("keep_mine", confirm=True)
    assert kept["error"] is None and kept["view"]["dirty"] == [] and alone.desk_value() == "third", kept


def test_a_new_item_and_its_folder_stay_until_a_pull(alone):
    """A new folder's key goes with it and stays queued with it."""
    made = alone.tab.do("save_object", mode="folder", name="New", parent="ROOT", fail=NO_PULL)
    assert made["error"] is None, made
    (folder,) = [n["id"] for n in made["view"]["nodes"] if n["name"] == "New"]
    assert len(made["view"]["dirty"]) == 2 and folder in made["view"]["dirty"], made["view"]
    saved = alone.tab.do("save_object", mode="entry", name="item", parent=folder, fields=_fields("typed"), fail=NO_PULL)
    assert saved["error"] is None and len(saved["view"]["dirty"]) == 3, saved
    view = alone.reopen()
    assert view["dirty"] == [] and view["conflicts"] == [], view
    (item,) = [e for e in view["entries"] if e["name"] == "item"]
    assert item["password"] == "typed" and item["parent_ref"] == folder
    desk = _client(alone.laptop, alone.url)
    desk.pull()
    assert alone.laptop.get_field_value(item["id"], "password") == "typed"


def test_a_delete_not_read_back_ends_with_the_pull(alone):
    gone = alone.tab.do("delete_entry", id=alone.entry, fail=NO_PULL)
    assert gone["view"]["dirty"] == [alone.entry] and gone["view"]["entries"] == [], gone
    assert _server_object(alone.db, alone.entry)["is_deleted"]
    view = alone.reopen()
    assert view["dirty"] == [] and view["conflicts"] == [] and view["entries"] == [], view


def test_both_deleted_it_is_no_question(alone):
    """Red on the parent: the colleague's delete was a question about mine."""
    alone.tab.do("delete_entry", id=alone.entry, fail=REQUEST_LOST)
    desk = _client(alone.laptop, alone.url)
    alone.laptop.update_entry(alone.entry, fields=_fields("last words"))
    desk.push()
    alone.laptop.delete_entry(alone.entry)
    assert desk.push()["conflicts"] == []
    view = alone.reopen()
    assert view["dirty"] == [] and view["conflicts"] == [] and view["entries"] == [], view


def test_the_browser_killed_at_every_write_of_a_save(alone):
    """Cut while saving, before and after the write-back, within the pull: what
    was typed is there from the moment it was saved, and lands once."""
    seen = set()
    for step in range(30):
        value = f"typed {step}"
        before = alone.desk_value()
        saved = _edit(alone.tab, alone.entry, value, die_at=step)
        if not saved.get("died"):
            break
        alone.tab.kill()
        view = alone.reopen(saved["idb"])
        text = _shown(view, alone.entry)
        assert text in (before, value) and view["conflicts"] == [], (step, view)
        seen.add(text == value)
        assert text == value or step == 0, (step, view)  # one write, and it is kept
        sent = alone.tab.do("retry")
        assert sent["error"] is None and sent["view"]["dirty"] == [], (step, sent)
        assert alone.desk_value() == text, step
    else:
        pytest.fail("the save never ended")
    assert seen == {True, False} and step >= 4, (seen, step)


def test_the_browser_killed_at_every_write_of_a_pull_that_asks(alone):
    """Between the queue's save and the server copies' save, and within Keep: before or after, whole."""
    for step in range(30):
        value = f"mine {step}"
        _edit(alone.tab, alone.entry, value, fail=REQUEST_LOST)
        alone.desk_edit(f"theirs {step}")
        asked = alone.tab.do("refresh", die_at=step)
        if asked.get("died"):
            alone.tab.kill()
            alone.reopen(asked["idb"])
            asked = alone.tab.do("view")
        assert asked["view"]["conflicts"] == [alone.entry], (step, asked["view"])
        assert _shown(asked["view"], alone.entry) == value
        kept = alone.tab.do("keep_mine", confirm=True, die_at=step)
        if kept.get("died"):
            alone.tab.kill()
            view = alone.reopen(kept["idb"])
            assert _shown(view, alone.entry) == value, (step, view)
            kept = alone.tab.do("keep_mine" if view["conflicts"] else "retry", confirm=True)
        assert kept["error"] is None and kept["view"]["dirty"] == [], (step, kept)
        assert alone.desk_value() == value, step
        if step > 8:
            break


def test_the_browser_killed_between_a_pull_and_its_second_look(alone):
    """The desktop sent the text mine was made on once more, as a re-key does.
    The queue is stored with a question before the keys are open; killed there,
    the next look ends it: no question, and only my text goes."""
    killed = 0
    for step in range(30):
        _edit(alone.tab, alone.entry, f"mine {step}", fail=REQUEST_LOST)
        alone.desk_same_text()
        met = alone.tab.do("refresh", die_at=step)
        if met.get("died"):
            alone.tab.kill()
            alone.reopen(met["idb"])
            met, killed = alone.signed_in, killed + 1
        assert met["view"]["conflicts"] == [], (step, met["view"])
        assert _shown(met["view"], alone.entry) == f"mine {step}"
        sent = alone.tab.do("retry")
        assert sent["error"] is None and sent["view"]["dirty"] == [], (step, sent)
        assert alone.desk_value() == f"mine {step}", step
        if step == killed:
            break  # it lived to its end
    assert killed > 2, killed


def server_says(db, item, says=None, signer=None, signer_id=None, **changes):
    """The server shows `says` (a row it had; None: the one it has) for `item`,
    with `changes`, signed by `signer`. Returns the row it had before."""
    row, counter = _server_object(db, item), db._storage["commit_counter"][0]
    had = dict(row)
    row.update({**(says or row), **changes, "commit_seq": counter["next_seq"]})
    counter["next_seq"] += 1
    if signer:
        signature = signer.keypair.to_nacl_signing_key().sign(signed_message(
            item, row["object_type"], row["parent_ref"], None, row["is_deleted"], row["version"], row["payload_hash"])).signature
        row.update(signature_user_id=signer_id, client_signature=signature if isinstance(
            row["client_signature"], (bytes, bytearray)) else signature.hex())
    return had


def reader_deletes(db, item, reader, reader_id):
    """The server has a delete of `item`, with the text it had, by somebody
    who may only read it: no device takes it."""
    server_says(db, item, None, reader, reader_id, version=_server_object(db, item)["version"] + 1, is_deleted=1)


def test_a_delete_the_log_refuses_ends_none_of_mine(server, tmp_path):  # noqa: F811
    """Alice may only read vpn. Her delete is nobody's, so mine goes above it:
    ended by hers, the item would live on everywhere without a word."""
    url, db = server
    laptop, alice, alice_id, _bob_id, _folder, entry, _dek, tab = _shared(url, tmp_path)
    try:
        assert tab.do("delete_entry", id=entry, fail=REQUEST_LOST)["view"]["dirty"] == [entry]
        reader_deletes(db, entry, alice, alice_id)
        tab = WebTab(url, tmp_path / "tab2.log", tab.close())
        view = tab.do("login", username="admin", password=PASSWORD)["view"]
        assert view["entries"] == [] and view["conflicts"] == [], view
        sent = tab.do("retry") if view["dirty"] else {"error": None, "view": view}
        assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["entries"] == [], sent
        row = _server_object(db, entry)
        assert row["is_deleted"] and row["signature_user_id"] == laptop.db.get_meta("user_id")
    finally:
        tab.kill()
        laptop.lock()
        alice.lock()


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    """The admin's page and an item in a folder Alice may only read."""
    laptop, alice, alice_id, _bob_id, folder, entry, _dek, tab = _shared(server[0], tmp_path)
    it = SimpleNamespace(db=server[1], laptop=laptop, alice=alice, alice_id=alice_id, my_id=laptop.db.get_meta("user_id"),
                         folder=folder, entry=entry, tab=tab)

    def reopen():
        it.tab = WebTab(server[0], tmp_path / "again.log", it.tab.close())
        return it.tab.do("login", username="admin", password=PASSWORD)["view"]

    it.reopen = reopen
    yield it
    it.tab.kill()
    laptop.lock()
    alice.lock()


def _make(tab, mode, parent, value="", **step):
    """A new folder or item; returns its id."""
    there = lambda view: {o["id"] for o in [*view["entries"], *view["nodes"]]}  # noqa: E731
    before = there(tab.do("view")["view"])
    (made,) = there(tab.do("save_object", mode=mode, name="new", parent=parent, fields=_fields(value), **step)["view"]) - before
    return made


@pytest.mark.parametrize("place", ["shared", "private"])
@pytest.mark.parametrize("what", ["changed", "new"])
def test_my_bytes_under_a_strangers_name_are_not_mine_arrived(team, place, what):
    """The server took my text and the pull failed; then it shows that very copy
    signed by Alice, who may not write there. No device takes it, and what was
    typed was unsent no more and shown nowhere: it was gone."""
    folder = team.folder if place == "shared" else _make(team.tab, "folder", "ROOT")
    if what == "changed":
        entry = _make(team.tab, "entry", folder, "old")
        _edit(team.tab, entry, "typed", fail=NO_PULL)
    else:
        entry = _make(team.tab, "entry", folder, "typed", fail=NO_PULL)
    server_says(team.db, entry, None, team.alice, team.alice_id)
    for view in (team.tab.do("refresh")["view"], team.reopen()):
        assert view["dirty"] == [entry] and view["conflicts"] == [] and _shown(view, entry) == "typed", view
    sent = team.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [] and _shown(sent["view"], entry) == "typed", sent
    assert _server_object(team.db, entry)["signature_user_id"] == team.my_id


def test_what_lies_in_my_new_folder_waits_with_it(team):
    """The new folder is shown under Alice's name, what I made in it under mine:
    without its folder that is in no place, and after a new start it was shown nowhere."""
    entry = _make(team.tab, "entry", team.folder, "typed", fail=REQUEST_LOST)
    folder = _make(team.tab, "folder", team.folder, fail=REQUEST_LOST)
    _edit(team.tab, entry, "typed", parent=folder, fail=NO_PULL)
    server_says(team.db, folder, None, team.alice, team.alice_id)
    for view in (team.tab.do("refresh")["view"], team.reopen()):
        assert set(view["dirty"]) == {folder, entry} and _shown(view, entry) == "typed", view
    sent = team.tab.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [] and _shown(sent["view"], entry) == "typed", sent


def test_a_copy_nobody_takes_ends_no_question(team):
    """hers is asked about; then the server shows the very bytes that wait here,
    one number above hers, signed by who may only read: no answer to anything."""
    first = _server_object(team.db, team.entry)["version"]
    _edit(team.tab, team.entry, "first", fail=REQUEST_LOST)
    mine = _edit(team.tab, team.entry, "second", fail=REQUEST_LOST, bodies=True)
    (sent,) = [o for call in mine["calls"] for o in call.get("sent", []) if o["id"] == team.entry]
    assert sent["version"] == first + 2
    server_says(team.db, team.entry, None, team.laptop, team.my_id, version=first + 1)
    asked = team.tab.do("refresh")["view"]
    assert asked["conflicts"] == [team.entry], asked
    server_says(team.db, team.entry, None, team.alice, team.alice_id, version=sent["version"],
                payload=base64.b64decode(sent["payload"]), payload_hash=sent["payload_hash"])
    view = team.tab.do("refresh")["view"]
    assert view["conflicts"] == view["dirty"] == [team.entry] and _shown(view, team.entry) == "second", view


@pytest.mark.parametrize("shown", ["an older one of mine", "mine of that number"])
def test_only_a_newer_copy_changes_an_open_question(alone, shown):
    """Hers is asked about; then the server shows a copy of mine again. The
    question was gone, and mine went over hers without a word."""
    db, entry = alone.db, alone.entry
    if shown == "mine of that number":
        alone.desk_edit("hers")
        hers = dict(_server_object(db, entry))
        old = alone.first
        server_says(db, entry, old)
        _edit(alone.tab, entry, "mine", fail=NO_PULL)
        mine = server_says(db, entry, hers)
        assert mine["version"] == hers["version"] and mine["payload_hash"] != hers["payload_hash"]
    else:
        _edit(alone.tab, entry, "first", fail=NO_PULL)
        mine = dict(_server_object(db, entry))
        _edit(alone.tab, entry, "mine", fail=REQUEST_LOST)
        alone.desk_edit("hers")
    asked = alone.tab.do("refresh")["view"]
    assert asked["conflicts"] == [entry] and _shown(asked, entry) == "mine", asked
    server_says(db, entry, mine)
    again = alone.tab.do("refresh")
    told = [text for text in again["alerts"] if "two_versions" in text or entry in text]
    assert bool(told) == (shown == "mine of that number"), again["alerts"]
    for view in (again["view"], alone.tab.do("retry")["view"]):
        assert view["conflicts"] == view["dirty"] == [entry] and _shown(view, entry) == "mine", view
    assert _server_object(db, entry)["payload_hash"] == mine["payload_hash"]


def test_an_answer_lost_and_then_a_new_folder_key_is_no_question(server, tmp_path):  # noqa: F811
    """The server's copy says the same under the new key: it has arrived."""
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    try:
        _edit(tab, entry, "typed", fail=ANSWER_LOST)
        _desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert _server_entry_dek(db, entry) == new_dek
        version = _server_object(db, entry)["version"]
        tab = WebTab(url, tmp_path / "tab2.log", tab.close())
        view = tab.do("login", username="admin", password=PASSWORD)["view"]
        assert view["dirty"] == [] and view["conflicts"] == [] and _shown(view, entry) == "typed", view
        assert _server_object(db, entry)["version"] == version
    finally:
        tab.kill()
        laptop.lock()
        alice.lock()


def test_my_text_stays_readable_while_the_team_log_does_not_open_its_key(server, tmp_path):  # noqa: F811
    """The page holds no team key while the server does not serve the log. Red
    on the parent: my own unsent text was shown as an item the page cannot open,
    in this tab and in the next one."""
    url, db = server
    laptop, alice, alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    tab.kill()
    alice.lock()
    _share_with_logged_member(url, laptop, alice_id, folder, "write")
    no_log = {"method": "GET", "path": "/api/team-log", "mode": "status", "status": 500, "always": True}
    tab = WebTab(url, tmp_path / "alice.log")
    try:
        assert tab.do("login", username="alice", password=PASSWORD)["error"] is None
        made = tab.do("save_object", mode="entry", name="new one", parent=folder, fields=_fields("typed"),
                      fail=REQUEST_LOST)
        (item,) = made["view"]["dirty"]
        assert _shown(made["view"], item) == "typed", made["view"]
        _desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        for next_tab in (False, True):
            if next_tab:
                tab = WebTab(url, tmp_path / "alice2.log", tab.close())
                view = tab.do("login", username="alice", password=PASSWORD, fail=no_log)["view"]
            else:
                view = tab.do("refresh", fail=no_log)["view"]
            assert view["teamLogRefused"] and view["dirty"] == [item], view
            assert _shown(view, item) == "typed", view
            # Only my own text: the colleague's item stays shut.
            assert all(e["password"] is None for e in view["entries"] if e["id"] == entry), view
        assert all(o["id"] != item for o in db._storage["vault_objects"])
        sent = tab.do("retry")
        assert sent["error"] is None and sent["view"]["dirty"] == [] and sent["view"]["conflicts"] == [], sent
        assert _shown(sent["view"], item) == "typed"
        assert _server_entry_dek(db, item) == new_dek
    finally:
        tab.kill()
        laptop.lock()
