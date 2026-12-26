"""R13 i16: a change the page imports as a conflict is kept, or dropped, by the user.

SecondAdminMachine with SEZAM_SM_PHONE=1: the page's move of an item met a
newer server copy, the server then said (twice) that it went back, and the
user took its state with the password. The page put the unsent move into the
file it downloaded and emptied its queue, as docs/ZNAME_OBMEDZENIA.md says
(rule (b)); the way out is Settings, "Import unsent changes". A server restored
from a backup does the same without any lie.

Walked to the end, that way out was closed whenever the server's copy was not
the one the change was made on. The import counted the change as a conflict but
did not queue it, unlike every other conflict of the page:
- "Keep my changes" skipped it and said nothing; Retry did not name it. Only
  "Use the server's version" did anything, and that drops it;
- after a password change elsewhere the queue goes aside for the previous
  password; a record with conflicts alone counted as empty, no banner offered
  it, and the change was gone without a word.

Real server, the real page (tests/web_tab.py) and a desktop.
"""

from __future__ import annotations

import copy
import json

import pytest

import server.app.main as server_main
from sezam import cli
from tests import server_field_lies as field_lies
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

NEW_PASSWORD = "another-integration-pw!"
CAUSES = ["a restored backup", "a server that lies"]


@pytest.fixture
def liar(monkeypatch):
    wrapped = field_lies.ReplyLiar(server_main.app)
    monkeypatch.setattr(server_main, "app", wrapped)
    return wrapped


class _Story:
    """The page's queued move of db01 (Fin to Ops, password "page") meets the
    laptop's edit of it (password "laptop"); then the server goes back."""

    def __init__(self, liar, server, tmp_path):  # noqa: F811
        self.liar, (self.url, self.db), self.tmp = liar, server, tmp_path
        self.laptop = _vault(tmp_path / "laptop", "admin")
        self.fin, self.ops = self.laptop.create_node("Fin"), self.laptop.create_node("Ops")
        self.item = self.laptop.create_entry(self.fin, "db01", [{"key": "password", "value": "first"}])
        cli._server_connect_flow(self.url, self.laptop, PASSWORD)
        self.tab = WebTab(self.url, tmp_path / "tab.log")
        assert self.tab.do("login", username="admin", password=PASSWORD)["error"] is None
        moved = self.tab.do("save_object", mode="entry", id=self.item, name="db01", parent=self.ops,
                            fields=[{"key": "password", "value": "page"}],
                            fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        assert moved["view"]["dirty"] == [self.item], moved
        self.laptop.update_entry(self.item, fields=[{"key": "password", "value": "laptop"}])
        assert _client(self.laptop, self.url).push()["conflicts"] == []

    def goes_back(self, cause: str, **answer) -> dict:
        if cause == "a restored backup":
            backup = copy.deepcopy(self.db._storage)
            self.laptop.create_node("Later")
            assert _client(self.laptop, self.url).push()["conflicts"] == []
            assert self.item in self.tab.do("refresh")["view"]["conflicts"]
            self.db._storage.clear()
            self.db._storage.update(backup)
            _client(self.laptop, self.url).full_resync(confirmed=True)  # each device's step 3
            return self.tab.do("refresh", **answer)
        assert self.item in self.tab.do("refresh")["view"]["conflicts"]
        self.liar.lie = ("PullResponse.head_commit_seq", 2, [])
        try:
            return self.tab.do("refresh", **answer)
        finally:
            self.liar.lie = None

    def imported(self, cause: str) -> dict:
        """The user takes that server's state, then imports the file."""
        taken = self.goes_back(cause, confirm=True)
        assert [c.split(" ")[0] for c in taken["confirms"]] == ["sync.rollback_confirm"], taken
        assert not taken["view"]["dirty"] and not taken["view"]["conflicts"], taken["view"]
        (text,) = taken["downloads"]
        self.file = text
        assert self.item in {o["id"] for o in json.loads(text)["objects"]}
        assert self.tab.do("refresh")["error"] is None  # an honest server again
        back = self.tab.do("import_unsent", text=text)
        assert back["error"] is None and back["view"]["conflicts"] == [self.item], back
        return back

    def on_the_server(self) -> tuple[str, str]:
        """(folder, password) as another browser and the laptop read it."""
        other = WebTab(self.url, self.tmp / "other.log")
        try:
            fresh = other.do("login", username="admin", password=self.password())
            assert fresh["error"] is None, fresh
            (shown,) = [e for e in fresh["view"]["entries"] if e["id"] == self.item]
        finally:
            other.kill()
        _client(self.laptop, self.url).full_resync(confirmed=True)
        (row,) = self.laptop.db.fetchall("SELECT node_id FROM entries WHERE id = ? AND is_deleted = 0", (self.item,))
        assert (row["node_id"], self.laptop.get_field_value(self.item, "password")) == (
            shown["parent_ref"], shown["password"])
        return {self.fin: "Fin", self.ops: "Ops"}[shown["parent_ref"]], shown["password"]

    changed = False

    def password(self) -> str:
        return NEW_PASSWORD if self.changed else PASSWORD

    def the_laptop_changes_the_password(self) -> None:
        proof = self.laptop.change_password(PASSWORD, NEW_PASSWORD)
        proof[:] = b"\x00" * len(proof)
        self.laptop.unlock(NEW_PASSWORD)
        _client(self.laptop, self.url).push()
        self.changed = True

    def reload(self) -> dict:
        idb = self.tab.close()
        self.tab = WebTab(self.url, self.tmp / "tab.log", idb)
        return self.tab.do("login", username="admin", password=self.password(), old_password=PASSWORD)


@pytest.fixture
def story(liar, server, tmp_path):  # noqa: F811
    made = _Story(liar, server, tmp_path)
    yield made
    made.tab.kill()
    made.laptop.lock()


@pytest.mark.parametrize("cause", CAUSES)
def test_keep_my_changes_sends_what_was_imported(story, cause):
    story.imported(cause)
    kept = story.tab.do("keep_mine", confirm=True)
    assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    assert story.on_the_server() == ("Ops", "page")


@pytest.mark.parametrize("cause", CAUSES)
def test_nothing_goes_out_before_the_user_chooses(story, cause):
    """Retry and a reload name the conflict and leave the server's copy; the
    user's other choice drops the change."""
    story.imported(cause)
    retried = story.tab.do("retry")
    assert "Sync conflict" in (retried["error"] or ""), retried
    again = story.reload()
    assert again["error"] is None and again["view"]["conflicts"] == [story.item], again
    assert story.on_the_server() == ("Fin", "laptop")
    dropped = story.tab.do("use_server")
    assert dropped["error"] is None and not dropped["view"]["dirty"] and not dropped["view"]["conflicts"], dropped
    assert story.on_the_server() == ("Fin", "laptop")


@pytest.mark.parametrize("cause", CAUSES)
def test_a_password_change_elsewhere_sets_it_aside_and_restores_it(story, cause):
    story.imported(cause)
    story.the_laptop_changes_the_password()
    ended = story.tab.do("retry")
    assert not ended["view"]["token"], ended
    signed_in = story.reload()
    assert signed_in["error"] is None and signed_in["view"]["set_aside"], signed_in["view"]
    restored = story.tab.do("restore_set_aside", password=PASSWORD, confirm=True)
    assert story.item in restored["view"]["conflicts"] and not restored["view"]["set_aside"], restored
    assert story.on_the_server() == ("Fin", "laptop")
    kept = story.tab.do("keep_mine", confirm=True)
    assert kept["error"] is None and not kept["view"]["dirty"], kept
    assert story.on_the_server() == ("Ops", "page")


@pytest.mark.parametrize("cause", CAUSES)
def test_a_user_who_says_no_keeps_the_queue(story, cause):
    """The question is not answered with yes: nothing leaves the queue, and
    nothing is downloaded. Against the honest server the change is an ordinary
    conflict; against the restored one the page keeps asking."""
    refused = story.goes_back(cause)
    assert "sync.rollback_cancelled" in (refused["error"] or ""), refused
    assert refused["view"]["dirty"] == [story.item] and not refused["downloads"], refused
    if cause == "a server that lies":
        kept = story.tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"], kept
        assert story.on_the_server() == ("Ops", "page")


def test_a_folder_key_the_server_holds_under_a_newer_password_is_never_queued(story):
    """The file again, after its folder came back and the password changed: the
    folder's key is held here, sealed under the new password. The copy from
    the file is a conflict and stays out of the queue: Retry sends no key."""
    taken = story.imported("a restored backup")
    text = story.file
    assert not [i for i in story.tab.do("keep_mine", confirm=True)["view"]["dirty"]], taken
    keys = {o["id"] for o in json.loads(text)["objects"] if o["object_type"] == "dek"}
    assert keys, text
    story.the_laptop_changes_the_password()
    assert story.reload()["error"] is None
    again = story.tab.do("import_unsent", text=text, confirm=True, takeover_password=PASSWORD)
    assert again["error"] is None and not keys & set(again["view"]["dirty"]), again["view"]
    before = {o["id"]: o["payload_hash"] for o in story.db._storage["vault_objects"] if o["id"] in keys}
    story.tab.do("retry")
    assert {o["id"]: o["payload_hash"] for o in story.db._storage["vault_objects"] if o["id"] in keys} == before
