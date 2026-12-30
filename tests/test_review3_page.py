"""Two windows of one browser (recheck of package 3.2): what is typed in one is
not lost because of what the other one did with the same item meanwhile."""
from __future__ import annotations

import copy

import pytest

from tests import web_tab
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_sender import NEW_PASSWORD
from tests.test_web_unsent_until_pulled import (  # noqa: F401
    NO_PULL,
    REQUEST_LOST,
    _client,
    _edit,
    _fields,
    _shown,
    alone,
)
from tests.web_tab import WebTab


@pytest.mark.parametrize("then", ["types", "deletes"])
@pytest.mark.parametrize("offline", [False, True], ids=["online", "offline"])
def test_typed_on_after_the_other_window_sent_the_first_text(alone, then, offline):  # noqa: F811
    """I type in window B and the request is lost. Sync in window A sends that text and reads it
    back, so it leaves the queue both share. Back in B I type on in the same item, or delete it."""
    a, item = alone.tab, alone.entry
    b = alone.open(a.do("dump_idb")["data"])
    assert _edit(b, item, "first", fail=REQUEST_LOST)["view"]["dirty"] == [item]
    b.share_storage(a)
    a.do("refresh")
    done = a.do("retry")
    assert done["error"] is None and done["view"]["dirty"] == [] and alone.desk_value() == "first", done
    a.share_storage(b)
    more = {"fail": REQUEST_LOST} if offline else {}
    told = _edit(b, item, "second", **more) if then == "types" else b.do("delete_entry", id=item, **more)
    view = alone.open(b.do("dump_idb")["data"]).do("view")["view"]
    assert view["dirty"] == ([item] if offline else []), (told["error"], view)
    assert [e["password"] for e in view["entries"]] == (["second"] if then == "types" else []), (told["error"], view)
    if not offline:
        assert told["error"] is None and _client(alone.laptop, alone.url).pull() is not None
        rows = alone.laptop.db.fetchall("SELECT is_deleted FROM entries WHERE id = ?", (item,))
        assert [r["is_deleted"] for r in rows] == [int(then == "deletes")]
        assert then == "deletes" or alone.desk_value() == "second"


@pytest.mark.parametrize("both", [False, True], ids=["typed in A", "typed in B, then in A"])
def test_set_aside_work_brought_back_beside_another_window(alone, both):  # noqa: F811
    """Typed offline, then a new password sets it aside. Window A types the same item (unsent);
    window B, which does not know yet, brings the set-aside work back: A's stays, the older one is
    in the file, once, and opening that file asks."""
    item = alone.entry
    _edit(alone.tab, item, "before", fail=REQUEST_LOST)
    change_keys(alone.laptop, PASSWORD, NEW_PASSWORD)
    alone.laptop.unlock(NEW_PASSWORD)
    _client(alone.laptop, alone.url).push()
    idb = alone.tab.close()
    tabs = []
    for n in range(2):
        tab = WebTab(alone.url, alone.tmp / f"aside{n}.log", idb)
        tabs.append(tab)
        alone.tabs.append(tab)
        signed = tab.do("login", username="admin", password=NEW_PASSWORD)
        assert signed["error"] is None and signed["view"]["set_aside"], signed
    a, b = tabs
    if both:
        _edit(b, item, "between", fail=REQUEST_LOST)
        b.share_storage(a)
        a.do("refresh")
    _edit(a, item, "after", fail=REQUEST_LOST)
    a.share_storage(b)
    back = b.do("restore_set_aside", password=PASSWORD)
    assert _shown(back["view"], item) == "after", back
    assert len(back["downloads"]) == 1, "the text typed before the new password is nowhere"
    opened = b.do("import_unsent", text=back["downloads"][0])
    assert opened["view"]["conflicts"] == [item], opened
    assert b.do("keep_mine", confirm=True)["error"] is None and alone.desk_value() == "before"


def test_a_restored_server_taken_in_one_window_keeps_what_the_other_typed(alone):  # noqa: F811
    """Both windows hold an unsent text. The server went back to a backup, window A is closed, and window B
    takes the server's state (the user says yes), which puts B's own text into a file: A's stays queued."""
    a = alone.tab
    made = a.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("o1"))
    other = next(e["id"] for e in made["view"]["entries"] if e["name"] == "other")
    b = alone.open(a.do("dump_idb")["data"])
    backup = copy.deepcopy(alone.db._storage)
    alone.desk_edit("later")
    assert a.do("refresh")["error"] is None and b.do("refresh")["error"] is None
    _edit(b, other, "typed in B", fail=REQUEST_LOST)
    b.share_storage(a)
    _edit(a, alone.entry, "typed in A", fail=REQUEST_LOST)
    a.share_storage(b)
    alone.db._storage.clear()
    alone.db._storage.update(backup)
    took = b.do("refresh", confirm=True)
    assert took["error"] is None and took["confirms"] and len(took["downloads"]) == 1, took
    third = b.do("save_object", mode="entry", name="third", parent=alone.folder, fields=_fields("t"))
    assert third["error"] is None, third
    view = alone.open(b.do("dump_idb")["data"]).do("view")["view"]
    assert _shown(view, alone.entry) == "typed in A", view


@pytest.fixture
def asked(alone):  # noqa: F811
    """(A, B, the item): the desktop wrote "theirs", I typed "mine", unsent; both windows show mine and ask."""
    alone.desk_edit("theirs")
    a = alone.tab
    assert "Sync conflict" in _edit(a, alone.entry, "mine")["error"]
    b = alone.open(a.do("dump_idb")["data"])
    assert b.do("view")["view"]["conflicts"] == [alone.entry] == a.do("view")["view"]["conflicts"]
    return a, b, alone.entry


def test_kept_here_after_the_other_window_took_the_servers(alone, asked):  # noqa: F811
    """The later answer counts. "Keep my changes" found the row gone from the record both share and did nothing."""
    a, b, item = asked
    assert a.do("use_server")["error"] is None
    a.share_storage(b)
    done = b.do("keep_mine", confirm=True)
    assert done["error"] is None and done["view"]["dirty"] == [] == done["view"]["conflicts"], done
    assert _shown(done["view"], item) == "mine" == alone.desk_value()


def test_a_question_ends_with_the_change_it_is_about(alone):  # noqa: F811
    """A asks and I take the server's text there. B still held my change without a question; its
    pull made one, about a change that is nowhere: no answer ended it."""
    a, item = alone.tab, alone.entry
    _edit(a, item, "mine", fail=REQUEST_LOST)
    b = alone.open(a.do("dump_idb")["data"])
    alone.desk_edit("theirs")
    b.share_storage(a)
    assert a.do("refresh")["view"]["conflicts"] == [item] and a.do("use_server")["error"] is None
    a.share_storage(b)
    for window in (b, alone.open(b.do("dump_idb")["data"])):
        view = window.do("refresh")["view"]
        assert view["conflicts"] == [] == view["dirty"] and _shown(view, item) == "theirs", view


@pytest.mark.parametrize("by", ["another save", "a pull"])
def test_what_the_other_window_ended_shows_the_servers_text(alone, asked, by):  # noqa: F811
    """B went on showing "mine" with "theirs" as the copy it holds: typed on over "mine", it replaced theirs unseen."""
    a, b, item = asked
    assert a.do("use_server")["error"] is None
    a.share_storage(b)
    if by == "a pull":
        met = b.do("refresh")
    else:
        met = b.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("x"), fail=REQUEST_LOST)
    assert item not in met["view"]["dirty"] and _shown(met["view"], item) == "theirs", met


@pytest.mark.parametrize("new", [False, True], ids=["an item of the server", "a new item"])
def test_what_the_other_window_sent_is_shown_until_the_pull(alone, new):  # noqa: F811
    """B holds only the copy before it, or none: showing that would look like a text gone.
    Typed on, it is B's own text again, and a pull shows it. (A new one waits for a pull first.)"""
    b, item = alone.tab, alone.entry
    if new:
        made = b.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("mine"), fail=REQUEST_LOST)
        (item,) = made["view"]["dirty"]
    else:
        _edit(b, item, "mine", fail=REQUEST_LOST)
    a = alone.open(b.do("dump_idb")["data"])
    assert a.do("retry")["view"]["dirty"] == []
    a.share_storage(b)
    met = b.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("x"), fail=REQUEST_LOST)
    assert item not in met["view"]["dirty"] and _shown(met["view"], item) == "mine", met
    assert not new or _shown(b.do("refresh")["view"], item) == "mine"
    assert _shown(_edit(b, item, "mine on")["view"], item) == "mine on"


def test_what_the_other_window_dropped_is_gone_with_the_next_pull(alone):  # noqa: F811
    """A deletes a new item that never left the browser. The server never had it, so no pull of B brings
    a word about it: B showed it as an item of the server until its next start."""
    made = alone.tab.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("n"),
                        die_at=1)  # queued, and the browser dies before the request
    a, b = alone.open(made["idb"]), alone.open(made["idb"])
    (new,) = a.do("view")["view"]["dirty"]
    assert a.do("delete_entry", id=new)["error"] is None
    a.share_storage(b)
    b.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("x"), fail=REQUEST_LOST)
    view = b.do("refresh")["view"]
    assert new not in [*view["dirty"], *(e["id"] for e in view["entries"])], view


def test_the_servers_text_is_shown_when_no_pull_follows(alone, asked):  # noqa: F811
    """I take the server's text and the network goes. "mine" stayed on the screen as the server's text, and
    what I typed next named no copy it was made on."""
    a, _b, item = asked
    took = a.do("use_server", fail=NO_PULL)
    assert took["error"] and took["view"]["dirty"] == [] and _shown(took["view"], item) == "theirs", took
    after = _edit(a, item, "after", fail=REQUEST_LOST)["view"]
    assert after["dirty"] == [item] and after["madeOn"][item], after
    alone.desk_edit("theirs again")
    asks = a.do("retry")
    assert asks["view"]["conflicts"] == [item] and alone.desk_value() == "theirs again", asks


def test_what_the_other_window_typed_is_shown_when_no_pull_follows(alone, asked):  # noqa: F811
    """The same, and B answered "keep" and typed on meanwhile: that one waits here now, and is what the item says."""
    a, b, item = asked
    b.do("keep_mine", confirm=True, fail=REQUEST_LOST)
    _edit(b, item, "mine on", fail=REQUEST_LOST)
    b.share_storage(a)
    took = a.do("use_server", fail=NO_PULL)
    assert took["view"]["dirty"] == [item] and _shown(took["view"], item) == "mine on", took


@pytest.mark.parametrize("newer", [False, True], ids=["it would wait", "it would ask"])
def test_a_file_opened_beside_another_window_counts_what_it_took(alone, newer):  # noqa: F811
    """A typed the same item since: its text stays, the one in the file is not taken, and the page says so."""
    a, item = alone.tab, alone.entry
    b = alone.open(a.do("dump_idb")["data"])
    _edit(b, item, "in the file", fail=REQUEST_LOST)
    (saved,) = b.do("export_unsent")["downloads"]
    if newer:
        alone.desk_edit("theirs")
        a.do("refresh")
    b = alone.open(a.do("dump_idb")["data"])
    _edit(a, item, "typed in A", fail=REQUEST_LOST)
    a.share_storage(b)
    done = b.do("import_unsent", text=saved, say=True)
    assert _shown(done["view"], item) == "typed in A", done
    assert '"queued":0,"conflicted":0,"skipped":1' in done["error"], done["error"]


def test_a_new_item_the_other_window_sent_is_deleted_there_too(alone):  # noqa: F811
    """B still thinks it never left the browser: the delete only emptied its own queue, and the item came back."""
    made = alone.tab.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("n"),
                        die_at=1)  # queued, and the browser dies before the request
    a, b = alone.open(made["idb"]), alone.open(made["idb"])
    (new,) = b.do("view")["view"]["dirty"]
    assert a.do("retry")["view"]["dirty"] == []
    a.share_storage(b)
    done = b.do("delete_entry", id=new)
    assert done["error"] is None and done["view"]["dirty"] == [], done
    assert [e["id"] for e in alone.open(b.do("dump_idb")["data"]).do("view")["view"]["entries"]] == [alone.entry]


def test_a_window_from_before_a_new_password_says_so_at_a_delete(alone):  # noqa: F811
    """It cannot read the record any more: not "damaged", but the sentence every other change there ends with."""
    made = alone.tab.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("n"),
                        die_at=1)
    b = alone.open(made["idb"])
    (new,) = b.do("view")["view"]["dirty"]
    change_keys(alone.laptop, PASSWORD, NEW_PASSWORD)
    alone.laptop.unlock(NEW_PASSWORD)
    _client(alone.laptop, alone.url).push()
    a = WebTab(alone.url, alone.tmp / "after.log", made["idb"])
    alone.tabs.append(a)
    assert a.do("login", username="admin", password=NEW_PASSWORD)["error"] is None
    _edit(a, alone.entry, "typed", fail=REQUEST_LOST)
    a.share_storage(b)
    told = b.do("delete_entry", id=new)
    assert "sync.stale_tab" in told["error"] and "Invalid encrypted" not in told["error"], told


# The page as a pull left it, but for what a test changes in the server's copy `id`, and which keys open.
SHOWS = """
tabActions.show_servers = async step => {
  const state = page('state');
  const held = state.syncObjects[step.id] = { ...state.syncObjects[step.id], ...step.copy };
  if (step.old_keys) { state.supersededDeks = state.deks; state.deks = {}; }
  const open = page('openWebCopy');
  if (step.says) context.openWebCopy = (...args) => ({ ...open(...args), ...step.says });
  await page('showWebServerCopy')(held, await page('ensureSodium')());
  const { _undecryptable = false, signer, owner_id, personal } = state.entries[step.id] || state.nodes[step.id] || {};
  stepData = { shown: { _undecryptable, signer, owner_id, personal }, keys: Object.keys(state.deks) };
  return null;
};
"""


@pytest.fixture
def shows(alone, monkeypatch):  # noqa: F811
    monkeypatch.setattr(web_tab, "TAB", web_tab.TAB + SHOWS)
    tab = WebTab(alone.url, alone.tmp / "shows.log")
    alone.tabs.append(tab)
    assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
    return lambda item, **step: tab.do("show_servers", id=item, **step)["data"]


def test_a_key_the_other_window_sent_is_not_opened_again(alone, shows):  # noqa: F811
    """A new folder's key ends in the queue with its folder. Which keys open here a pull decides: one that
    it withheld (the team log was refused) does not come back with "show the server's copy"."""
    key = next(row["id"] for row in alone.db._storage["vault_objects"] if row["object_type"] == "dek")
    assert shows(key, old_keys=True)["keys"] == []


def test_the_servers_copy_is_shown_as_a_pull_shows_it(alone, shows):  # noqa: F811
    """With the signer and the owner it names, and only when a key of today opens it. A folder that calls
    itself personal is so only when this account signed it."""
    me = shows(alone.folder, says={"personal": True})["shown"]
    assert me["personal"] is True and me["signer"], me
    hers = {"signer": "HER ID", "owner_id": "AN OWNER"}
    assert shows(alone.folder, copy=hers, says={"personal": True})["shown"] == {
        "_undecryptable": False, "personal": False, **hers}
    assert shows(alone.entry, copy=hers, old_keys=True)["shown"] == {"_undecryptable": True, **hers}


def test_a_question_about_a_key_alone_stays(alone):  # noqa: F811
    """A file from before a new password: its new folder went out since, and only the wrap of the folder's
    key is another one. That question never had a change beside it, so it does not end with one."""
    made = alone.tab.do("save_object", mode="folder", name="New", parent=alone.folder, fail=REQUEST_LOST)
    assert made["error"], made
    (saved,) = alone.tab.do("export_unsent")["downloads"]
    assert alone.tab.do("retry")["view"]["dirty"] == []
    change_keys(alone.laptop, PASSWORD, NEW_PASSWORD)
    alone.laptop.unlock(NEW_PASSWORD)
    _client(alone.laptop, alone.url).push()
    tab = WebTab(alone.url, alone.tmp / "new.log", alone.tab.close())
    alone.tabs.append(tab)
    assert tab.do("login", username="admin", password=NEW_PASSWORD)["error"] is None
    done = tab.do("import_unsent", text=saved, confirm=True, takeover_password=PASSWORD, say=True)
    assert '"queued":0,"conflicted":1,' in done["error"] and len(done["view"]["conflicts"]) == 1, done
