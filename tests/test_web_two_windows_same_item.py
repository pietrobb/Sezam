"""Package 3.2, the page in two windows of one browser: they share one queue of unsent changes.

A window read what the other one had typed only when it wrote the queue itself,
and then its own text for that item won, whatever lay there. So a text typed in
the first window was replaced by the second one, which still showed the old
one, without a word: unsent, it existed nowhere any more; sent, it was written
over on the server. Each test here has window A type and window B go on.
"""

from __future__ import annotations

import pytest

from tests.test_integration_client_server import server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_unsent_until_pulled import NO_PULL, REQUEST_LOST, _edit, _fields, _make, _shown, alone  # noqa: F401


@pytest.fixture
def windows(alone):  # noqa: F811
    """(A, B, the item): both signed in, both show v1."""
    first = alone.tab
    return first, alone.open(first.do("dump_idb")["data"]), alone.entry


@pytest.mark.parametrize("sent", [False, True], ids=["A never sent it", "A sent it, not read back"])
@pytest.mark.parametrize("then", ["types", "deletes"])
def test_what_the_other_window_typed_is_shown_before_it_is_replaced(alone, windows, sent, then):  # noqa: F811
    """Red on the parent: B's change replaced A's text without a word."""
    a, b, item = windows
    _edit(a, item, "typed in A", fail=NO_PULL if sent else REQUEST_LOST)
    a.share_storage(b)

    def again():
        return _edit(b, item, "typed in B") if then == "types" else b.do("delete_entry", id=item)

    b.do("select_entry", id=item)
    told = again()
    assert "entry.changed_meanwhile" in (told["error"] or ""), told
    assert _shown(told["view"], item) == "typed in A" == told["view"]["selectedPassword"]
    assert not [c for c in told["calls"] if c["method"] == "POST" and c["path"] == "/api/sync"], told["calls"]
    after = alone.open(b.do("dump_idb")["data"]).do("view")["view"]
    assert _shown(after, item) == "typed in A"
    # Told, he does it again: now it is his choice, and no question more.
    done = again()
    assert done["error"] is None and done["view"]["dirty"] == [] and done["view"]["conflicts"] == [], done
    if then == "types":
        assert alone.desk_value() == "typed in B"
    else:
        assert done["view"]["entries"] == []


@pytest.mark.parametrize("by", ["the other window", "a pull"])
def test_told_once_the_open_form_goes_over_the_other_text(alone, windows, by):  # noqa: F811
    """The form stays open and its Save is the choice: it was told the same again and again."""
    a, b, item = windows
    more = {}
    if by == "a pull":
        alone.desk_edit("theirs")
        more = {"pull_while_open": True}
    else:
        _edit(a, item, "theirs", fail=REQUEST_LOST)
        a.share_storage(b)
    done = _edit(b, item, "mine", taps=2, **more)
    assert done["error"] is None and done["view"]["dirty"] == [] and _shown(done["view"], item) == "mine", done
    assert alone.desk_value() == "mine"


def test_saved_again_my_own_text_is_nobody_elses(alone):  # noqa: F811
    """Offline the form stays open: the text is kept, shown, and Save says the same as the first time."""
    alone.tab.do("select_entry", id=alone.entry)
    once = _edit(alone.tab, alone.entry, "typed", fail=REQUEST_LOST)
    assert once["view"]["selectedPassword"] == "typed" and once["view"]["dirty"] == [alone.entry], once
    again = _edit(alone.tab, alone.entry, "typed on", taps=2, fail=REQUEST_LOST)
    assert again["error"] == once["error"] and again["view"]["selectedPassword"] == "typed on", again
    assert alone.tab.do("retry")["error"] is None and alone.desk_value() == "typed on"


def test_an_item_the_other_window_typed_on_is_not_deleted_unseen(alone, windows):  # noqa: F811
    """The same for an item that never left the browser: its delete leaves nothing behind."""
    a, _b, _item = windows
    made = a.do("save_object", mode="entry", name="new", parent=alone.folder, fields=_fields("first"),
                die_at=1)  # queued, and the browser dies before the request
    a, b = alone.open(made["idb"]), alone.open(made["idb"])
    (new,) = a.do("view")["view"]["dirty"]
    b.do("set_idb", idb=_edit(a, new, "typed on in A", die_at=1)["idb"])
    told = b.do("delete_entry", id=new)
    assert "entry.changed_meanwhile" in (told["error"] or ""), told
    assert _shown(told["view"], new) == "typed on in A" and told["view"]["dirty"] == [new], told
    gone = b.do("delete_entry", id=new)
    assert gone["error"] is None and gone["view"]["dirty"] == [], gone


@pytest.mark.parametrize("by", ["another save", "a pull"])
def test_what_the_other_window_typed_is_shown_once_this_one_has_it(alone, windows, by):  # noqa: F811
    """B took A's text into its queue and went on showing the old one: what was
    typed next in B went over a text nobody had seen."""
    a, b, item = windows
    _edit(a, item, "typed in A", fail=REQUEST_LOST)
    a.share_storage(b)
    if by == "a pull":
        met = b.do("refresh")
    else:
        met = b.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("x"), fail=REQUEST_LOST)
    assert item in met["view"]["dirty"] and _shown(met["view"], item) == "typed in A", met["view"]


@pytest.mark.parametrize("by", ["another save", "a pull"])
def test_a_new_folder_of_the_other_window_opens_here(alone, windows, by):  # noqa: F811
    """Its key waits in the queue with it: this window never held it."""
    a, b, _item = windows
    folder = _make(a, "folder", alone.folder, fail=REQUEST_LOST)
    new = _make(a, "entry", folder, "typed in A", fail=REQUEST_LOST)
    a.share_storage(b)
    if by == "a pull":
        met = b.do("refresh")
    else:
        met = b.do("save_object", mode="entry", name="other", parent=alone.folder, fields=_fields("x"), fail=REQUEST_LOST)
        assert [e["name"] for e in met["view"]["entries"]].count("other") == 1, met
    assert _shown(met["view"], new) == "typed in A", met
    sent = b.do("retry")
    assert sent["error"] is None and sent["view"]["dirty"] == [], sent


def test_what_the_other_window_sent_ends_here_too(alone, windows):  # noqa: F811
    """A is closed before it read back what it sent; B has pulled that copy
    before the change joined its queue: no later pull brings it once more."""
    a, b, item = windows
    _edit(a, item, "typed in A", fail=NO_PULL)
    a.share_storage(b)
    b.do("refresh")
    view = b.do("refresh")["view"]
    assert view["dirty"] == [] and view["conflicts"] == [] and _shown(view, item) == "typed in A", view


def test_the_form_opens_with_what_the_item_says_now(alone):  # noqa: F811
    """The item stays open beside the tree while a pull brings a colleague's
    text. Its Edit button opened the old one, and the save went over hers."""
    alone.tab.do("select_entry", id=alone.entry)
    alone.desk_edit("theirs", name="her name")
    assert alone.tab.do("refresh")["error"] is None
    assert alone.tab.do("edit_button")["data"] == "her name"


def test_the_form_goes_over_no_text_it_never_showed(alone):  # noqa: F811
    """The same while the form is open: the pull on its way ends, and the
    colleague's text lay under the one being typed, which took its place."""
    alone.desk_edit("theirs")
    told = _edit(alone.tab, alone.entry, "mine", pull_while_open=True)
    assert "entry.changed_meanwhile" in (told["error"] or ""), told
    assert _shown(told["view"], alone.entry) == "theirs" and told["view"]["dirty"] == [], told
    assert _edit(alone.tab, alone.entry, "mine")["error"] is None and alone.desk_value() == "mine"
