"""The server went back to a backup. The person downloads again and opens the
saved copy, as the program says: "'sezam restore PATH' opens it and sends again
what the server lost" (sync_push._requeue_lost_by_restore).

What this desktop had sent goes up again, on the older copy of its own the
server has. Any other copy there may be what somebody typed on the restored
server: it is asked about, and neither text takes the other's place unasked
(review A of package 3.2, B2).
"""

import copy

import pytest

from sezam.vault import oplock, pending_states
from sezam.vault.crud import Vault
from sezam.vault.snapshots import install_staged, stage_file
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_only_a_pull_ends_an_unsent_edit import _asked, _no_pull
from tests.test_only_the_sender_gives_the_key import (  # noqa: F401
    _opened, _typed, _unsent, _value, requests, team,
)


def _went_back(storage, backup):
    storage.clear()
    storage.update(copy.deepcopy(backup))


def _opened_from_the_saved_copy(t):
    """(vault, client) after 'Download again' and 'sezam restore' of the copy it saved."""
    saved = t.client.full_resync(confirmed=True)["saved_to"]
    path = t.admin.db.path.parent
    t.admin.lock()
    install_staged(path, stage_file(path, saved, "Backup"))
    vault = Vault(path)
    vault.unlock(PASSWORD)
    return vault, _client(vault, t.url)


@pytest.mark.parametrize("what", ["edit", "edit, typed on", "edited twice", "rename of a folder", "moved", "new item"])
def test_what_the_server_lost_goes_up_again_from_the_saved_copy(team, server, what):  # noqa: F811
    t, storage, item = team, server[1]._storage, team.own
    other = t.admin.create_node("Other")
    assert t.client.push()["conflicts"] == []
    backup = copy.deepcopy(storage)
    if what == "rename of a folder":
        t.admin.rename_node(t.mine, "typed")
    elif what == "moved":
        t.admin.move_entry(item, other)
    elif what == "new item":
        item = t.admin.create_entry(t.mine, "new", _typed("typed"))
    else:
        t.admin.update_entry(item, fields=_typed("typed"))
    assert t.client.push()["conflicts"] == []
    if what == "edited twice":
        t.admin.update_entry(item, fields=_typed("typed on"))
        assert t.client.push()["conflicts"] == []
    assert _unsent(t.admin) == set()
    _went_back(storage, backup)

    vault, client = _opened_from_the_saved_copy(t)
    if what == "edit, typed on":
        vault.update_entry(item, fields=_typed("typed on"))
    client.pull()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()

    t.second_client.full_resync(confirmed=True)
    if what == "rename of a folder":
        assert t.second.read_node(t.mine)["name"] == "typed"
    elif what == "moved":
        assert t.second.read_entry(item)["node_id"] == other
    else:
        assert _value(t.second, item) == ("typed on" if "on" in what or "twice" in what else "typed")
    vault.lock()


@pytest.mark.parametrize("texts, last, keep", [
    (("typed",), "confirmed", "server"),
    (("typed", "typed on"), "confirmed", "local"),
    (("typed", "typed on"), "no pull after it", "server"),
    (("typed", "typed on"), "no pull after it", "local"),
    (("typed", "more", "typed on"), "not sent", "local"),
])
def test_what_somebody_typed_on_the_restored_server_is_asked_about(team, server, monkeypatch, texts, last, keep):  # noqa: F811
    """Bob's text has number 2 there. Mine has number 2, 3 or 4. Sent without a pull after it, it took the place of
    Bob's; confirmed or not sent it was refused for good. In no case was anybody asked."""
    t, storage = team, server[1]._storage
    backup = copy.deepcopy(storage)
    for text in texts[:-1]:
        t.admin.update_entry(t.x, fields=_typed(text))
        assert t.client.push()["conflicts"] == []
    t.admin.update_entry(t.x, fields=_typed(texts[-1]))
    if last != "not sent":
        back = _no_pull(t.client, monkeypatch) if last == "no pull after it" else lambda: None
        assert t.client.push()["conflicts"] == []
        back()
    _went_back(storage, backup)
    t.bobs.full_resync(confirmed=True)
    t.bob.update_entry(t.x, fields=_typed("Bob's"))
    assert t.bobs.push()["conflicts"] == []

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    client.push()
    t.bobs.pull()
    assert (_value(t.bob, t.x), _value(vault, t.x)) == ("Bob's", texts[-1])
    assert _asked(client) == [t.x] and t.x in _unsent(vault)

    client.resolve_conflict(t.x, keep)
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    t.bobs.pull()
    assert _value(t.bob, t.x) == _value(vault, t.x) == (texts[-1] if keep == "local" else "Bob's")
    vault.lock()


def test_a_colleagues_older_copy_is_asked_about_too(team, server):  # noqa: F811
    """The backup has Bob's text of before mine: no pull told which copy that is, so I am asked, once."""
    t, storage = team, server[1]._storage
    backup = copy.deepcopy(storage)
    t.admin.update_entry(t.x, fields=_typed("typed"))
    assert t.client.push()["conflicts"] == []
    _went_back(storage, backup)

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    assert _asked(client) == [t.x] and _value(vault, t.x) == "typed"
    client.resolve_conflict(t.x, "local")
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    t.bobs.full_resync(confirmed=True)
    assert _value(t.bob, t.x) == "typed"
    vault.lock()


def test_a_change_that_got_lost_on_the_way_goes_up_on_the_copy_it_was_made_on(team, server, monkeypatch):  # noqa: F811
    """Bob's text is on the restored server as I had it when I typed: there is nothing to ask."""
    t, storage = team, server[1]._storage
    backup = copy.deepcopy(storage)
    t.admin.update_entry(t.own, fields=_typed("typed"))  # what the server loses, so that it went back
    assert t.client.push()["conflicts"] == []
    t.admin.update_entry(t.x, fields=_typed("typed over Bob's"))
    real = t.client._request

    def lost(method, path, *args, **kwargs):
        if (method, path) == ("POST", "/api/sync"):
            raise RuntimeError("no connection")
        return real(method, path, *args, **kwargs)

    with monkeypatch.context() as line_down, pytest.raises(RuntimeError, match="no connection"):
        line_down.setattr(t.client, "_request", lost)
        t.client.push()
    _went_back(storage, backup)

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    assert _asked(client) == []
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    t.bobs.full_resync(confirmed=True)
    assert (_value(t.bob, t.x), _value(vault, t.own)) == ("typed over Bob's", "typed")
    vault.lock()


def test_what_a_waiting_new_key_names_keeps_its_base(team, server):  # noqa: F811
    """A waiting re-key sends its rows and settles their conflicts itself, until 3.3."""
    t, storage = team, server[1]._storage
    backup = copy.deepcopy(storage)
    t.admin.update_entry(t.own, fields=_typed("typed"))
    assert t.client.push()["conflicts"] == []
    t.admin.update_entry(t.own, fields=_typed("typed on"))
    _went_back(storage, backup)

    def base():
        row = t.admin.db.fetchone("SELECT version, base_version, base_hash FROM entries WHERE id = ?", (t.own,))
        return tuple(row)

    before = base()
    with oplock.exclusive(t.admin.db.path):
        pending_states.set_rekey_batch(t.admin.db, {"object_ids": [t.own]})
        t.client._requeue_lost_by_restore()
        assert base() == before and before[:2] == (3, 2)
        pending_states.clear_rekey_batch(t.admin.db)
        t.client._requeue_lost_by_restore()
    assert base()[:2] == (3, 0)


@pytest.mark.parametrize("keep", ["local", "server"])
@pytest.mark.parametrize("there_now", ["the older copy", "another text at the same number"])
def test_a_question_about_a_copy_the_server_lost_goes_with_it(team, server, there_now, keep):  # noqa: F811
    """I had typed over Bob's text and was asked. The server lost his. "Keep mine" then built on a copy nobody has:
    refused on every push, with no question any more, also after typing again."""
    t, storage = team, server[1]._storage
    t.second_client.pull()
    backup = copy.deepcopy(storage)
    t.admin.update_entry(t.x, fields=_typed("mine"))
    t.bob.update_entry(t.x, fields=_typed("Bob's"))
    assert t.bobs.push()["conflicts"] == []
    t.client.pull()
    assert _asked(t.client) == [t.x]
    _went_back(storage, backup)
    if there_now != "the older copy":
        t.second_client.full_resync(confirmed=True)
        t.second.update_entry(t.x, fields=_typed("theirs"))
        assert t.second_client.push()["conflicts"] == []

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    assert _value(vault, t.x) == "mine"
    if there_now != "the older copy":
        assert _asked(client) == [t.x]
    if _asked(client):
        client.resolve_conflict(t.x, keep)
    client.push()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    t.second_client.full_resync(confirmed=True)
    asked = there_now != "the older copy"
    assert _value(vault, t.x) == _value(t.second, t.x) == ("theirs" if asked and keep == "server" else "mine")
    vault.lock()


def test_a_delete_of_what_the_server_lost_carries_no_typed_text(team, server, requests):  # noqa: F811
    """Typed on, deleted, not sent; the backup does not have the item at all."""
    t, storage = team, server[1]._storage
    backup = copy.deepcopy(storage)
    item = t.admin.create_entry(t.ops, "new", _typed("v1"))
    assert t.client.push()["conflicts"] == []
    t.admin.update_entry(item, fields=_typed("never sent"))
    t.admin.delete_entry(item)
    _went_back(storage, backup)
    requests.clear()

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    theirs = t.key(vault, t.ops)[1]
    sent = [_opened(o, theirs) for o in requests if o["id"] == item]
    assert sent and not [text for text in sent if b"never sent" in text]
    vault.lock()


@pytest.mark.parametrize("whose", ["own", "x"])
def test_a_delete_sent_without_a_pull_does_not_wait_for_good(team, server, monkeypatch, whose):  # noqa: F811
    """Edited, confirmed, deleted, sent; the pull after it failed, and the server went back to before the edit."""
    t, storage, item = team, server[1]._storage, getattr(team, whose)
    backup = copy.deepcopy(storage)
    t.admin.update_entry(item, fields=_typed("typed"))
    assert t.client.push()["conflicts"] == []
    t.admin.delete_entry(item)
    back = _no_pull(t.client, monkeypatch)
    assert t.client.push()["conflicts"] == []
    back()
    _went_back(storage, backup)

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    if whose == "x":  # the older copy is Bob's: which one is it to be
        assert _asked(client) == [item]
        client.resolve_conflict(item, "local")
    client.push()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    vault.lock()


@pytest.mark.parametrize("keep", ["local", "server"])
@pytest.mark.parametrize("how", ["as it was", "with a newer text"])
def test_a_question_about_the_copy_my_change_is_built_on_stays_after_a_loss(team, server, how, keep):  # noqa: F811
    """I typed over Bob's text while I removed Carol. The new key goes onto Bob's copy and asks me about it, so my
    change is built on the very copy the question is about (until 3.3). No pull asks that again: ended after a loss,
    my text went over Bob's, and nobody was asked."""
    t, storage = team, server[1]._storage
    t.bob.update_entry(t.x, fields=_typed("Bob's"))
    assert t.bobs.push()["conflicts"] == []
    t.admin.update_entry(t.x, fields=_typed("mine"))
    assert t.admin.rekey_after_revocation(t.carol_id) == 1
    t.client.push()
    assert _asked(t.client) == [t.x]
    copy_asked = tuple(t.admin.db.fetchone("SELECT server_version, server_payload_hash FROM sync_conflicts"))
    assert copy_asked == tuple(t.admin.db.fetchone("SELECT base_version, base_hash FROM entries WHERE id = ?", (t.x,)))
    backup = copy.deepcopy(storage)
    t.admin.update_entry(t.own, fields=_typed("later"))
    t.client.push()
    _went_back(storage, backup)
    if how != "as it was":
        t.second_client.full_resync(confirmed=True)
        t.second.update_entry(t.x, fields=_typed("newer"))
        assert t.second_client.push()["conflicts"] == []

    vault, client = _opened_from_the_saved_copy(t)
    client.pull()
    assert _asked(client) == [t.x] and _value(vault, t.x) == "mine"
    client.resolve_conflict(t.x, keep)
    client.push()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set()
    t.second_client.full_resync(confirmed=True)
    theirs = "Bob's" if how == "as it was" else "newer"
    assert _value(vault, t.x) == _value(t.second, t.x) == ("mine" if keep == "local" else theirs)
    vault.lock()
