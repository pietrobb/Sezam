"""After the server lost data: every kind of change in the saved copy, against
everything the server can have now (recheck of package 3.2, a table).

Each change ends in one of two ways, and none waits for good:

- it is on the server, and everybody has it;
- I am asked, once: the server has a text or a delete there that this device
  never saw or that is not mine. Until I answer it stands there untouched.

``test_the_saved_copy_goes_up_after_a_restore.py`` has single stories.
"""

from __future__ import annotations

import copy

import pytest

from tests.test_integration_client_server import server  # noqa: F401
from tests.test_only_a_pull_ends_an_unsent_edit import _asked, _no_pull
from tests.test_only_the_sender_gives_the_key import _opened, _typed, _unsent, _value, requests, team  # noqa: F401
from tests.test_the_saved_copy_goes_up_after_a_restore import _opened_from_the_saved_copy, _went_back

NEVER_SENT = "typed, then deleted, never sent"
HOW = ("confirmed", "sent, no pull after it", "not sent")
CHANGES = {
    "an edit": lambda v, i, t: v.update_entry(i, fields=_typed("mine")),
    "a move": lambda v, i, t: v.move_entry(i, t.other),
    "a delete": lambda v, i, t: v.delete_entry(i),
    "typed and deleted": lambda v, i, t: (v.update_entry(i, fields=_typed(NEVER_SENT)), v.delete_entry(i)),
    "a new item": None,
    "a folder's new name": lambda v, i, t: v.rename_node(i, "mine"),
    "a folder's move": lambda v, i, t: v.move_node(i, t.other),
    "a folder's delete": lambda v, i, t: v.delete_node(i),
}
# The item is mine or Bob's. Each has two versions, "one" and "two", before the change; I had seen both.
KINDS = [(whose, change, how) for whose in ("mine", "Bob's") for change in CHANGES for how in HOW
         if whose == "mine" or "folder" not in change and change != "a new item"] + [
    (whose, what, "") for whose in ("mine", "Bob's")
    for what in ("nothing", "his delete, confirmed", "an open question", "an open question about a delete")]


def _looks(vault, i):
    for table, parent in (("entries", "node_id"), ("nodes", "parent_id")):
        row = vault.db.fetchone(f"SELECT is_deleted, {parent} AS parent FROM {table} WHERE id = ?", (i,))
        if row is not None:
            return "deleted" if row["is_deleted"] else (
                _value(vault, i) if table == "entries" else vault.read_node(i)["name"], row["parent"])
    return "deleted"  # nobody has it


def _asks(kind, there):
    """Whether I am to be asked; what is not asked is on the server at the end."""
    whose, change, how = kind
    if change == "a new item" or there == "nothing":
        return False
    delete = "delete" in change
    if there == "the older version":  # Bob's older one: no pull told this copy which version that is
        return whose == "Bob's"
    if there == "the version it was made on":  # a confirmed change is its own version: Bob's "two" is an older one
        return whose == "Bob's" and (how == "confirmed" or change == "his delete, confirmed")
    if there == "the version I was asked about":
        return "question" in change or whose == "Bob's" and how == "confirmed"
    if there == "somebody's delete" and delete:
        return False  # both of us deleted it
    if change == "his delete, confirmed" or (change, whose) == ("nothing", "Bob's"):
        return False  # nothing of mine: his newer one counts
    return True


@pytest.mark.parametrize("there, answer", [
    ("nothing", None), ("the version it was made on", "local"), ("the version I was asked about", "server"),
    ("the older version", "local"), ("the older version", "server"),
    ("somebody's text, one number up", "local"), ("somebody's text, two up", "server"),
    ("somebody's text, three up", "local"), ("somebody's text, three up", "server"),
    ("somebody's delete", "local"), ("somebody's delete", "server"),
])
def test_each_change_is_sent_or_asked_about(team, server, monkeypatch, requests, there, answer):  # noqa: F811
    t, storage, items, backups = team, server[1]._storage, {}, {}
    t.other = t.admin.create_node("Other", parent_id=t.ops)
    t.client.push(), t.bobs.pull(), t.second_client.pull()
    # Who else writes it: for my own items my other desktop, for Bob's items Bob.
    makers = {"mine": (t.admin, t.client), "Bob's": (t.bob, t.bobs)}
    others = {"mine": (t.second, t.second_client), "Bob's": (t.bob, t.bobs)}

    def everybody_syncs():
        for client in (t.client, t.bobs, t.second_client, t.client, t.bobs, t.second_client):
            assert client.push()["conflicts"] == []
            client.pull()

    def write(vault, kind, text):
        (vault.rename_node(items[kind], text) if "folder" in kind[1]
         else vault.update_entry(items[kind], fields=_typed(text)))

    backups["nothing"] = copy.deepcopy(storage)
    for kind in KINDS:
        vault = makers[kind[0]][0]
        if "folder" in kind[1]:
            items[kind] = vault.create_node("one", parent_id=t.ops)
        elif kind[1] != "a new item":
            items[kind] = vault.create_entry(t.ops, "item", _typed("one"))
    everybody_syncs()
    backups["the older version"] = copy.deepcopy(storage)
    for kind in items:
        write(makers[kind[0]][0], kind, "two")
    everybody_syncs()
    backups["the version it was made on"] = copy.deepcopy(storage)

    for whose, (vault, client) in others.items():
        vault.delete_entry(items[whose, "his delete, confirmed", ""])
        for change in ("an open question", "an open question about a delete"):
            write(vault, (whose, change, ""), "what I am asked about")
        assert client.push()["conflicts"] == []
        CHANGES["an edit"](t.admin, items[whose, "an open question", ""], t)
        CHANGES["a delete"](t.admin, items[whose, "an open question about a delete", ""], t)
    t.client.pull()
    assert set(_asked(t.client)) == {i for kind, i in items.items() if "question" in kind[1]}
    backups["the version I was asked about"] = copy.deepcopy(storage)
    for how in HOW:
        for kind in [kind for kind in KINDS if kind[2] == how]:
            if kind[1] == "a new item":
                items[kind] = t.admin.create_entry(t.ops, "item", _typed("mine"))
            else:
                CHANGES[kind[1]](t.admin, items[kind], t)
        if how != "not sent":
            back = _no_pull(t.client, monkeypatch) if how != "confirmed" else lambda: None
            t.client.push(), back()

    _went_back(storage, backups.get(there) or backups["the older version"])
    typed_there = {}
    if there.startswith("somebody"):
        for vault, client in others.values():
            client.full_resync(confirmed=True)
            for n in range({"one": 1, "two": 2, "three": 3}.get(there.split(", ")[-1].split()[0], 1)):
                for kind in [kind for kind in items if others[kind[0]][0] is vault and kind[1] != "a new item"]:
                    if there == "somebody's delete":
                        (vault.delete_node if "folder" in kind[1] else vault.delete_entry)(items[kind])
                    else:
                        write(vault, kind, f"typed there {n}")
                assert client.push()["conflicts"] == []
            typed_there |= {kind: _looks(vault, items[kind]) for kind in items if others[kind[0]][0] is vault}

    def stands(kind):
        return "one" if there == "the older version" else "what I am asked about" if "question" in kind[1] else "two"

    before = {kind: _looks(t.admin, i) for kind, i in items.items()}
    requests.clear()

    vault, client = _opened_from_the_saved_copy(t)
    client.pull(), client.push()
    asked = set(_asked(client))
    assert {kind for kind, i in items.items() if i in asked} == {kind for kind in KINDS if _asks(kind, there)}
    assert _unsent(vault) == asked
    if there == "nothing":  # nor anything to delete
        assert not {kind for kind, i in items.items() if "delete" in kind[1] and "confirmed" in "".join(kind[1:])
                    and i in {o["id"] for o in requests}}
    t.second_client.full_resync(confirmed=True)
    ended = {kind: _looks(vault, i) for kind, i in items.items()}
    for kind, i in items.items():
        if i in asked:
            assert ended[kind] == before[kind], kind
            assert _looks(t.second, i) == typed_there.get(kind, (stands(kind), t.ops)), kind
        else:
            assert _looks(t.second, i) == ended[kind], kind
            assert ended[kind] == before[kind] or (
                kind[1] in ("nothing", "his delete, confirmed") and ended[kind] == typed_there[kind]), kind

    for i in asked:
        client.resolve_conflict(i, answer)
    client.push()
    assert client.push()["conflicts"] == [] and _unsent(vault) == set() and _asked(client) == []
    t.second_client.full_resync(confirmed=True)
    for kind, i in items.items():
        assert _looks(t.second, i) == _looks(vault, i), kind
        if answer == "local":
            assert _looks(vault, i) == ended[kind], kind
    ops_key = t.key(vault, t.ops)[1]
    assert not [o["id"] for o in requests if NEVER_SENT.encode() in _opened(o, ops_key)]
    vault.lock()
