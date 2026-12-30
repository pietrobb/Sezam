"""A cut at any step of sending never costs what was typed (package 3.2,
section 6 of the design), with a server.

Bob types in his item of a shared folder. The program ends or the network goes
away at one step of his push; meanwhile something else happens; the program
starts again. In every case what he typed is there, readable and marked unsent,
and the next synchronisation does what the table says.
"""

from __future__ import annotations

import copy
import shutil
from urllib.error import URLError

import pytest

from sezam.vault import key_store, revocation, sync_pull, sync_push, sync_send
from sezam.vault.crud import Vault
from sezam.vault.misplaced import header_key
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    server,
)
from tests.test_only_the_sender_gives_the_key import (  # noqa: F401  (team: fixture)
    _held,
    _parts,
    _row,
    _typed,
    _unsent,
    _value,
    team,
)


class Cut(BaseException):
    """The program is gone."""


def _dies(m, owner, name, after=False):
    real = getattr(owner, name)

    def dies(*args, **kwargs):
        if after:
            real(*args, **kwargs)
        raise Cut(name)

    m.setattr(owner, name, dies)


def _network(m, lost):
    """``lost(method, path)``: "request" or "answer" of this one is lost."""
    real = SyncClient._request

    def request(self, method, path, *args, **kwargs):
        what = lost(method, path)
        if what == "request":
            raise RuntimeError("no connection")
        reply = real(self, method, path, *args, **kwargs)
        if what == "answer":
            raise RuntimeError("no connection")
        return reply

    m.setattr(SyncClient, "_request", request)


def _push_of(what):
    return lambda m: _network(m, lambda method, path: what if (method, path) == ("POST", "/api/sync") else None)


STEPS = {
    "chosen": lambda m: _dies(m, sync_send.SendMixin, "_made_ready"),
    "written_back": lambda m: _dies(m, SyncClient, "_collect_dirty_objects"),
    "request_lost": _push_of("request"),
    "answer_lost": _push_of("answer"),
    "not_pulled": lambda m: _network(m, lambda method, path: "request" if path.startswith("/api/sync?") else None),
    "in_the_pull": lambda m: _dies(m, sync_pull, "answer_what_says_the_same", after=True),
}
TAKEN = ("answer_lost", "not_pulled", "in_the_pull")  # the server has it


class Bob:
    """Bob, whose program ends and starts again."""

    def __init__(self, t):
        self.t, self.path = t, t.bob.db.path.parent
        self.vault, self.client = t.bob, t.bobs

    def again(self):
        self.vault.lock()
        self.vault = self.t.bob = Vault(self.path)
        self.vault.unlock(PASSWORD)
        self.client = _client(self.vault, self.t.url)

    def item(self, name):
        item = self.vault.create_entry(self.t.ops, name, _typed("before"))
        assert self.client.push()["conflicts"] == []
        self.t.client.pull()
        return item

    def cut(self, step):
        with pytest.MonkeyPatch.context() as m:
            STEPS[step](m)
            try:
                self.client.push()
            except (Cut, RuntimeError):
                pass
        self.again()


def _nothing(t, bob, item, server_db):  # noqa: F811
    pass


def _typed_on(t, bob, item, server_db):  # noqa: F811
    bob.vault.update_entry(item, fields=_typed("typed on"))


def _new_key(t, bob, item, server_db):  # noqa: F811
    """The admin gives Ops a new key: somebody who could read it goes."""
    t.leaver = getattr(t, "leaver", 0) + 1
    leaver = _logged_member(t.url, t.tmp_path, t.admin, f"leaver{t.leaver}")
    _share_with_logged_member(t.url, t.admin, leaver, t.ops, "read")
    revocation.revoke_member(t.admin, t.client, leaver)


def _changed_there(t, bob, item, server_db):  # noqa: F811
    t.client.pull()
    t.admin.update_entry(item, fields=_typed("colleague"))
    assert t.client.push()["conflicts"] == []


def _put_back(t, bob, item, server_db):  # noqa: F811
    """The server has the older copy of the item again."""
    rows = server_db._storage["vault_objects"]
    rows[[r["id"] for r in rows].index(item)] = copy.deepcopy(t.older[item])


def _put_back_and_number_used(t, bob, item, server_db):  # noqa: F811
    _put_back(t, bob, item, server_db)
    t.second_client.pull()
    t.second.update_entry(item, fields=_typed("colleague"))
    assert t.second_client.push()["conflicts"] == []


# {what happens meanwhile: (what Bob reads then, what the server has in the end, a question?)}
MEANWHILE = {
    _nothing: ("typed", lambda taken: False),
    _typed_on: ("typed on", lambda taken: False),
    _new_key: ("typed", lambda taken: False),
    _changed_there: ("typed", lambda taken: True),
    _put_back: ("typed", lambda taken: False),
    _put_back_and_number_used: ("typed", lambda taken: True),
}


@pytest.mark.parametrize("meanwhile", list(MEANWHILE), ids=lambda f: f.__name__.strip("_"))
def test_what_was_typed_is_there_after_a_cut_at_every_step(team, server, meanwhile):  # noqa: F811
    t, (_url, server_db) = team, server
    bob, (says, question) = Bob(t), MEANWHILE[meanwhile]
    for step in STEPS:
        item = bob.item(step)
        t.older = {item: copy.deepcopy(next(r for r in server_db._storage["vault_objects"] if r["id"] == item))}
        bob.vault.update_entry(item, fields=_typed("typed"))
        bob.cut(step)
        assert item in _unsent(bob.vault) and _value(bob.vault, item) == "typed", step
        there = _held(t.admin, t.url, item)
        assert (there["version"] > t.older[item]["version"]) == (step in TAKEN), step

        meanwhile(t, bob, item, server_db)
        assert item in _unsent(bob.vault) and _value(bob.vault, item) == says, step
        result = bob.client.push()
        asked = [t_ for t_ in [item] if question(step in TAKEN)]
        assert [c["id"] for c in bob.client.get_pull_conflicts()] == asked, (step, result)
        assert [c["id"] for c in result["conflicts"]] == asked, (step, result)
        assert _value(bob.vault, item) == says, step
        if asked:
            assert item in _unsent(bob.vault)
            bob.client.resolve_conflict(item, "local")
            assert bob.client.push()["conflicts"] == [], step
        assert _unsent(bob.vault) == set() and _value(bob.vault, item) == says, step
        t.client.pull()
        assert _value(t.admin, item) == says, step
        assert header_key(_parts(_held(t.admin, t.url, item))[0][0]) == t.key(t.admin, t.ops)[0], step
        assert header_key(_row(bob.vault, item)["encrypted_meta"]) == t.key(t.admin, t.ops)[0], step
        t.second_client.pull()


def test_a_cut_while_saving_leaves_the_text_before_or_after_with_its_key(team):  # noqa: F811
    """One transaction: the text, its number, the mark and the key kept for it."""
    from sezam.vault import key_store, outbox

    t = team
    bob = Bob(t)
    item = bob.item("saving")
    for owner, name in ((outbox, "queue_write"), (key_store, "keep_opened")):
        for after in (False, True):
            before = _row(bob.vault, item)
            with pytest.MonkeyPatch.context() as m:
                _dies(m, owner, name, after)
                with pytest.raises(Cut):
                    bob.vault.update_entry(item, fields=_typed("typed"))
            bob.again()
            assert _row(bob.vault, item) == before and _unsent(bob.vault) == set(), (name, after)
            assert _value(bob.vault, item) == "before"
    bob.vault.update_entry(item, fields=_typed("typed"))
    assert bob.vault.db.fetchone("SELECT 1 FROM key_store WHERE id = ?",
                                 (header_key(_row(bob.vault, item)["encrypted_meta"]),))


def test_a_cut_between_two_requests_of_a_long_list(team, monkeypatch):  # noqa: F811
    """The first requests' items get "already there", the rest goes; each lands once."""
    t = team
    bob = Bob(t)
    items = [bob.item(f"item {n}") for n in range(4)]
    for n, item in enumerate(items):
        bob.vault.update_entry(item, fields=_typed(f"typed {n}"))
    monkeypatch.setattr(sync_push, "split_for_push", lambda objects: [[o] for o in objects])
    posts = []

    def third(method, path):
        posts.append(path) if (method, path) == ("POST", "/api/sync") else None
        return "request" if len(posts) >= 3 else None

    with monkeypatch.context() as m:
        _network(m, third)
        with pytest.raises(RuntimeError):
            bob.client.push()
    bob.again()
    assert _unsent(bob.vault) == set(items)
    held = {i: _held(t.admin, t.url, i) for i in items}
    assert [held[i]["version"] for i in items] == [2, 2, 1, 1]
    assert bob.client.push()["conflicts"] == [] and _unsent(bob.vault) == set()
    for n, item in enumerate(items):
        now = _held(t.admin, t.url, item)
        assert now["version"] == 2 and (n >= 2 or now == held[item])
        assert _value(bob.vault, item) == f"typed {n}"


@pytest.mark.parametrize("answer", ["local", "server"])
def test_a_cut_within_the_answer_to_a_question(team, server, answer):  # noqa: F811
    """Keep mine and take theirs: before or after, never between."""
    t = team
    bob = Bob(t)
    item = bob.item("asked")
    bob.vault.update_entry(item, fields=_typed("typed"))
    _changed_there(t, bob, item, None)
    assert [c["id"] for c in bob.client.push()["conflicts"]] == [item]
    steps = ["_question_ends"] + (["_set_base"] if answer == "local" else ["_apply_entry"])
    for name in steps:
        for after in (False, True):
            before = _row(bob.vault, item)
            with pytest.MonkeyPatch.context() as m:
                _dies(m, SyncClient, name, after)
                with pytest.raises(Cut):
                    bob.client.resolve_conflict(item, answer)
            bob.again()
            assert _row(bob.vault, item) == before and _unsent(bob.vault) == {item}, (name, after)
            assert [c["id"] for c in bob.client.get_pull_conflicts()] == [item], (name, after)
    bob.client.resolve_conflict(item, answer)
    assert bob.client.push()["conflicts"] == [] and _unsent(bob.vault) == set()
    t.client.pull()
    assert _value(t.admin, item) == _value(bob.vault, item) == ("typed" if answer == "local" else "colleague")


def test_the_whole_server_is_back_at_an_older_day(team, server, tmp_path):  # noqa: F811
    """The server took it, the pull failed, and its whole database is put back
    to the state before. This device sees that, sends nothing and ends nothing.
    A full resync, which it then asks for, keeps the text in the copy it saves
    (until step 4 of the plan, as before)."""
    t, (_url, server_db) = team, server
    bob = Bob(t)
    item = bob.item("typed before the restore")
    older = copy.deepcopy(server_db._storage)
    bob.vault.update_entry(item, fields=_typed("typed"))
    bob.cut("not_pulled")
    server_db._storage.clear()
    server_db._storage.update(older)
    for _ in range(2):
        result = bob.client.push()
        assert result["rollback_warning"] and result["accepted"] == []
        assert _held(t.admin, t.url, item)["version"] == 1
        bob.again()
        assert _value(bob.vault, item) == "typed" and _unsent(bob.vault) == {item}
    saved = bob.client.full_resync(confirmed=True)["saved_to"]
    (tmp_path / "saved").mkdir()
    shutil.copy(saved, tmp_path / "saved" / bob.vault.db.path.name)
    copy_of_it = Vault(tmp_path / "saved")
    copy_of_it.unlock(PASSWORD)
    assert _value(copy_of_it, item) == "typed"
    copy_of_it.lock()


@pytest.mark.parametrize("cut", ["lose_request", "lose_reply", "killed_before", "killed_after"])
def test_a_cut_within_a_password_change(team, cut):  # noqa: F811
    """What was typed under a key replaced since opens through the kept keys
    alone: they are all old or all new, as the password is."""
    t = team
    bob = Bob(t)
    item = bob.item("typed")
    bob.vault.update_entry(item, fields=_typed("typed"))
    new = bob.vault.create_entry(t.ops, "new", _typed("typed new"))
    _new_key(t, bob, item, None)
    bob.client.pull()
    assert header_key(_row(bob.vault, new)["encrypted_meta"]) != t.key(bob.vault, t.ops)[0]
    before, other = {i: _row(bob.vault, i) for i in (item, new)}, "Another-Good-Password-2026!"

    real, gone = SyncClient._request, []

    def request(self, method, path, body=None, *args, **kwargs):
        if path == "/api/sync" and (body or {}).get("key_rotation") and cut.startswith("lose"):
            gone.append(cut)
            if cut == "lose_reply":
                real(self, method, path, body, *args, **kwargs)
        if gone:
            raise URLError("unreachable")
        return real(self, method, path, body, *args, **kwargs)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(SyncClient, "_request", request)
        if cut.startswith("killed"):
            _dies(m, key_store, "rewrap", after=cut == "killed_after")
        with pytest.raises((Cut, URLError, RuntimeError)):
            bob.client.change_password(bob.vault, PASSWORD, other)
    bob.vault.lock()
    bob.vault = t.bob = Vault(bob.path)
    with pytest.raises(ValueError):
        bob.vault.unlock(other)
    bob.vault.unlock(PASSWORD)
    assert {i: _row(bob.vault, i) for i in before} == before and _unsent(bob.vault) == {item, new}
    assert (_value(bob.vault, item), _value(bob.vault, new)) == ("typed", "typed new")

    bob.client = SyncClient(bob.vault.db, t.url, bob.vault.keypair, bob.vault.db.get_meta("user_id"))
    bob.client.set_dek_manager(bob.vault.dek_mgr)
    try:
        result = bob.client.push()
    except KeyEpochStale:  # the server took it: the new password is asked for, and taken over
        assert cut != "lose_request"
        bob.client.adopt_rotated_key_material(bob.vault, other)
        assert (_value(bob.vault, item), _value(bob.vault, new)) == ("typed", "typed new")
        result = _client(bob.vault, t.url).push()
    assert result["conflicts"] == [] and _unsent(bob.vault) == set()
    t.client.pull()
    assert (_value(t.admin, item), _value(t.admin, new)) == ("typed", "typed new")
