"""R13 r2-home (plan D4 (2), D5 item 3): what a forged move left elsewhere comes
home after the re-key, one by one, never in the re-key's own batch.

The scenario is tests/test_r13_r2_launder.py's: Carol (writes in Ops, may read
Fin) and the server move Alice's folder of Fin into Ops, and a new device of
the admin signs it. The batch of r2-launder took what it held along; one object
of it that the server refuses, or that a client cannot judge, kept the member
being removed in Fin for good (reviews 1, 3 and 4). Red on 298a1b4: x stays
under the replaced key in Ops, no new device reads it.
"""

from __future__ import annotations

import copy
import json
import time

import pytest

from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault import bring_home, misplaced, outbox, revocation, sync_send
from sezam.vault.sync_common import ServerError
from sezam.vault.sync_limits import payload_too_large
from sezam.vault.sync_writers import CYCLE_REFUSED_WRITES_META
from sezam.vault.team_log_state import local_team_state
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _share_with_logged_member,
    server,
)
from tests.test_r13_r2_launder import _forge_folder, _new_desktop, _page, _signed_by_a_new_device, _team
from tests.test_r13_r2_launder_review1 import _push_and_no_pull, _pw, _removed, _sealed, _serve
from tests.test_r13_r2_launder_review2 import _header
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import _run, pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab

NAME = json.dumps({"name": "n"}).encode()
FIELDS = json.dumps({"fields": _pw("b")}).encode()


def _in_ops(db, t, url, count=1):
    """Items of Alice's under Fin's key that the server has in Ops."""
    items = [t["alice"].create_entry(t["fin"], "y", _pw("a")) for _ in range(count)]
    _client(t["alice"], url).push()
    for item in items:
        _serve(db, t, item, "alice", t["ops"], 9, _sealed(t, item, _key_of(t["laptop"], t["fin"]), 9, NAME, FIELDS))
    return items


def _home(db, t, url, item):
    """``item`` is in Fin under its key of now, for Alice and not for Bob."""
    _client(t["laptop"], url).pull()
    row = _server_object(db, item)
    return (row["parent_ref"], _header(db, item)) == (t["fin"], _key_of(t["laptop"], t["fin"])) \
        and row["signature_user_id"] == t["admin_id"]


def _sync(vault, client):
    result = client.push()
    client.pull()
    return result


# ── The re-key's batch and the crash after it ──


@pytest.mark.parametrize("removed", ["carol", "alice"])
@pytest.mark.parametrize("device", ["laptop", "new_desktop"])
def test_a_desktop_that_stops_after_the_re_key_brings_them_home_later(  # noqa: F811
        server, tmp_path, monkeypatch, device, removed):  # noqa: F811
    """The batch names nothing outside Fin; the next push finishes, also when
    the writer of what comes home (y; z, in a folder of its own) is the member
    removed. The laptop holds y, the new desktop kept what it refused."""
    url, db = server
    t = _team(url, tmp_path)
    alice, members = t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("b"))
    if device == "new_desktop":
        deep = alice.create_node("Deep", parent_id=t["fin"])
        z = alice.create_entry(deep, "z", _pw("a"))
    members.push()
    vault, client = t["laptop"], _client(t["laptop"], url)
    client.pull()
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    old, outside = _key_of(vault, t["fin"]), {y}
    if device == "new_desktop":
        _serve(db, t, deep, "alice", hers, 5, _sealed(t, deep, old, 5, NAME))
        outside |= {deep, z}
        vault, client = _new_desktop(url, tmp_path)
    client.pull()
    sent, send = [], client._send_push
    monkeypatch.setattr(client, "_send_push", lambda objects, atomic, *args: (
        sent.extend(obj["id"] for obj in objects if atomic), send(objects, atomic, *args))[1])
    with monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_home", lambda _client: set())  # the process ends here
        revocation.revoke_member(vault, client, t[f"{removed}_id"])
    assert sent and not outside & set(sent)
    assert _header(db, y) == old
    if removed == "alice":  # one copy a sync: z finds its folder there already
        monkeypatch.setattr(bring_home, "MAX_HOME", 1)
        for _ in outside - {y}:
            _sync(vault, client)
    assert y not in (_sync(vault, client).get("reseal_waits") or {})
    assert _home(db, t, url, y)
    if device == "new_desktop":
        assert _home(db, t, url, deep)
        assert (_server_object(db, z)["parent_ref"], _header(db, z)) == (deep, _key_of(vault, t["fin"]))
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == "b"
    assert _reads(t["bob"], url, y).startswith("<")
    assert not vault.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    assert not vault.db.get_meta_json(bring_home.HOME_TRIES_META)


@pytest.mark.parametrize("removed", ["carol", "alice"])
def test_a_page_closed_after_the_re_key_brings_them_home_later(server, tmp_path, removed):  # noqa: F811
    """The answer to the batch is lost and the tab closed: the next tab of the
    same browser finishes. One of another browser, which never judged y while
    its key was current, leaves it. y is in a folder of its own, Deep; the
    answer to Deep's way home is lost too when Alice is the one removed."""
    url, db = server
    t = _team(url, tmp_path)
    lost = {"method": "POST", "path": "/api/sync", "mode": "after"}
    deep = t["alice"].create_node("Deep", parent_id=t["fin"])
    [y] = _in_ops(db, t, url)
    old = _key_of(t["laptop"], t["fin"])
    _serve(db, t, deep, "alice", t["ops"], 5, _sealed(t, deep, old, 5, NAME))
    _serve(db, t, y, "alice", deep, 10, _sealed(t, y, old, 10, NAME, FIELDS))
    tab = _page(url, tmp_path)
    failed = tab.do("revoke", user_id=t[f"{removed}_id"], fail=lost)
    assert failed["failure"]["fired"] and failed["error"]
    idb = tab.close()
    assert _header(db, y) == old
    _removed(t, url, removed, old)
    other = _page(url, tmp_path, "other")
    assert other.do("refresh")["error"] is None
    other.kill()
    assert _header(db, y) == old
    tab = WebTab(url, tmp_path / "again.log", idb=idb)
    try:
        again = tab.do("login", username="admin", password=PASSWORD, **({"fail": lost} if removed == "alice" else {}))
        assert again["error"] is None and (removed == "carol" or again["failure"]["fired"])
        assert tab.do("refresh")["error"] is None
    finally:
        tab.kill()
    assert _home(db, t, url, deep)
    assert (_server_object(db, y)["parent_ref"], _header(db, y)) == (deep, _key_of(t["laptop"], t["fin"]))
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == "b"


# ── A refusal is about one copy ──


@pytest.mark.parametrize("device", ["web", "laptop"])
def test_a_refused_copy_stays_with_no_conflict_and_the_next_removal_works(server, tmp_path, device):  # noqa: F811
    """The server does not take big back into Fin (its size). It leaves no
    queued write and no conflict, y still comes home, and Bob, granted Fin
    before, is removed next."""
    url, db = server
    t = _team(url, tmp_path)
    _share_with_logged_member(url, t["laptop"], t["bob_id"], t["fin"], "read")
    big, y = _in_ops(db, t, url, 2)
    _serve(db, t, big, "alice", t["ops"], 10, _sealed(
        t, big, _key_of(t["laptop"], t["fin"]), 10, NAME, json.dumps({"fields": _pw("A" * (1100 * 1024))}).encode()))
    vault, client, old = t["laptop"], _client(t["laptop"], url), _key_of(t["laptop"], t["fin"])
    tab = _page(url, tmp_path) if device == "web" else None
    try:
        for member in ("carol", "bob"):
            before = _key_of(vault, t["fin"])
            if tab:
                answer = tab.do("revoke", user_id=t[f"{member}_id"])
                assert answer["error"] is None and not answer["view"].get("conflicts")
            else:
                client.pull()
                revocation.revoke_member(vault, client, t[f"{member}_id"])
                assert client.push()["conflicts"] == []
                assert not vault.db.fetchall("SELECT 1 FROM outbox UNION ALL SELECT 1 FROM sync_conflicts")
            _removed(t, url, member, before)
    finally:
        if tab:
            tab.kill()
    assert (_server_object(db, big)["parent_ref"], _header(db, big)) == (t["ops"], old)
    assert _home(db, t, url, y)


@pytest.mark.parametrize("busy", [500, 429, 401])
def test_refused_copies_keep_no_other_one_waiting(server, tmp_path, monkeypatch, busy):  # noqa: F811
    """One sync ends after MAX_REFUSED refusals or MAX_HOME copies taken, and
    the next one starts with the ones not tried yet. An answer ``busy``
    ends it at once and counts; no answer at all ends it and says nothing about
    the copy. What is in a folder refused before comes without the folder."""
    url, db = server
    t = _team(url, tmp_path)
    deep = t["alice"].create_node("Deep", parent_id=t["fin"])
    items = sorted(_in_ops(db, t, url, 5))
    old = _key_of(t["laptop"], t["fin"])
    _serve(db, t, deep, "alice", t["ops"], 5, _sealed(t, deep, old, 5, NAME))
    _serve(db, t, items[4], "alice", deep, 10, _sealed(t, items[4], old, 10, NAME, FIELDS))
    vault, client = _new_desktop(url, tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_home", lambda _client: set())
        revocation.revoke_member(vault, client, t["carol_id"])
    monkeypatch.setattr(bring_home, "MAX_HOME", 2)
    monkeypatch.setattr(bring_home, "MAX_REFUSED", 2)
    answers = dict.fromkeys([deep, items[0], items[2]], ServerError(422, "{}"))
    asked, request = [], client._request

    def answer(method, path, body=None, **kwargs):
        if method == "POST" and path == "/api/sync" and body["objects"][0]["id"] in {deep, *items}:
            [obj] = body["objects"]
            assert body["atomic_batch"] is False
            asked.append(obj["id"])
            if obj["id"] in answers:
                raise answers[obj["id"]]
        return request(method, path, body, **kwargs)

    def sync():
        asked.clear()
        client.push()
        return sorted(asked, key=[deep, *items].index)

    monkeypatch.setattr(client, "_request", answer)
    first, *rest = sorted([deep, *items[:4]])
    assert first == deep  # made before the items
    assert sync() == [deep, items[0]]
    answers[items[1]] = ConnectionError("no network")
    assert sync() == [items[1]]
    answers[items[1]] = ServerError(busy, "{}")
    assert sync() == [items[1]]
    assert sync() == items[2:]
    assert all(_home(db, t, url, item) for item in items[3:])
    answers.clear()
    assert len(sync()) == 2 and len(sync()) == 2 and not sync()
    assert all(_home(db, t, url, item) for item in [deep, *items])
    assert not vault.db.get_meta_json(bring_home.HOME_TRIES_META)


@pytest.mark.parametrize("member", ["carol", "alice"])
@pytest.mark.parametrize("what", ["fields", "folder"])
@pytest.mark.parametrize("device", ["web", "laptop", "new_desktop"])
def test_content_no_client_can_judge_stops_nothing(server, tmp_path, device, what, member):  # noqa: F811
    """Review 4 B1: JSON nested 100 000 deep opens and raises RecursionError
    (RangeError on the page). It stays; y beside it comes home."""
    url, db = server
    t = _team(url, tmp_path)
    [y] = _in_ops(db, t, url)
    alice, deep = t["alice"], b"[" * 100_000 + b"]" * 100_000
    bad = alice.create_node("bad", parent_id=t["fin"]) if what == "folder" else alice.create_entry(
        t["fin"], "bad", _pw("a"))
    _client(alice, url).push()
    parts = [b'{"name": "n", "x": ' + deep + b"}"] if what == "folder" else [
        NAME, b'{"fields": [{"key": "k", "value": ' + deep + b"}]}"]
    old = _key_of(t["laptop"], t["fin"])
    _serve(db, t, bad, "alice", t["ops"], 5, _sealed(t, bad, old, 5, *parts))
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            assert tab.do("revoke", user_id=t[f"{member}_id"])["error"] is None
        finally:
            tab.kill()
    else:
        vault, client = (t["laptop"], _client(t["laptop"], url)) if device == "laptop" else _new_desktop(url, tmp_path)
        client.pull()
        revocation.revoke_member(vault, client, t[f"{member}_id"])
        assert _sync(vault, client)["conflicts"] == []
    _removed(t, url, member, old)
    assert _home(db, t, url, y)


def test_a_newer_copy_nested_too_deep_stops_no_removal(server, tmp_path):  # noqa: F811
    """The same content in Alice's next version of an item the laptop holds in
    a folder a forged move took to Ops: judged for that copy, y stays as held."""
    url, db = server
    t = _team(url, tmp_path)
    vault, client = t["laptop"], _client(t["laptop"], url)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", _pw("y"))
    _client(t["alice"], url).push()
    client.pull()
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    client.pull()
    deep = b'{"fields": [{"key": "k", "value": ' + b"[" * 100_000 + b"]" * 100_000 + b"}]}"
    _serve(db, t, y, "alice", hers, 9, _sealed(t, y, _key_of(vault, t["fin"]), 9, NAME, deep))
    client.pull()
    old = _key_of(vault, t["fin"])
    revocation.revoke_member(vault, client, t["carol_id"])
    assert client.push()["conflicts"] == []
    _removed(t, url, "carol", old)
    assert vault.get_field_value(y, "password") == "y"


@pytest.mark.parametrize("below", ["item", "folder"])
def test_what_sits_below_an_item_stops_no_removal_on_the_page(server, tmp_path, below):  # noqa: F811
    """Review 4 B1: z with y, an item, as its parent. Both come into Fin."""
    url, db = server
    t = _team(url, tmp_path)
    [y] = _in_ops(db, t, url)
    alice, old = t["alice"], _key_of(t["laptop"], t["fin"])
    z = alice.create_entry(t["fin"], "z", _pw("a")) if below == "item" else alice.create_node("z", parent_id=t["fin"])
    _client(alice, url).push()
    _serve(db, t, z, "alice", y, 5, _sealed(t, z, old, 5, *([NAME, FIELDS] if below == "item" else [NAME])))
    tab = _page(url, tmp_path)
    try:
        assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
    finally:
        tab.kill()
    _removed(t, url, "carol", old)
    assert _home(db, t, url, y)


def test_a_long_chain_does_not_hold_the_page_up(server, tmp_path):  # noqa: F811
    """Review 4 B1: 600 folders one in the other took the page 40 s and more.
    One refresh sends at most 100 requests and 10 again."""
    url, db = server
    t = _team(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    seed = t["alice"].create_node("seed", parent_id=t["fin"])
    _client(t["alice"], url).push()
    rows, ids = db._storage["vault_objects"], [new_ulid() for _ in range(600)]
    for i in ids:
        row = {**copy.deepcopy(_server_object(db, seed)), "id": i}
        rows.append(row) if isinstance(rows, list) else rows.__setitem__(i, row)
    for above, i in zip([t["ops"], *ids], ids):
        _serve(db, t, i, "alice", above, 5, _sealed(t, i, old, 5, NAME))
    tab = _page(url, tmp_path)
    try:
        start = time.monotonic()
        assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        assert time.monotonic() - start < 15
    finally:
        tab.kill()
    _removed(t, url, "carol", old)


# ── A member's edit the device refused where the server has it ──


def _new_edit(alice, client, y, hers=None):
    alice.update_entry(y, fields=_pw("new"))
    if hers:
        alice.move_entry(y, hers)
    assert y in {done["id"] for done in client.push()["accepted"]}


@pytest.mark.parametrize("bob_in_fin", [False, True])
@pytest.mark.parametrize("remover", ["desktop", "web"])
def test_no_older_copy_goes_above_an_edit_after_a_crash(  # noqa: F811
        server, tmp_path, monkeypatch, remover, bob_in_fin):  # noqa: F811
    """Review 1 B1, nobody lies. The admin's second desktop, which never saw
    y, moves Hers into Ops while Alice's edit of y lands. A device that holds
    no y removes Carol and ends after the re-key. The laptop, away since y was
    made, syncs: what it seals for Fin, or for Ops where all its readers may
    read Fin (_reseal_under_successors), is her edit."""
    url, _db = server
    t = _team(url, tmp_path)
    if bob_in_fin:
        _share_with_logged_member(url, t["laptop"], t["bob_id"], t["fin"], "read")
    alice, client, members = t["alice"], _client(t["laptop"], url), _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    members.push()
    second, second_client = _new_desktop(url, tmp_path, "second")
    y = alice.create_entry(hers, "y", _pw("old"))
    members.push()
    client.pull()
    _new_edit(alice, members, y)
    second.move_node(hers, t["ops"])
    assert second_client._push()["conflicts"] == []
    if remover == "web":
        tab = _page(url, tmp_path)
        assert tab.do("revoke", user_id=t["carol_id"], fail={
            "method": "POST", "path": "/api/sync", "mode": "after"})["failure"]["fired"]
        tab.kill()
    else:
        with monkeypatch.context() as patch:
            patch.setattr(sync_send, "bring_home", lambda _client: set())
            revocation.revoke_member(second, second_client, t["carol_id"])
    for _ in range(2):
        client.pull()
        assert client.push()["conflicts"] == []
    _sync(alice, members)
    new = _new_desktop(url, tmp_path, "next")[0]
    assert [_reads(vault, url, y) for vault in (t["laptop"], new)] == ["new", "new"]
    assert bob_in_fin or _reads(alice, url, y) == "new"


@pytest.mark.parametrize("new_folder", [False, True])
@pytest.mark.parametrize("device", ["web", "laptop"])
def test_no_older_copy_goes_above_an_edit_moved_on(server, tmp_path, device, new_folder):  # noqa: F811
    """Review 1 B1 (c), N1: Alice edits y and moves it from Fin/A into Hers,
    or into a new folder there, and the admin's second desktop moves Hers into
    Ops. The device that removes Carol holds y in A, in Fin's own tree: it
    stays there."""
    url, db = server
    t = _team(url, tmp_path)
    alice, client, members = t["alice"], _client(t["laptop"], url), _client(t["alice"], url)
    hers, a = (alice.create_node(name, parent_id=t["fin"]) for name in ("Hers", "A"))
    y = alice.create_entry(a, "y", _pw("old"))
    members.push()
    client.pull()
    tab = _page(url, tmp_path) if device == "web" else None
    second, second_client = _new_desktop(url, tmp_path, "second")
    _new_edit(alice, members, y, alice.create_node("New", parent_id=hers) if new_folder else hers)
    second.move_node(hers, t["ops"])
    assert second_client.push()["conflicts"] == []
    if tab:
        assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        tab.kill()
    else:
        client.pull()
        revocation.revoke_member(t["laptop"], client, t["carol_id"])
        assert client.push()["conflicts"] == []
    _sync(alice, members)
    new = _new_desktop(url, tmp_path, "next")[0]
    assert [_reads(vault, url, y) for vault in (alice, t["laptop"], new)] == ["new"] * 3
    assert _server_object(db, y)["parent_ref"] == a


def test_an_edit_under_fins_next_key_is_read_at_once(server, tmp_path):  # noqa: F811
    """The laptop, away since y was made, holds it under Fin's key before. The
    admin's second desktop re-keys Fin, Alice edits y under the next key, and
    the second desktop, which has not seen that, moves Hers into Ops. The
    laptop takes her edit with one pull, and the key it is sealed with."""
    url, _db = server
    t = _team(url, tmp_path)
    alice, client, members = t["alice"], _client(t["laptop"], url), _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("old"))
    members.push()
    client.pull()
    second, second_client = _new_desktop(url, tmp_path, "second")
    revocation.revoke_member(second, second_client, t["carol_id"])
    second_client.push()
    members.pull()
    _new_edit(alice, members, y)
    second.move_node(hers, t["ops"])
    _push_and_no_pull(second_client)  # else her edit goes along to Ops with it (package 3.2)
    client.pull()
    assert t["laptop"].get_field_value(y, "password") == "new"


@pytest.mark.parametrize("removed, what", [("alice", "over"), ("carol", "over_once_padded"), ("carol", "folder")])
def test_a_copy_too_big_for_the_server_planted_elsewhere_stops_no_removal(  # noqa: F811
        server, tmp_path, removed, what):  # noqa: F811
    """Review 2 B1. The laptop holds Alice's y (or her folder) in Fin. She and
    the server put her next version into Ops, under Fin's key and over 1 MiB,
    or over it once it has the padding she left out. Its contents in Fin, and
    so in the batch of the re-key, no removal ever went out."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client, alice = t["laptop"], _client(t["laptop"], url), t["alice"]
    y = alice.create_node("Hers", parent_id=t["fin"]) if what == "folder" else alice.create_entry(
        t["fin"], "y", _pw("old"))
    _client(alice, url).push()
    client.pull()
    old = _key_of(lap, t["fin"])
    if what == "folder":
        payload = _sealed(t, y, old, 9, json.dumps({"name": "A" * 1_100_000}).encode())
    elif what == "over":
        payload = _sealed(t, y, old, 9, NAME, json.dumps({"fields": _pw("A" * 1_100_000)}).encode())
    else:
        name, fields = (
            encrypt(b"\0\0" + part, bytes(lap.dek_mgr.unlock_dek(old)), ulid_to_bytes(old), ulid_to_bytes(y),
                    version=9, blob_kind=kind, enable_padding=False)
            for kind, part in ((BlobKind.ENTRY_META, NAME),
                               (BlobKind.ENTRY_DATA, json.dumps({"fields": _pw("A" * 1_000_000)}).encode())))
        payload = len(name).to_bytes(4, "big") + name + fields
        assert not payload_too_large(len(payload))
    _serve(db, t, y, "alice", t["ops"], 9, payload)
    client.pull()
    assert y in lap.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    client.push()
    client.pull()
    revocation.revoke_member(lap, client, t[f"{removed}_id"])
    assert _sync(lap, client)["conflicts"] == []
    _removed(t, url, removed, old)
    assert lap.read_node(y)["name"] == "Hers" if what == "folder" else lap.get_field_value(y, "password") == "old"


@pytest.mark.parametrize("what", ["edit", "damaged", "carols"])
@pytest.mark.parametrize("device", ["web", "laptop"])
def test_what_came_after_the_copy_noted_goes_home_when_it_is_an_edit(  # noqa: F811
        server, tmp_path, monkeypatch, device, what):  # noqa: F811
    """The device holds y as it was, in Ops, and ends after its re-key. A
    newer copy of y arrives under the replaced key: Alice's edit goes home;
    damaged, or by Carol, who only read Fin, the copy held goes."""
    url, db = server
    t = _team(url, tmp_path)
    vault, client, alice = t["laptop"], _client(t["laptop"], url), t["alice"]
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("old"))
    _client(alice, url).push()
    client.pull()
    tab = _page(url, tmp_path) if device == "web" else None
    removed = t["alice_id" if what == "carols" else "carol_id"]
    old = _key_of(vault, t["fin"])
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    if tab:
        assert tab.do("refresh")["error"] is None
        assert tab.do("revoke", user_id=removed, fail={
            "method": "POST", "path": "/api/sync", "mode": "after"})["failure"]["fired"]
        assert tab.do("strays_noted")["error"] == y
    else:
        client.pull()
        with monkeypatch.context() as patch:
            patch.setattr(sync_send, "bring_home", lambda _client: set())
            revocation.revoke_member(vault, client, removed)
    assert _header(db, y) == old
    payload = _sealed(t, y, old, 12, NAME, json.dumps({"fields": _pw("new")}).encode())
    _serve(db, t, y, "carol" if what == "carols" else "alice", hers, 12,
           payload[:-1] + bytes([payload[-1] ^ 1]) if what == "damaged" else payload)
    for _ in range(2):
        assert tab.do("refresh")["error"] is None if tab else _sync(vault, client)["conflicts"] == []
    if tab:
        tab.kill()
    assert _home(db, t, url, y)
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == ("new" if what == "edit" else "old")


# ── What does not come home ──


def test_an_item_its_writer_took_into_her_own_tree_stops_no_removal(server, tmp_path):  # noqa: F811
    """Review 4 B2, nobody lies. The admin's second device moves Alice's Hers
    into Ops while her edit of y lands, so y keeps Fin's key; she then moves y
    into her own tree. The laptop still holds it in Hers, and the server takes
    no write of the admin's to it."""
    url, db = server
    t = _team(url, tmp_path)
    lap, alice, client, hers_client = t["laptop"], t["alice"], _client(t["laptop"], url), _client(t["alice"], url)
    _share_with_logged_member(url, lap, t["alice_id"], t["ops"], "write")
    hers_client.pull()
    old, root = _key_of(lap, t["fin"]), alice.create_personal_folder("Hers alone")
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("old"))
    hers_client.push()
    client.pull()
    second, second_client = _new_desktop(url, tmp_path, "second")
    alice.update_entry(y, fields=_pw("new"))
    hers_client.push()
    second.move_node(hers, t["ops"])
    _push_and_no_pull(second_client)  # else her edit goes along to Ops with it (package 3.2)
    client.pull()
    hers_client.pull()
    alice.move_entry(y, root)
    hers_client.push()
    client.pull()
    revocation.revoke_member(lap, client, t["carol_id"])
    assert _sync(lap, client)["conflicts"] == []
    assert not lap.db.fetchall("SELECT 1 FROM outbox UNION ALL SELECT 1 FROM sync_conflicts")
    _removed(t, url, "carol", old)
    assert _server_object(db, y)["parent_ref"] == root
    assert alice.get_field_value(y, "password") == "new"


@pytest.mark.parametrize("device", ["web", "laptop", "new_desktop"])
def test_an_old_copy_shown_after_the_re_key_comes_home_nowhere(server, tmp_path, device):  # noqa: F811
    """Alice deleted y long ago; after the re-key the server shows her last
    copy of it again, in a new folder of Ops. Nobody judged that one while its
    key was Fin's: sealed again, whoever got Fin since would read it."""
    url, db = server
    t = _team(url, tmp_path)
    alice, lap, client = t["alice"], t["laptop"], _client(t["laptop"], url)
    y, old = alice.create_entry(t["fin"], "y", _pw("a")), _key_of(lap, t["fin"])
    _client(alice, url).push()
    client.pull()
    alice.delete_entry(y)
    _client(alice, url).push()
    client.pull()
    revocation.revoke_member(lap, client, t["carol_id"])
    client.push()
    second, second_client = _new_desktop(url, tmp_path, "second")
    new = second.create_node("New", parent_id=t["ops"])
    second_client.push()
    _serve(db, t, y, "alice", new, 9, _sealed(t, y, old, 9, NAME, FIELDS))
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            for _ in range(2):
                assert tab.do("refresh")["error"] is None
        finally:
            tab.kill()
    else:
        vault, client = (lap, client) if device == "laptop" else _new_desktop(url, tmp_path)
        for _ in range(2):
            client.pull()
            assert y not in {conflict["id"] for conflict in client.push()["conflicts"]}
        assert not vault.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)  # nor kept for later
        assert not vault.db.fetchone("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (y,))
    row = _server_object(db, y)
    assert (row["parent_ref"], row["version"], _header(db, y)) == (new, 9, old)


def test_a_deleted_copy_comes_home_nowhere(server, tmp_path):  # noqa: F811
    """Alice and the server: y, deleted, in a folder of hers in Ops, with
    contents that open under Fin's key. A new desktop does not bring it back."""
    url, db = server
    t = _team(url, tmp_path)
    alice, old = t["alice"], _key_of(t["laptop"], t["fin"])
    deep = alice.create_node("Deep", parent_id=t["fin"])
    y = alice.create_entry(deep, "y", _pw("a"))
    _client(alice, url).push()
    _serve(db, t, deep, "alice", t["ops"], 5, _sealed(t, deep, old, 5, NAME))
    _serve(db, t, y, "alice", deep, 9, _sealed(t, y, old, 9, NAME, FIELDS), is_deleted=1)
    vault, client = _new_desktop(url, tmp_path)
    client.pull()
    revocation.revoke_member(vault, client, t["carol_id"])
    for _ in range(2):
        assert _sync(vault, client)["conflicts"] == []
    assert _home(db, t, url, deep)
    row = _server_object(db, y)
    assert (row["is_deleted"], row["version"], _header(db, y)) == (1, 9, old)


def test_a_member_seals_nothing_for_a_folder_they_only_read(server, tmp_path):  # noqa: F811
    """Review 4 K4. The admin's second device moves the team folder Priv into
    Big and Alice's Hers, with y still on its way, into Priv. In Big, where
    Priv went, Alice writes; in Priv, where y is, she only reads: her device
    leaves y as it is instead of a write the server refuses on every push."""
    url, db = server
    t = _team(url, tmp_path)
    lap, alice, client, hers_client = t["laptop"], t["alice"], _client(t["laptop"], url), _client(t["alice"], url)
    priv, big = lap.create_node("Priv"), lap.create_node("Big")
    client.push()
    _share_with_logged_member(url, lap, t["alice_id"], priv, "read")
    _share_with_logged_member(url, lap, t["alice_id"], big, "write")
    hers_client.pull()
    hers = alice.create_node("Hers", parent_id=t["fin"])
    hers_client.push()
    second, second_client = _new_desktop(url, tmp_path, "second")
    y = alice.create_entry(hers, "y", _pw("y"))
    hers_client.push()
    second.move_node(priv, big)
    second_client._push()
    second.move_node(hers, priv)
    second_client._push()
    hers_client.pull()
    assert alice.read_node(hers)["parent_id"] == priv and alice.read_node(priv)["parent_id"] == big
    assert y not in {conflict["id"] for conflict in hers_client.push()["conflicts"]}
    assert _header(db, y) == _key_of(lap, t["fin"])


@pytest.mark.parametrize("who", ["carol", "alice"])
@pytest.mark.parametrize("device", ["web", "new_desktop"])
def test_another_old_copy_than_the_one_judged_comes_home_nowhere(  # noqa: F811
        server, tmp_path, monkeypatch, device, who):  # noqa: F811
    """Before anything came home the server shows another copy of y under the
    replaced key, by Carol, who only read Fin and still opens that key, or by
    Alice, who writes there: the device holds no copy of y to tell its age."""
    url, db = server
    t = _team(url, tmp_path)
    [y] = _in_ops(db, t, url)
    old, removed = _key_of(t["laptop"], t["fin"]), "alice_id" if who == "carol" else "carol_id"
    forged = _sealed(t, y, old, 12, NAME, json.dumps({"fields": _pw("forged")}).encode())
    tab = _page(url, tmp_path) if device == "web" else None
    if not tab:
        vault, client = _new_desktop(url, tmp_path)
        with monkeypatch.context() as patch:
            patch.setattr(sync_send, "bring_home", lambda _client: set())
            revocation.revoke_member(vault, client, t[removed])
    else:
        assert tab.do("revoke", user_id=t[removed], fail={
            "method": "POST", "path": "/api/sync", "mode": "after"})["error"]
    _serve(db, t, y, who, t["ops"], 12, forged)
    try:
        for _ in range(2):
            if tab:
                assert tab.do("refresh")["error"] is None
            else:
                client.pull()
                client.push()
    finally:
        if tab:
            tab.kill()
    row = _server_object(db, y)
    assert (row["parent_ref"], row["version"], _header(db, y)) == (t["ops"], 12, old)


@pytest.mark.parametrize("device", ["web", "new_desktop"])
def test_the_re_key_of_another_folder_brings_nothing_home(server, tmp_path, device):  # noqa: F811
    """Ops alone is re-keyed: Fin's key is its current one, y is no leftover."""
    url, db = server
    t = _team(url, tmp_path)
    [y] = _in_ops(db, t, url)
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            answer = tab.do("revoke", user_id=t["bob_id"])
            assert answer["error"] is None
            assert not [call for call in answer["calls"] if y in (call.get("objects") or [])]
        finally:
            tab.kill()
    else:
        vault, client = _new_desktop(url, tmp_path)
        revocation.revoke_member(vault, client, t["bob_id"])
        client.push()
    row = _server_object(db, y)
    assert (row["parent_ref"], row["version"]) == (t["ops"], 9)


@pytest.mark.parametrize("who", ["member", "untrusted_log"])
def test_only_an_admin_with_a_trusted_log_brings_home(server, tmp_path, monkeypatch, who):  # noqa: F811
    """Bob may write in Fin and reads Ops: his device does not ask the server
    for what the admin's re-key left, on every push. Nor does the admin's below
    a log it does not trust."""
    url, db = server
    t = _team(url, tmp_path)
    _share_with_logged_member(url, t["laptop"], t["bob_id"], t["fin"], "write")
    [y] = _in_ops(db, t, url)
    vault, client = _new_desktop(url, tmp_path)
    theirs = _client(t["bob"], url)
    theirs.pull()
    with monkeypatch.context() as patch:
        patch.setattr(sync_send, "bring_home", lambda _client: set())
        revocation.revoke_member(vault, client, t["carol_id"])
    client = theirs if who == "member" else client
    client.pull()
    monkeypatch.setattr(client, "team_log_trusted", lambda: who == "member")
    assert y in client._db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    assert bring_home.bring_home(client) == set()
    assert not client._db.get_meta_json(bring_home.HOME_TRIES_META) and _server_object(db, y)["version"] == 9
    monkeypatch.undo()
    assert who == "member" or bring_home.bring_home(client) == {y}


def test_a_page_brings_home_no_more_than_it_may(server, tmp_path):  # noqa: F811
    """The page's side of test_refused_copies_keep_no_other_one_waiting, with
    its own limits: a refresh ends after 10 refusals or 100 copies taken."""
    url, db = server
    t = _team(url, tmp_path)
    deep = t["alice"].create_node("Deep", parent_id=t["fin"])
    items = _in_ops(db, t, url, 112)
    inside, old = items.pop(), _key_of(t["laptop"], t["fin"])
    _serve(db, t, deep, "alice", t["ops"], 5, _sealed(t, deep, old, 5, NAME))
    _serve(db, t, inside, "alice", deep, 10, _sealed(t, inside, old, 10, NAME, FIELDS))
    ours, tab = {deep, inside, *items}, _page(url, tmp_path)

    def refresh(**fail):
        answer = tab.do("refresh", **({"fail": {
            "method": "POST", "path": "/api/sync", "always": True, **fail}} if fail else {}))
        assert answer["error"] is None
        sent = [call["objects"] for call in answer["calls"] if ours & set(call.get("objects") or [])]
        assert all(len(objects) == 1 for objects in sent)
        return [objects[0] for objects in sent]

    try:
        tab.do("revoke", user_id=t["carol_id"], fail={"method": "POST", "path": "/api/sync", "mode": "after"})
        assert len(refresh(mode="before")) == 1
        asked = []
        for busy in (500, 429, 401):
            asked += refresh(mode="status", status=busy)
        assert len(set(asked)) == 3  # a 401 is asked twice: the page renews its sign-in
        while deep not in asked:
            more = refresh(mode="status", status=422)
            assert len(more) == 10 and (deep in more or not set(more) & set(asked))
            asked += more
        # inside went without deep, or goes now, before what was refused already
        assert inside in asked or inside in refresh(mode="status", status=422)
        first, second = refresh(), refresh()
        assert len(first) == 100 and {*first, *second} == ours and not refresh()
        noted = tab.do("strays_noted")["error"]
    finally:
        tab.kill()
    assert not noted
    assert _home(db, t, url, deep) and all(_home(db, t, url, item) for item in items[::20])
    assert _header(db, inside) == _key_of(t["laptop"], t["fin"])


def test_what_the_desktop_takes_for_a_copy_elsewhere(server, tmp_path, monkeypatch):  # noqa: F811
    """bring_home._strays, on the laptop that holds y in Ops under Fin's
    replaced key and kept z, which it refused. Not y with an unsent change nor
    in the account's own folder, and no kept copy of what is held here."""
    url, db = server
    t = _team(url, tmp_path)
    vault, client = t["laptop"], _client(t["laptop"], url)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", _pw("y"))
    _client(t["alice"], url).push()
    client.pull()
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    [z] = _in_ops(db, t, url)
    client.pull()
    monkeypatch.setattr(sync_send, "bring_home", lambda _client: set())
    revocation.revoke_member(vault, client, t["carol_id"])

    def strays():
        return set(bring_home._strays(vault.db, local_team_state(vault.db)))

    assert strays() == {y, z}
    kept = vault.db.get_meta_json(misplaced.OTHER_KEY_WRITES_META)
    vault.db.set_meta_json(misplaced.OTHER_KEY_WRITES_META, {
        i: {**kept[z], "id": i} for i in (z, t["x"], t["sub"])})
    assert strays() == {y, z}
    vault.db.set_meta_json(CYCLE_REFUSED_WRITES_META, {z: kept[z]})  # refused as too deep as well
    again = [obj["id"] for obj in client._with_writes_the_log_now_allows([])]
    assert len(again) == len(set(again)) and z in again  # judged once
    outbox.queue_write(vault.db, y)
    assert strays() == {z}
    outbox.drop_write(vault.db, y)
    assert strays() == {y, z}
    vault.db.execute("UPDATE entries SET node_id = ? WHERE id = ?", (t["mine"], y))
    assert strays() == {z}


@pytest.mark.parametrize("held,refused,other,copies", [
    (None, ("ops", 5, True), {}, [5]),
    (("ops", 4, True), None, {}, [4]),
    (("ops", 4, True), ("ops", 5, True), {}, [5, 4]),
    (("ops", 4, True), ("ops", 3, True), {}, [4]),  # the server went back
    (("ops", 4, True), None, {"outbox": {"y": {}}}, None),  # the user's own change goes first
    (("ops", 4, True), None, {"syncConflicts": {"y": {}}}, None),
    (("mine", 4, True), None, {}, None),
    (None, ("mine", 5, True), {}, None),
    # Held in Fin: the re-key leaves out only what the server has elsewhere.
    (("fin", 4, True), None, {}, None),
    (("fin", 4, True), ("ops", 5, True), {}, [5, 4]),
    (("fin", 4, True), ("ops", 5, False), {}, None),  # who may not write in Fin moved it
    (("fin", 4, True), ("ops", 5, False), {"noted": {"y": {}}}, [5, 4]),  # judged before
    (("fin", 4, True), ("fin", 5, True), {}, None),
    (("fin", 4, True), ("mine", 5, True), {}, None),
    # A newer copy under Ops's key is no edit of it.
    (("ops", 4, True), ("hr", 5, True, "O"), {}, [4]),
    (("fin", 4, True), ("hr", 5, True, "O"), {}, None),
])
def test_what_the_page_takes_for_a_copy_elsewhere(held, refused, other, copies):
    """webStrayCopies: of the copy held and the one the log refused, each
    (its folder, version, whether its signer may write in the folder of its
    key, that key if not Fin's)."""
    def copy_of(one):
        return one and {"id": "y", "object_type": "entry", "key": (*one, "F")[3], "parent_ref": one[0],
                        "version": one[1], "may": one[2]}

    state = {"syncObjects": {"y": copy_of(held)} if held else {}, "outbox": {}, "syncConflicts": {},
             "refusedCopies": {"y": {"copy": copy_of(refused)}} if refused else {}, "noted": {}, **other}
    found = _run(["webStrayCopies"], """
        payloadDekId = copy => copy.key;
        webMayComeHome = (team, copy) => copy.may;
        ((webStrayCopies({ folders: { fin: 1, ops: 1, hr: 1 }, dekIndex: { F: ['fin'], O: ['ops'] } }, state.noted).get('y')) || [])
            .map(copy => copy.version)""", state)
    assert found == (copies or [])
