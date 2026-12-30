"""phone-check (review 1 of log-repair, note 4): a member's phone in a folder
shared with them.

A shared folder hangs in the admin's tree. Its name is sealed under its
parent's key, which no member holds, so the phone skipped the folder and its
walk up from a new item ended at the admin's root: "Parent folder is
unavailable". Every member's phone met it, in every shared folder: the items
showed without their folder, nothing could be created there, and not even the
member's own item could be edited. The desktop and the page took the same
writes from the same account. The older phone tests gave the member the
admin's root key and never saw it.

The accounts here are made as users make them: invited, registered on a
desktop, on the page or on the phone, approved, each with their own root. The
page makes none for a member (it does in a vault without any folder, and a
member is sent the organisation's): that member's phone could not even join
("The vault has no root folder").
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import os
import sqlite3
import time

import pytest

from sezam import cli, key_vouchers
from sezam.vault.crud import Vault
from sezam.vault.revocation import grant_member
from sezam.vault.sync_writers import IGNORED_WRITES_META
from tests.phone_device import PhoneDevice, flutter
from tests.test_integration_client_server import PARAMS, PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_demoted_writer_keeps_her_items import _root_key_for
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_rollback_commit_token_sm7 import _restore
from tests.web_tab import WebTab

MEMBER_PASSWORD = "Integration-test-pw-2026!"  # the page's policy for a new password


def _pw(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _phone_app(url, tmp_path) -> PhoneDevice:
    if flutter() is None:  # as tests/test_cross_client_password_change.py
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    return PhoneDevice(url, tmp_path / "phone")


def _shared_name(folder):
    return f"(shared folder {folder[-8:]})"


def _team(url, tmp_path):
    """The admin's Fin (item x) and Ops, Ops/Deep (item y)."""
    laptop = _vault(tmp_path / "laptop", "admin")
    fin, ops = laptop.create_node("Fin"), laptop.create_node("Ops")
    deep = laptop.create_node("Deep", parent_id=ops)
    t = {"laptop": laptop, "fin": fin, "ops": ops, "deep": deep,
         "x": laptop.create_entry(fin, "x", _pw("v1")), "y": laptop.create_entry(deep, "y", _pw("y1"))}
    cli._server_connect_flow(url, laptop, PASSWORD)
    return t


def _approve(db, laptop, url, name):
    deadline = time.monotonic() + 60
    while not any(u["username"] == name and u.get("encrypted_keypair") for u in db._storage["users"]):
        assert time.monotonic() < deadline, f"{name} never registered"
        time.sleep(0.1)
    user_id = next(u["id"] for u in db._storage["users"] if u["username"] == name)
    _client(laptop, url).approve_user(user_id)
    return user_id


def _register(client, url, db, tmp_path, laptop, monkeypatch, name="alice"):
    """A member registered on `client`; her id and, for 'phone', her phone."""
    issued = _client(laptop, url).create_invitation()
    token, genesis = issued["invitation_token"], issued["genesis_hash"]
    if client == "desktop":
        monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
        cli._server_register_and_upload(url, _vault(tmp_path / name, name), PASSWORD, is_bootstrap=False,
                                        invitation_token=token, genesis_hash=genesis)
        return _approve(db, laptop, url, name), PASSWORD, None
    if client == "page":
        ids, tab = [], WebTab(url, tmp_path / f"{name}.log")
        try:
            r = tab.register(lambda: ids.append(_approve(db, laptop, url, name)), username=name,
                             password=MEMBER_PASSWORD, invitation=token, genesis=genesis)
            assert r["error"] is None and r["view"]["userId"] == ids[0], (r["error"], r["alerts"])
        finally:
            tab.kill()
        return ids[0], MEMBER_PASSWORD, None
    phone = _phone_app(url, tmp_path)
    r = phone.do("register", username=name, password=PASSWORD, invitation=f"{url}/?invite={token}#g={genesis}")
    assert r["error"] is None, r
    user_id = _approve(db, laptop, url, name)
    assert phone.do("approved", username=name, password=PASSWORD)["error"] is None
    return user_id, PASSWORD, phone


def _grant(t, url, member_id, folder, level):
    grant_member(t["laptop"], _client(t["laptop"], url), member_id, folder, level, confirm_fingerprint=lambda _: True)


def _signed_in(url, tmp_path, phone, password):
    """Her phone after one Sync: joined to the account, or the one she registered on."""
    if phone is None:
        phone = _phone_app(url, tmp_path)
        r = phone.do("connect", username="alice", password=password)
        assert r["error"] is None, r
    return phone, _sync(phone)


def _sync(phone):
    r = phone.do("sync")
    assert r["error"] is None, r
    assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
    return r["view"]


def _new(before, after, kind="entries"):
    return next(o["id"] for o in after[kind] if o["id"] not in {b["id"] for b in before[kind]})


@pytest.mark.parametrize("client", ["desktop", "page", "phone"])
def test_a_members_phone_writes_in_a_folder_shared_with_them(server, tmp_path, monkeypatch, client):  # noqa: F811
    """Red on ce3b0de: the folder did not show and each write into it threw;
    registered on the page, the phone did not join."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, fin, deep = t["laptop"], t["fin"], t["deep"]
    # The admin let the others edit x (the page's "Shared" switch).
    _server_object(db, t["x"])["write_policy"] = "shared"
    alice, password, phone = _register(client, url, db, tmp_path, laptop, monkeypatch)
    _grant(t, url, alice, fin, "write")
    _grant(t, url, alice, deep, "write")
    phone, view = _signed_in(url, tmp_path, phone, password)
    try:
        assert {n["id"]: n["name"] for n in view["nodes"]} == {fin: _shared_name(fin), deep: _shared_name(deep)}
        assert {(e["parent"], e["name"], e["value"]) for e in view["entries"]} == {
            (fin, "x", "v1"), (deep, "y", "y1")}
        made = {}
        for where in (fin, deep):  # a top folder and one whose parent she cannot read
            r = phone.do("create_entry", parent=where, name="new", value=f"in {where}")
            assert r["error"] is None, r
            made[_new(view, r["view"])] = where
            view = r["view"]
        r = phone.do("create_folder", parent=fin, name="Sub")
        assert r["error"] is None, r
        sub, view = _new(view, r["view"], "nodes"), r["view"]
        r = phone.do("create_entry", parent=sub, name="new", value=f"in {sub}")
        assert r["error"] is None, r
        made[_new(view, r["view"])] = sub
        # Below a folder she cannot read nothing is taken for her own tree's.
        queued = r["view"]["dirty"]
        r = phone.do("create_entry", parent=t["ops"], name="no", value="no")
        assert "Parent folder is unavailable" in r["error"] and r["view"]["dirty"] == queued, r
        # Her own item and the one shared for editing; the folder bar.
        own = next(iter(made))
        for item, name in ((own, "new"), (t["x"], "x")):
            r = phone.do("edit_entry", id=item, name=name, value="edited")
            assert r["error"] is None, r
        view = _sync(phone)
        assert set(view["top"]) == {fin, deep}, (view["top"], view["nodes"])
        # And her own root, which every other device of hers finds.
        r = phone.do("create_folder", parent="ROOT", name="Mine")
        assert r["error"] is None, r
        mine = _new(view, r["view"], "nodes")
        view = _sync(phone)
        assert set(view["top"]) == {fin, deep, mine}, view["top"]
    finally:
        phone.close()
    for item, where in made.items():
        key = _key_of(laptop, deep if where == deep else fin)
        assert _server_entry_dek(db, item) == key, "sealed under another key than the shared folder's"
    _client(laptop, url).pull()
    assert not laptop.db.get_meta_json(IGNORED_WRITES_META)
    values = {i: laptop.get_field_value(i, "password") for i in (*made, t["x"])}
    assert values == {**{i: f"in {w}" for i, w in made.items()}, own: "edited", t["x"]: "edited"}
    tab = WebTab(url, tmp_path / "after.log")
    try:
        r = tab.do("login", username="alice", password=password)
        assert r["error"] is None and r["view"]["rootNodeId"] == view["root"], (r["error"], view["root"])
    finally:
        tab.kill()


def test_a_readers_phone_shows_the_folder_and_writes_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("desktop", url, db, tmp_path, t["laptop"], monkeypatch)
    _grant(t, url, alice, t["fin"], "read")
    phone, view = _signed_in(url, tmp_path, None, password)
    try:
        assert [(n["id"], n["name"]) for n in view["nodes"]] == [(t["fin"], _shared_name(t["fin"]))]
        for action in ("create_entry", "create_folder"):
            r = phone.do(action, parent=t["fin"], name="no", value="no")
            assert "team log gives no write access here" in r["error"], r
            assert r["view"]["dirty"] == [], r
    finally:
        phone.close()


def test_a_folder_copy_the_log_refuses_is_not_shown(server, tmp_path, monkeypatch):  # noqa: F811
    """Bob (Fin read), with the server, signs a copy of Fin. A pull takes none
    today, but a phone still holds what an older Sezam stored: Fin and its
    items stay out, as before, and nothing is written below it."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    alice, password, _ = _register("desktop", url, db, tmp_path, laptop, monkeypatch)
    bob, _, _ = _register("desktop", url, db, tmp_path, laptop, monkeypatch, name="bob")
    _grant(t, url, alice, t["fin"], "write")
    _grant(t, url, bob, t["fin"], "read")
    phone, view = _signed_in(url, tmp_path, None, password)
    try:
        assert t["fin"] in {n["id"] for n in view["nodes"]}, view["nodes"]
        vault = Vault(tmp_path / "bob")
        vault.unlock(PASSWORD)
        row = _server_object(db, t["fin"])
        message = key_vouchers.signed_message(
            t["fin"], "node", row["parent_ref"], None, 0, row["version"], hashlib.sha256(row["payload"]).hexdigest())
        signature = vault.keypair.to_nacl_signing_key().sign(message).signature
        vault.lock()
        phone.do("lock")
        [path] = (tmp_path / "phone").rglob("sezam_vault.db")
        with contextlib.closing(sqlite3.connect(path)) as held, held:
            assert held.execute("UPDATE vault_objects SET signer_id = ?, client_signature = ? WHERE id = ?",
                                (bob, signature, t["fin"])).rowcount == 1
        r = phone.do("unlock", username="alice", password=password)
        view = r["view"]
        assert r["error"] is None and view["unlocked"], r
        assert view["nodes"] == [] and view["entries"] == [], view
        r = phone.do("create_entry", parent=t["fin"], name="no", value="no")
        assert "Parent folder is unavailable" in r["error"] and r["view"]["dirty"] == [], r
    finally:
        phone.close()


def test_the_phone_counts_the_folders_above_a_shared_one(server, tmp_path, monkeypatch):  # noqa: F811
    """Fin at the deepest level but one: an item goes in, a folder too, and
    nothing in that folder, which every other device would refuse
    (tests/test_r12_own_folders_past_the_depth_limit.py)."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    above = laptop.create_node("Top")
    for level in range(60):
        above = laptop.create_node(f"L{level}", parent_id=above)
    fin = laptop.create_node("Fin", parent_id=above)  # 62 folders above it
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice, password, _ = _register("desktop", url, db, tmp_path, laptop, monkeypatch)
    _grant({"laptop": laptop}, url, alice, fin, "write")
    phone, view = _signed_in(url, tmp_path, None, password)
    try:
        r = phone.do("create_folder", parent=fin, name="Sub")
        assert r["error"] is None, r
        sub = _new(view, r["view"], "nodes")
        r = phone.do("create_entry", parent=sub, name="no", value="no")
        assert "Too deep" in r["error"], r
        _sync(phone)
    finally:
        phone.close()


@pytest.mark.parametrize("team", [False, True])
def test_an_admins_phone_makes_no_second_root(server, tmp_path, team):  # noqa: F811
    """The server withholds the admin's root: the join fails as before (the
    phone is unchanged) and succeeds once it serves it."""
    url, db = server
    t = _team(url, tmp_path)
    if team:  # the first invitation founds the team log
        _client(t["laptop"], url).create_invitation()
    root = t["laptop"].db.get_meta("root_node_id")
    row = _server_object(db, root)
    db._storage["vault_objects"].remove(row)
    phone = _phone_app(url, tmp_path)
    try:
        r = phone.do("connect", username="admin", password=PASSWORD)
        assert "The vault has no root folder" in (r["error"] or ""), r
        db._storage["vault_objects"].append(row)
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        view = _sync(phone)
        assert view["root"] == root
        assert {n["id"]: n["name"] for n in view["nodes"]} == {
            t["fin"]: "Fin", t["ops"]: "Ops", t["deep"]: "Deep"}
        assert set(view["top"]) == {t["fin"], t["ops"]}
    finally:
        phone.close()
    assert [o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "node" and not o["parent_ref"]] == [root]


def test_a_restored_server_leaves_her_phone_its_root(server, tmp_path, monkeypatch):  # noqa: F811
    """The backup is from before her phone joined (she registered on the page).
    The full resync left the phone without a root, and no write went through
    again, nor what its file held."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    _grant(t, url, alice, t["fin"], "write")
    backup = copy.deepcopy(db._storage)
    phone, before = _signed_in(url, tmp_path, None, password)
    try:
        assert phone.do("create_entry", parent=t["fin"], name="lost", value="in the file")["error"] is None
        before = _sync(phone)
        _restore(db, backup)
        assert phone.do("sync")["error"] is not None  # asks for the full resync
        r = phone.do("full_resync")
        assert r["error"] is None and r["view"]["root"] == before["root"], (r["error"], before["root"])
        for where in (t["fin"], "ROOT"):
            r = phone.do("create_entry", parent=where, name="new", value="after")
            assert r["error"] is None, r
        view = _sync(phone)
        assert {(e["parent"], e["value"]) for e in view["entries"]} == {
            (t["fin"], "v1"), (t["fin"], "after"), ("ROOT", "after")}
        assert view["top"] == [t["fin"]], "her only root became a folder"
        # A root the server serves is not queued again.
        r = phone.do("full_resync")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    roots = [o for o in db._storage["vault_objects"] if o["object_type"] == "node" and o["owner_id"] == alice]
    assert [o["id"] for o in roots] == [before["root"]]


@pytest.mark.parametrize("first", ["phone", "desktop"])
def test_a_laptop_filled_before_joining_syncs_after_another_device(server, tmp_path, monkeypatch, first):  # noqa: F811
    """She registers on a laptop that holds items and closes it before the
    approval; another device of hers syncs first and makes the account's root.
    The laptop kept its own root beside it, and its items never went out."""
    url, db = server
    t = _team(url, tmp_path)
    alices = _vault(tmp_path / "alice", "alice")
    alices.create_entry(alices.create_node("Old"), "old", _pw("mine"))
    issued = _client(t["laptop"], url).create_invitation()

    def closed(*_a, **_k):
        raise KeyboardInterrupt

    with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
        m.setattr(cli, "_poll_for_approval", closed)
        cli._server_register_and_upload(url, alices, PASSWORD, is_bootstrap=False,
                                        invitation_token=issued["invitation_token"], genesis_hash=issued["genesis_hash"])
    alice = _approve(db, t["laptop"], url, "alice")
    _grant(t, url, alice, t["fin"], "write")
    if first == "phone":
        phone, view = _signed_in(url, tmp_path, None, PASSWORD)
        phone.close()
        root = view["root"]
    else:
        other = _vault(tmp_path / "other", "alice")
        cli._server_connect_flow(url, other, PASSWORD)
        _client(other, url).push()
        root = other.db.get_meta("root_node_id")
        other.lock()
    client = _client(alices, url)
    client.pull()
    client.push()
    assert alices.db.get_meta("root_node_id") == root
    tablet = _vault(tmp_path / "tablet", "alice")
    cli._server_connect_flow(url, tablet, PASSWORD)
    assert tablet.db.get_meta("root_node_id") == root
    [mine] = [n for n in tablet.list_nodes() if n["name"] == "Personal"]
    [old] = tablet.list_nodes(mine["id"])
    [item] = tablet.list_entries(old["id"])
    assert tablet.get_field_value(item["id"], "password") == "mine"
    alices.lock()
    tablet.lock()


def _hers(path, password):
    """A new laptop of hers."""
    vault = Vault.create(path, password, PARAMS)
    vault.db.set_meta("username", "alice")
    return vault


def _tree(vault, folder=None):
    return {n["name"]: {**_tree(vault, n["id"]), **{e["name"]: None for e in vault.list_entries(n["id"])}}
            for n in vault.list_nodes(folder) if not n["name"].startswith("(shared folder")}


def _phone_tree(view, folder=None):
    """As her desktop's: the folder bar, and what each folder holds."""
    here = view["top"] if folder is None else [n["id"] for n in view["nodes"] if n["parent"] == folder]
    return {n["name"]: {**_phone_tree(view, n["id"]),
                        **{e["name"]: None for e in view["entries"] if e["parent"] == n["id"]}}
            for n in view["nodes"] if n["id"] in here and not n["name"].startswith("(shared folder")}


def _one_root(url, db, tmp_path, alice, password, phone, laptop, tree):
    """Every device of hers, a new one too, is on one root and shows `tree`;
    the server holds no other top-level folder of hers than the personal one."""
    view = _sync(phone)
    client = _client(laptop, url)
    client.pull()
    client.push()
    view = _sync(phone)
    client.pull()
    tablet = _hers(tmp_path / "tablet", password)
    cli._server_connect_flow(url, tablet, password)
    root = view["root"]
    assert (_phone_tree(view), _tree(laptop), _tree(tablet)) == (tree, tree, tree)
    assert [v.db.get_meta("root_node_id") for v in (laptop, tablet)] == [root, root]
    tops = [o["id"] for o in db._storage["vault_objects"]
            if o["object_type"] == "node" and o["owner_id"] == alice and not o["parent_ref"] and not o["is_deleted"]]
    assert root in tops and len(tops) == 1 + ("Personal" in tree), tops
    for vault in (laptop, tablet):
        vault.lock()


def _own_keys(db, alice):
    return {o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "dek" and o["owner_id"] == alice}


def _laptop_with_desk(url, tmp_path, password):
    laptop = _hers(tmp_path / "hers", password)
    cli._server_connect_flow(url, laptop, password)
    laptop.create_entry(laptop.create_node("Desk"), "desk", _pw("d"))
    _client(laptop, url).push()
    return laptop


@pytest.mark.parametrize("client, filled", [("page", True), ("page", False), ("phone", True)])
def test_a_root_the_phone_has_not_sent_gives_way_to_another_devices(server, tmp_path, monkeypatch, client, filled):  # noqa: F811
    """Review 1 B1a: her phone joined and its first sync did not get through;
    her laptop joins meanwhile and sends the account's root. Red without the
    rule: two roots for good, and neither device showed the other's folders.
    Registered on the phone it was so on ce3b0de."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, phone = _register(client, url, db, tmp_path, t["laptop"], monkeypatch)
    if phone is None:
        phone = _phone_app(url, tmp_path)
        assert phone.do("connect", username="alice", password=password)["error"] is None
    try:
        if filled:
            view = phone.do("create_folder", parent="ROOT", name="Mine")["view"]
            [mine] = [n["id"] for n in view["nodes"] if n["name"] == "Mine"]
            for where, name in ((mine, "in it"), ("ROOT", "beside it")):
                assert phone.do("create_entry", parent=where, name=name, value=name)["error"] is None
        laptop = _laptop_with_desk(url, tmp_path, password)
        if not filled:
            assert phone.do("pull")["error"] is None  # now it holds both
        keys = _own_keys(db, alice)
        _one_root(url, db, tmp_path, alice, password, phone, laptop, {
            "Desk": {"desk": None}, **({"Personal": {"Mine": {"in it": None}, "beside it": None}} if filled else {})})
        assert filled or _own_keys(db, alice) == keys  # nor the key of the root that went
    finally:
        phone.close()


def test_the_phone_names_a_conflict_the_pull_before_its_root_met(server, tmp_path, monkeypatch):  # noqa: F811
    """The first sync pulls before it sends the root; the app asks about the
    conflicts of the pull after the push."""
    url, db = server
    t = _team(url, tmp_path)
    _server_object(db, t["x"])["write_policy"] = "shared"
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    _grant(t, url, alice, t["fin"], "write")
    phone = _phone_app(url, tmp_path)
    try:
        assert phone.do("connect", username="alice", password=password)["error"] is None
        assert phone.do("edit_entry", id=t["x"], name="x", value="hers")["error"] is None
        t["laptop"].update_entry(t["x"], fields=_pw("the admin's"))
        assert t["x"] in {a["id"] for a in _client(t["laptop"], url).push()["accepted"]}
        assert phone.do("sync", keep="mine")["pulled_conflicts"] == [t["x"]]
        _sync(phone)
    finally:
        phone.close()
    _client(t["laptop"], url).pull()
    assert t["laptop"].get_field_value(t["x"], "password") == "hers"


def test_a_push_pulls_first_only_for_a_folder_that_is_not_here(server, tmp_path, monkeypatch):  # noqa: F811
    """One is made before the request only when the server lists a root this
    laptop may have to take. (Every push ends with a pull, package 3.2.)"""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    laptop = _hers(tmp_path / "hers", password)
    cli._server_connect_flow(url, laptop, password)
    client = _client(laptop, url)
    laptop.create_personal_folder("Own")
    client.push()
    root = laptop.db.get_meta("root_node_id")
    laptop.rename_node(root, "Root 2")  # queued again
    _register("desktop", url, db, tmp_path, t["laptop"], monkeypatch, name="bob")
    bob = Vault(tmp_path / "bob")
    bob.unlock(PASSWORD)
    _client(bob, url).push()
    assert _server_object(db, bob.db.get_meta("root_node_id")), "another member's root is a top-level folder too"
    sent, send, pull = [], type(client)._send_push, type(client).pull
    monkeypatch.setattr(type(client), "_send_push", lambda *args: sent.append(1) or send(*args))
    monkeypatch.setattr(type(client), "pull", lambda *args: pull(*args) if sent else pytest.fail("pulled first"))
    client.push()
    assert _server_object(db, root)["version"] == 2
    laptop.lock()
    bob.lock()


def test_a_root_the_laptop_has_not_sent_gives_way_to_the_phones(server, tmp_path, monkeypatch):  # noqa: F811
    """The same the other way round: the laptop joined first and pushes last."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    laptop = _hers(tmp_path / "hers", password)
    cli._server_connect_flow(url, laptop, password)
    laptop.create_entry(laptop.create_node("Desk"), "desk", _pw("d"))
    phone, _ = _signed_in(url, tmp_path, None, password)
    try:
        assert phone.do("create_folder", parent="ROOT", name="Mine")["error"] is None
        _sync(phone)
        _client(laptop, url).push()
        _one_root(url, db, tmp_path, alice, password, phone, laptop,
                  {"Mine": {}, "Personal": {"Desk": {"desk": None}}})
    finally:
        phone.close()


@pytest.mark.parametrize("resynced", ["last", "first"])
def test_a_root_the_server_lost_gives_way_to_the_phones(server, tmp_path, monkeypatch, resynced):  # noqa: F811
    """Review 1 B1b: the backup is from before her laptop's root. A new phone
    joins before the laptop's full resync, or after it and before the laptop
    sends its root again."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    backup = copy.deepcopy(db._storage)
    laptop = _laptop_with_desk(url, tmp_path, password)
    _restore(db, backup)
    if resynced == "first":
        _client(laptop, url).full_resync(confirmed=True)
    phone, _ = _signed_in(url, tmp_path, None, password)
    try:
        assert phone.do("create_folder", parent="ROOT", name="Mine")["error"] is None
        _sync(phone)
        if resynced == "first":
            _client(laptop, url).push()
        else:
            _client(laptop, url).full_resync(confirmed=True)
        _one_root(url, db, tmp_path, alice, password, phone, laptop, {"Mine": {}})
    finally:
        phone.close()


@pytest.mark.parametrize("killed", [False, True])
def test_a_root_the_phone_puts_back_gives_way_to_another_devices(server, tmp_path, monkeypatch, killed):  # noqa: F811
    """A server restored from before the phone's root: the phone's full resync
    puts it back and does not send it; her laptop joins meanwhile. Killed
    between the resync's pull and the root (review 1 N1), the phone held none
    and every write failed for good; its next sync (here at the unlock) makes one."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    backup = copy.deepcopy(db._storage)
    phone, before = _signed_in(url, tmp_path, None, password)
    try:
        _restore(db, backup)
        assert phone.do("full_resync")["error"] is None
        if killed:
            phone.do("lock")
            [path] = (tmp_path / "phone").rglob("sezam_vault.db")
            with contextlib.closing(sqlite3.connect(path)) as held, held:
                key = "SELECT object_id FROM outbox WHERE kind = 'write'"  # the root and its key
                assert held.execute(f"DELETE FROM vault_objects WHERE id IN ({key})").rowcount == 2
                held.execute("DELETE FROM outbox WHERE kind = 'write'")
            assert phone.do("unlock", username="alice", password=password)["view"]["root"] is not None
        assert phone.do("create_folder", parent="ROOT", name="Mine")["error"] is None
        laptop = _laptop_with_desk(url, tmp_path, password)
        mine = {"Mine": {}}
        _one_root(url, db, tmp_path, alice, password, phone, laptop,
                  {"Desk": {"desk": None}, **(mine if killed else {"Personal": mine})})
    finally:
        phone.close()


def test_an_admins_laptop_filled_before_connecting_keeps_its_root(server, tmp_path):  # noqa: F811
    """Only a member's own root becomes 'Personal' (review 1 N2)."""
    url, _ = server
    t = _team(url, tmp_path)
    _client(t["laptop"], url).create_invitation()  # founds the team log
    second = _vault(tmp_path / "second", "admin")
    second.create_node("Old")
    root = second.db.get_meta("root_node_id")
    cli._server_connect_flow(url, second, PASSWORD)
    assert _client(second, url).team_state() is not None
    assert second.db.get_meta("root_node_id") == root
    assert "Old" in {n["name"] for n in second.list_nodes(root)}
    second.lock()


def test_a_root_of_another_account_is_not_hers(server, tmp_path, monkeypatch):  # noqa: F811
    """An older organisation's member may hold the admin's root key: the phone
    reads that root. A server restored from before hers took hers away; the
    admin's does not stand in for it."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    backup = copy.deepcopy(db._storage)
    phone, _ = _signed_in(url, tmp_path, None, password)
    try:
        _restore(db, backup)
        laptop = _hers(tmp_path / "hers", password)  # not synced: only her account's KEK
        cli._server_connect_flow(url, laptop, password)
        _root_key_for(db, t, url, laptop)
        laptop.lock()
        assert phone.do("full_resync")["error"] is None
        view = _sync(phone)
    finally:
        phone.close()
    assert "Fin" in {n["name"] for n in view["nodes"]}, "the phone does not read the admin's root"
    assert len([o for o in db._storage["vault_objects"]
                if o["object_type"] == "node" and not o["parent_ref"] and o["owner_id"] == alice]) == 1


@pytest.mark.parametrize("resynced", ["last", "before too"])
def test_a_root_that_became_a_personal_folder_is_no_root_of_the_laptops(server, tmp_path, monkeypatch, resynced):  # noqa: F811
    """Review 2, N1. The server is restored from before her root; her second
    laptop puts it back with folder Mine in it, but a third device was first
    with a root of its own: hers gives way and is the personal folder
    'Personal'. The first laptop, which comes last, kept that folder as its
    root and never showed what is in the account's: New was missing there,
    also after a full resync."""
    url, db = server
    t = _team(url, tmp_path)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    _grant(t, url, alice, t["fin"], "write")
    backup = copy.deepcopy(db._storage)
    laptop = _laptop_with_desk(url, tmp_path, password)
    second = _hers(tmp_path / "second", password)
    cli._server_connect_flow(url, second, password)
    _restore(db, backup)
    if resynced == "before too":
        _client(laptop, url).full_resync(confirmed=True)
    _client(second, url).full_resync(confirmed=True)
    second.create_node("Mine")
    third = _hers(tmp_path / "third", password)
    cli._server_connect_flow(url, third, password)
    third.create_node("New")
    _client(third, url).push()
    for _ in range(2):
        _client(second, url).pull()
        _client(second, url).push()

    _client(laptop, url).full_resync(confirmed=True)

    assert laptop.db.get_meta("root_node_id") == third.db.get_meta("root_node_id")
    laptop.create_node("Later")
    for vault in (laptop, second, third, laptop):
        assert _client(vault, url).pull().get("conflicts", []) == []
        # An audit record of a member's is an admin's matter, not this one's.
        assert [c for c in _client(vault, url).push()["conflicts"] if c["error"] != "admin only"] == []
    new = _hers(tmp_path / "new", password)
    cli._server_connect_flow(url, new, password)
    for vault in (laptop, second, third, new):
        _client(vault, url).pull()
        assert _tree(vault) == {"New": {}, "Later": {}, "Personal": {"Mine": {}}}


def test_a_personal_folder_not_sent_yet_is_no_root(server, tmp_path, monkeypatch):  # noqa: F811
    """A personal folder is top-level too: made beside the root the server
    holds, it is not the root that gives way (gone when empty, else renamed)."""
    url, db = server
    t = _team(url, tmp_path)
    _, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    phone, _ = _signed_in(url, tmp_path, None, password)
    try:
        assert phone.do("create_personal", name="Empty")["error"] is None
        r = phone.do("create_personal", name="Kept")
        [kept] = [n["id"] for n in r["view"]["nodes"] if n["name"] == "Kept"]
        assert phone.do("create_entry", parent=kept, name="in it", value="v")["error"] is None
        assert _phone_tree(_sync(phone)) == {"Empty": {}, "Kept": {"in it": None}}
    finally:
        phone.close()
