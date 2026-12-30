"""A server that says "there is nothing" to a program that asks for everything.

A page that saw no folder took the account for a new one: it made a top folder
"Vault", signed it and sent it. One answer without any items left an empty
second "Vault" on every device; a server that kept answering "nothing" got one
more with every new browser. A desktop sent the empty root it had made for
itself in the same way, and a phone made one after a full resync.

A server that ever took something always has something to send to a program that
asks from the start: it keeps the mark of every delete. ``head_commit_seq`` is 0
only on a server nobody has put anything on. So an answer without items and with
another number is asked for once more, and then refused in plain words. The page
makes a top folder only when that number is 0.

The accounts that are new get their folder as before.
"""

from __future__ import annotations

import copy

import pytest

import server.app.main as server_main
from sezam import cli
from sezam.vault.team_migration import hand_over_admin
from tests import server_field_lies as field_lies
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r11_web_rollback_one_reply import _lie, _names, _save, _setup
from tests.test_r13_phone_member_shared_folder import (
    MEMBER_PASSWORD,
    _grant,
    _register,
    _restore,
    _sync,
    _team,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

NOTHING = _lie(objects=[])
OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before", "always": True}


@pytest.fixture
def liar(monkeypatch):
    """The server between the programs and the real one. Before ``server``."""
    wrapped = field_lies.ReplyLiar(server_main.app)
    monkeypatch.setattr(server_main, "app", wrapped)
    return wrapped


def _says_nothing(liar) -> list:
    liar.lie = ("PullResponse.objects", 0, [])
    return liar.lie[2]


def _top_folders(db) -> list[str]:
    return sorted(o["id"] for o in db._storage["vault_objects"]
                  if o["object_type"] == "node" and o["parent_ref"] is None and not o["is_deleted"])


def _new_page_account(url, tmp_path, **fail) -> WebTab:
    tab = WebTab(url, tmp_path / "first.log")
    made = tab.do("first_setup", username="admin", password=MEMBER_PASSWORD, **fail)
    assert fail or made["error"] is None, made
    return tab


# ── The page: told that there is nothing ──


def test_one_answer_without_items_makes_no_second_top_folder(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, _folder, tab = _setup(url, tmp_path)
    tab.kill()
    before = _top_folders(db)
    if len(before) != 1:
        pytest.fail(f"the set-up is wrong, not the page: {before}")
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="admin", password=PASSWORD, fail=dict(NOTHING))
        if not login["failure"]["fired"]:
            pytest.fail(f"the made-up answer was not sent: {login}")
        assert _top_folders(db) == before
        assert login["error"] is None and "db01" in _names(login["view"])
    finally:
        tab.kill()


def test_a_server_that_keeps_saying_nothing_gets_no_folder(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, _folder, tab = _setup(url, tmp_path)
    tab.kill()
    before = _top_folders(db)
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="admin", password=PASSWORD, fail={**NOTHING, "always": True})
        assert login["error"] == "sync.server_sent_nothing", login
        assert _top_folders(db) == before
        assert not [c for c in login["calls"] if c["method"] == "POST" and c["path"] == "/api/sync"]
        login = tab.do("login", username="admin", password=PASSWORD)
        assert login["error"] is None and "db01" in _names(login["view"]), login
        assert _top_folders(db) == before
    finally:
        tab.kill()


def test_a_list_without_its_folders_makes_none(server, tmp_path):  # noqa: F811
    """The keys come and the folders do not: the vault is not new."""
    url, db = server
    laptop, _folder, tab = _setup(url, tmp_path)
    tab.kill()
    before = _top_folders(db)
    client = _client(laptop, url)
    client.authenticate()
    rest = [o for o in client._fetch_pull_pages(0)["objects"] if o["object_type"] not in ("node", "entry")]
    assert rest
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="admin", password=PASSWORD, fail=_lie(objects=rest))
        assert login["failure"]["fired"] and login["error"] is None, login
        assert _top_folders(db) == before
    finally:
        tab.kill()


def test_one_that_says_it_is_new_gets_one_folder_and_no_more(server, tmp_path):  # noqa: F811
    """The whole answer is a lie: no items, and "nobody ever put anything here".
    A browser that was never here cannot tell; the sign-in ends all the same."""
    url, db = server
    _laptop, _folder, tab = _setup(url, tmp_path)
    tab.kill()
    before = _top_folders(db)
    tab = WebTab(url, tmp_path / "again.log")
    try:
        new = _lie(objects=[], max_commit_seq=0, head_commit_seq=0, max_token=None)
        login = tab.do("login", username="admin", password=PASSWORD, fail={**new, "always": True})
        assert "never settled" not in str(login["error"]), login
        assert len(_top_folders(db)) == len(before) + 1
    finally:
        tab.kill()


# ── The page: accounts that are new, and others that see no folder of their own ──


def test_a_vault_made_on_the_page_has_one_top_folder(server, tmp_path):  # noqa: F811
    url, db = server
    tab = _new_page_account(url, tmp_path)
    try:
        assert len(_top_folders(db)) == 1
        root = tab.do("refresh")["view"]["rootNodeId"]
        assert root == _top_folders(db)[0]
        assert _save(tab, root, "w1")["error"] is None
    finally:
        tab.kill()
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="admin", password=MEMBER_PASSWORD)
        assert login["error"] is None and _names(login["view"]) == {"w1"}, login
        assert _top_folders(db) == [root]
    finally:
        tab.kill()


def test_a_set_up_broken_off_before_its_folder_went_out_gets_it_at_the_next_sign_in(server, tmp_path):  # noqa: F811
    url, db = server
    _new_page_account(url, tmp_path, fail=OFFLINE).kill()
    assert _top_folders(db) == []
    tab = WebTab(url, tmp_path / "again.log")
    try:
        # Its team log does not come: nothing can go out, and nobody is locked out.
        login = tab.do("login", username="admin", password=MEMBER_PASSWORD,
                       fail=_lie(team_log_head={"seq": 3, "hash": "ab" * 32}))
        assert login["error"] is None and login["view"]["teamLogRefused"], login
        assert _top_folders(db) == []
        assert tab.do("refresh")["error"] is None
        assert len(_top_folders(db)) == 1
        assert _save(tab, _top_folders(db)[0], "w1")["error"] is None
    finally:
        tab.kill()


@pytest.mark.parametrize("role", ["member", "admin"])
def test_who_joins_on_the_page_first_sees_what_is_shared_and_makes_no_folder(server, tmp_path, monkeypatch, role):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    before = _top_folders(db)
    alice, password, _ = _register("page", url, db, tmp_path, t["laptop"], monkeypatch)
    _grant(t, url, alice, t["fin"], "write")
    if role == "admin":
        hand_over_admin(t["laptop"], _client(t["laptop"], url), alice, lambda _fingerprint: True)
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="alice", password=password)
        assert login["error"] is None and "x" in _names(login["view"]), login
        assert _top_folders(db) == before
        assert _save(tab, t["fin"], "w1")["error"] is None
    finally:
        tab.kill()


@pytest.mark.parametrize("sign_in", ["the same", "a new one"])
def test_after_the_server_went_back_to_before_everything_the_page_makes_its_folder_again(
        server, tmp_path, sign_in):  # noqa: F811
    url, db = server
    tab = _new_page_account(url, tmp_path, fail=OFFLINE)
    backup = copy.deepcopy(db._storage)
    try:
        made = tab.do("retry")
        assert made["error"] is None and len(_top_folders(db)) == 1, made
        first = _top_folders(db)
        tab.do("refresh")
        _restore(db, backup)
        if sign_in == "a new one":
            idb = tab.close()
            tab = WebTab(url, tmp_path / "again.log", idb=idb)
            taken = tab.do("login", username="admin", password=MEMBER_PASSWORD, confirm=True)
        else:
            taken = tab.do("refresh", confirm=True, takeover_password=MEMBER_PASSWORD)
        assert taken["error"] is None and taken["confirms"], taken
        assert len(_top_folders(db)) == 1 and _top_folders(db) != first
        assert _save(tab, _top_folders(db)[0], "w1")["error"] is None
    finally:
        tab.kill()


# ── The desktop and the phone ──


def test_a_desktop_told_nothing_sends_no_root_of_its_own(liar, server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_entry(laptop.create_node("Servers"), "db01", [{"key": "password", "value": "s3cret"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    before = _top_folders(db)
    second = _vault(tmp_path / "second", "admin")
    lied = _says_nothing(liar)
    cli._server_connect_flow(url, second, PASSWORD)
    client = _client(second, url)
    with pytest.raises(RuntimeError, match="holds data but sent none of it"):
        client.push()
    assert lied and _top_folders(db) == before
    liar.lie = None
    client.push()
    client.pull()
    assert _top_folders(db) == before
    assert second.find_entry_by_path("Servers/db01")
    _says_nothing(liar)
    with pytest.raises(RuntimeError, match="holds data but sent none of it"):
        client.full_resync(confirmed=True)
    assert second.find_entry_by_path("Servers/db01")


def test_a_phone_told_nothing_keeps_what_it_has_and_sends_no_root(liar, server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    alice, _password, phone = _register("phone", url, db, tmp_path, t["laptop"], monkeypatch)
    try:
        _sync(phone)
        _grant(t, url, alice, t["fin"], "write")
        assert "x" in _names(_sync(phone))
        before = _top_folders(db)
        lied = _says_nothing(liar)
        told = phone.do("full_resync")
        assert "x" in _names(told["view"]), told
        assert "holds data but sent none of it" in str(told["error"]), told
        phone.do("sync")
        assert lied and _top_folders(db) == before
        liar.lie = None
        assert "x" in _names(_sync(phone))
        assert _top_folders(db) == before
    finally:
        phone.close()
