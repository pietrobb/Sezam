"""The page changes the password: on the server, or it did not happen.

docs/ROOT_CAUSE_PLAN.md step 3.1, SPEC sections 2 and 3; the page's half of
tests/test_key_change_cut_everywhere.py. The change is cut at every step: a
request that does not arrive, a reply that does not, a refusal, the browser
killed before each of its writes. Afterwards exactly one password signs in,
in this browser, in another one and on the desktop, and everything opens.
"""

from __future__ import annotations

import json
import os

import pytest

from sezam import cli
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.crypto.kdf import Argon2Params, derive_kek_and_proof
from sezam.models import new_ulid, ulid_to_bytes
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_review_web import _run, pytestmark  # noqa: F401
from tests.web_tab import WebTab

NEW = "Changed-On-The-Page-2026!"
SECRETS = {"db01": "s3cret", "bank": "pin"}
CHANGE = {"method": "POST", "path": "/api/sync"}
ASKED = {"method": "GET", "path": "/api/meta"}  # which salt the server has
DEAD = {"dead": True}  # nothing answers for the rest of the step


class Account:
    """The admin's account, its desktop, and the browser the page runs in."""

    def __init__(self, url, db, tmp_path):
        self.url, self.db, self.tmp_path = url, db, tmp_path
        self.desktop = _vault(tmp_path / "desktop", "admin")
        folder = self.desktop.create_node("Servers")
        self.desktop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
        mine = self.desktop.create_personal_folder("Mine")
        self.desktop.create_entry(mine, "bank", [{"key": "password", "value": "pin", "sensitive": True}])
        cli._server_connect_flow(url, self.desktop, PASSWORD)
        self.user_id = self.desktop.db.get_meta("user_id")
        self.idb = None
        self.tabs = []

    def tab(self, password=PASSWORD, *, fresh=False) -> WebTab:
        tab = WebTab(self.url, self.tmp_path / f"tab{len(self.tabs)}.log", idb=None if fresh else self.idb)
        self.tabs.append(tab)
        if password is not None:
            login = tab.do("login", username="admin", password=password)
            assert login["error"] is None, login
        return tab

    def row(self) -> dict:
        return next(u for u in self.db._storage["users"] if u["id"] == self.user_id)

    def server_takes(self, password: str) -> bool:
        """Whether the login record on the server is this password's."""
        row = self.row()
        kek, proof = derive_kek_and_proof(
            password, bytes(row["argon2_salt"]), Argon2Params.from_dict(json.loads(row["argon2_params"])))
        from server.app.auth import compute_auth_proof_hash

        kek[:] = bytes(len(kek))
        return compute_auth_proof_hash(bytes(row["verify_salt"]), bytes(proof)) == row["auth_proof_hash"]

    def epoch(self) -> int:
        return next(s for s in self.db._storage["sync_state"] if s["user_id"] == self.user_id)["key_epoch"]

    def only(self, password: str, other: str, **login) -> None:
        """`password` signs in and opens everything, `other` does not: in this browser and in a new one."""
        assert self.server_takes(password) and not self.server_takes(other)
        for fresh in (False, True):
            tab = self.tab(None, fresh=fresh)
            wrong = tab.do("login", username="admin", password=other)
            assert wrong["error"] and not wrong["view"]["unlocked"], wrong
            right = tab.do("login", username="admin", password=password, **login)
            assert right["error"] is None, right
            assert opened(right) == SECRETS, right["view"]
            if fresh:
                tab.kill()
            else:
                self.idb = tab.close()
                assert not [r for r in self.idb["keys"] if r["id"].startswith("pending_kek_rotation:")]


def opened(result: dict) -> dict:
    entries = result["view"]["entries"]
    assert not any(e["undecryptable"] for e in entries), entries
    return {e["name"]: e["password"] for e in entries}


@pytest.fixture
def account(server, tmp_path):  # noqa: F811
    account = Account(*server, tmp_path)
    yield account
    for tab in account.tabs:
        tab.kill()
    if account.desktop.is_unlocked:
        account.desktop.lock()


def test_a_changed_password_opens_every_program(account):
    """Changed in the page's settings: the same session goes on, and the new
    password opens the desktop, a new desktop and a new browser; the old none."""
    tab = account.tab()
    result = tab.do("change_password", password=PASSWORD, new_password=NEW)
    assert result["error"] is None and "key_change.done" in result["alerts"], result
    assert account.epoch() == 1 and opened(result) == SECRETS
    saved = tab.do("save_object", mode="entry", name="after", parent="ROOT",
                   fields=[{"key": "password", "value": "page"}])
    assert saved["error"] is None and saved["view"]["dirty"] == [], saved
    account.idb = tab.close()
    SECRETS_AFTER = {**SECRETS, "after": "page"}

    client = _client(account.desktop, account.url)
    with pytest.raises(RuntimeError, match="Wrong current account password"):
        client.adopt_rotated_key_material(account.desktop, PASSWORD)
    client.adopt_rotated_key_material(account.desktop, NEW)
    client.pull()
    assert _entry_value(account.desktop, "Servers", "db01", "password") == "s3cret"
    fresh = _vault(account.tmp_path / "fresh", "admin")
    cli._server_connect_flow(account.url, fresh, NEW)
    assert _entry_value(fresh, "Servers", "db01", "password") == "s3cret"
    fresh.lock()
    for new_browser in (False, True):
        assert opened(account.tab(NEW, fresh=new_browser).do("refresh")) == SECRETS_AFTER
    old = account.tab(None, fresh=True).do("login", username="admin", password=PASSWORD)
    assert old["error"] == "error.wrong_password", old


@pytest.mark.parametrize("cut", ["before", "status"])
def test_offline_or_refused_changes_nothing(account, cut):
    tab = account.tab()
    fail = {**CHANGE, "mode": cut, "status": 403, "detail": "no", "always": True}
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail=fail)
    # Nobody can tell a request that did not arrive from one whose reply did not.
    assert result["error"] == ("key_change.not_confirmed" if cut == "before"
                               else 'key_change.not_done {"reason":"no"}'), result
    assert account.epoch() == 0 and result["view"]["unlocked"]
    again = tab.do("refresh")
    assert again["error"] is None and opened(again) == SECRETS, again
    account.idb = tab.close()
    account.only(PASSWORD, NEW)


def test_offline_before_the_change_says_so(account):
    tab = account.tab()
    down = {"method": "GET", "path": "/api/sync", "mode": "before", "always": True}
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail=down)
    assert result["error"] == "key_change.offline", result
    assert not [c for c in result["calls"] if c["method"] == "POST" and c["path"] == "/api/sync"]


def test_a_lost_reply_is_found_out_by_the_salt(account):
    """The server took it, its reply did not come: the page asks for the
    account's salt, and goes on under the new password without another word."""
    tab = account.tab()
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail={**CHANGE, "mode": "after"})
    assert result["error"] is None and result["view"]["unlocked"], result
    assert account.epoch() == 1
    saved = tab.do("save_object", mode="entry", name="after", parent="ROOT",
                   fields=[{"key": "password", "value": "page"}])  # its token is signed for again
    assert saved["error"] is None and saved["view"]["dirty"] == [], saved
    account.idb = tab.close()
    for new_browser in (False, True):
        assert opened(account.tab(NEW, fresh=new_browser).do("refresh")) == {**SECRETS, "after": "page"}


def test_a_request_the_network_lost_goes_again(account):
    tab = account.tab()
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail={**CHANGE, "mode": "before"})
    assert result["error"] is None and account.epoch() == 1, result
    account.idb = tab.close()
    account.only(NEW, PASSWORD)


def test_no_answer_at_all_is_said_and_the_next_sync_asks(account):
    """The server took it, and nothing answers any more: the page says that it
    does not know, keeps nothing, and the next sync asks for the new password."""
    tab = account.tab()
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail={
        "method": "POST", "path": "/api/sync", "mode": "after", "then": DEAD})
    assert result["error"] == "key_change.not_confirmed" and result["view"]["unlocked"], result
    assert account.epoch() == 1
    later = tab.do("refresh")
    assert later["error"] and not later["view"]["unlocked"], later
    assert later["view"]["loginError"] in ("error.key_epoch_changed", "error.session_ended"), later
    account.idb = tab.close()
    account.only(NEW, PASSWORD, confirm=True, old_password=PASSWORD)


def test_a_refusal_after_an_unanswered_try_is_no_answer(account):
    """The first try landed and nobody said so; what a later one is refused
    for does not mean that nothing was changed. The page asks once more."""
    tab = account.tab()
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail={
        **CHANGE, "mode": "after", "then": {**ASKED, "mode": "before", "then": {
            **CHANGE, "mode": "status", "status": 409, "detail": "no", "then": {**ASKED, "mode": "before"}}}})
    assert result["error"] is None and account.epoch() == 1, result
    account.idb = tab.close()
    account.only(NEW, PASSWORD)


@pytest.mark.parametrize("refusal", [
    {"status": 401, "detail": "Token expired"},
    {"status": 409, "code": "key_change_misses_deks", "detail": "a key was made elsewhere"},
    {"status": 409, "code": "team_log_head_moved", "detail": "the log moved"},
], ids=["token", "new key", "log"])
def test_what_moved_on_meanwhile_is_taken_into_the_change(account, refusal):
    """Refused for something newer than the pull it was built on: a new pull
    (or a new token) and it goes again. For good, it is told and nothing changed."""
    tab = account.tab()
    fail = {**CHANGE, "mode": "status", **refusal}
    if refusal["status"] == 409:
        never = tab.do("change_password", password=PASSWORD, new_password=NEW, fail={**fail, "always": True})
        assert never["error"].startswith("key_change.not_done") and refusal["detail"] in never["error"], never
        assert account.epoch() == 0
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, fail=fail)
    assert result["error"] is None and result["failure"]["fired"] and account.epoch() == 1, result
    account.idb = tab.close()
    account.only(NEW, PASSWORD)


@pytest.mark.parametrize("cut", ["before the server had it", "before its answer", "nothing can be stored"])
def test_the_session_ends_during_the_change(account, cut):
    """The vault is locked while the request is made, or while the server
    works on it; or the disk is full. The page never goes on half changed."""
    tab = account.tab()
    step = {
        "before the server had it": {"fail": {"method": "POST", "path": "/api/auth/challenge", "mode": "patch",
                                              "patch": {}, "lock": True}},
        "before its answer": {"fail": {**CHANGE, "mode": "patch", "patch": {}, "lock": True}},
        "nothing can be stored": {"store_full": True},
    }[cut]
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, **step)
    assert result["error"] and not result["view"]["unlocked"], result
    taken = cut != "before the server had it"
    assert account.epoch() == int(taken)
    if taken:
        assert result["error"] == "key_change.sign_in_again", result
    account.idb = tab.close()
    account.only(*((NEW, PASSWORD) if taken else (PASSWORD, NEW)), confirm=True, old_password=PASSWORD)


def test_a_change_never_touches_the_next_session_of_the_page():
    """Locked and signed in again (as somebody else, say) before the answer
    came: what this session holds is not sealed under the change's KEK."""
    out = _run(["takeOverWebPassword"], """(async () => {
      t = key => key;
      const written = [];
      idbKeysRequest = async mode => { written.push(mode); return null; };
      webDirtyStateRecordId = () => 'dirty_state:OTHER';
      withWebDirtyStateLock = async (_id, run) => run();
      webRecordsSealedAgain = async () => ({ put: [{ id: 'x' }], from: [] });
      endSessionWithMessage = () => { written.push('ended'); };
      state.sessionSerial = 2; state.userId = 'OTHER'; state.kek = new Uint8Array(32).fill(5); state.syncObjects = {};
      let error = null;
      try {
        await takeOverWebPassword({ kek: new Uint8Array(32).fill(9), kdf: {}, bundle: 'ab', epoch: 4, objects: [] }, 1, sodium);
      } catch (err) { error = [err.message, err.passwordChanged]; }
      return { error, written, kek: state.kek[0] };
    })()""")
    assert out == {"error": ["key_change.sign_in_again", True], "written": [], "kek": 5}


def test_the_browser_killed_before_every_write(account):
    """The browser dies before write 0, 1, 2 ... of the change: at each of them
    one password opens the account, the one the server has."""
    current, landed, cuts = PASSWORD, set(), 0
    while True:
        new = f"Cut-Number-{cuts:02d}-2026!"
        tab = account.tab(current)
        result = tab.do("change_password", password=current, new_password=new, die_at=cuts)
        if not result.get("died"):
            break
        account.idb = result["idb"]
        taken = account.server_takes(new)
        landed.add(taken)
        account.only(*((new, current) if taken else (current, new)), confirm=True, old_password=current)
        current, cuts = (new if taken else current), cuts + 1
    assert result["error"] is None and landed == {False, True} and cuts >= 3, (result["error"], landed, cuts)
    account.idb = tab.close()
    account.only(new, current)


def test_wrong_same_or_weak_password_sends_nothing(account):
    tab = account.tab()
    for current, chosen, why in [
        ("not-this-one", NEW, "team.publish_wrong_password"), (PASSWORD, PASSWORD, "team.publish_same_password"),
        (PASSWORD, "short", "error.password_policy"),
    ]:
        result = tab.do("change_password", password=current, new_password=chosen)
        assert result["error"] == why, result
    result = tab.do("change_password", password=PASSWORD, new_password=NEW, confirm_password="Another-One-2026!")
    assert result["error"] == "error.password_mismatch", result
    assert account.epoch() == 0


def test_another_device_was_first(account):
    """The desktop changed the password while the page's dialog was open: the
    page asks for that password, and its own change did not happen."""
    tab = account.tab()
    change_keys(account.desktop, PASSWORD, "desktop-was-first-pw")
    result = tab.do("change_password", password=PASSWORD, new_password=NEW)
    assert not result["view"]["unlocked"] and result["view"]["loginError"] in (
        "error.key_epoch_changed", "error.session_ended"), result
    account.idb = tab.close()
    account.only("desktop-was-first-pw", NEW, confirm=True, old_password=PASSWORD)


@pytest.mark.parametrize("next_session", [False, True])
def test_what_this_browser_could_not_send_does_not_stop_the_change(account, next_session):
    """A folder made offline with an entry in it, and an edit another device
    overtook (a conflict): all three stay here and open under the new password."""
    tab = account.tab()
    entry = next(e["id"] for e in tab.do("refresh")["view"]["entries"] if e["name"] == "db01")
    down = {**CHANGE, "mode": "before", "always": True}
    tab.do("save_object", mode="entry", id=entry, name="db01", fail=down, fields=[{"key": "password", "value": "mine"}])
    client = _client(account.desktop, account.url)
    account.desktop.update_entry(entry, "db01", [{"key": "password", "value": "theirs", "sensitive": True}])
    assert client.push()["conflicts"] == []
    assert tab.do("retry")["view"]["dirty"] == [entry]
    tab.do("save_object", mode="folder", name="Offline", parent="ROOT", fail=down)
    folder = next(n["id"] for n in tab.do("refresh")["view"]["nodes"] if n["name"] == "Offline")
    tab.do("save_object", mode="entry", name="inside", parent=folder, fail=down,
           fields=[{"key": "password", "value": "written offline"}])
    # And nothing answers after the change, so no pull puts the queue right.
    result = tab.do("change_password", password=PASSWORD, new_password=NEW,
                    fail={**CHANGE, "mode": "patch", "patch": {}, "then": DEAD})
    assert result["error"] is None and account.epoch() == 1, result
    assert len(result["view"]["dirty"]) == 4 and account.server_takes(NEW), result["view"]
    if next_session:
        account.idb = tab.close()
        tab = account.tab(NEW)
    held = tab.do("view")["view"]
    assert len(held["dirty"]) == 4 and held["set_aside"] == [], held
    # What it saves to a file now opens with the new password alone, the new folder's key too.
    (file,) = tab.do("export_unsent")["downloads"]
    elsewhere = account.tab(NEW, fresh=True).do("import_unsent", text=file, fail=down)
    assert elsewhere["error"] is None and set(elsewhere["view"]["dirty"]) == set(held["dirty"]), elsewhere
    tab.do("retry")
    assert tab.do("view")["view"]["dirty"] == [entry]  # the conflict is the person's to decide
    assert opened(account.tab(NEW, fresh=True).do("view")) == {
        **SECRETS, "db01": "theirs", "inside": "written offline"}


@pytest.mark.parametrize("new_browser", [False, True])
def test_the_page_opens_what_the_person_sealed_to_himself(server, tmp_path, new_browser):  # noqa: F811
    """New keys made on the desktop: the envelopes of the team's folders are
    sealed by the person, not by an admin, and the page reads and writes them."""
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id, member = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, member_id, ops, "write")
    idb = None
    if not new_browser:
        tab = WebTab(url, tmp_path / "before.log")
        assert tab.do("login", username="member", password=PASSWORD)["error"] is None
        idb = tab.close()
    client = _client(member, url)
    client.pull()
    client.change_password(member, PASSWORD, NEW, rotate_identity=True)
    tab = WebTab(url, tmp_path / "after.log", idb=idb)
    try:
        login = tab.do("login", username="member", password=NEW, confirm=True, old_password=PASSWORD)
        assert login["error"] is None and opened(login) == {"vpn": "ops-pw"}, login
        saved = tab.do("save_object", mode="entry", name="note", parent=ops,
                       fields=[{"key": "password", "value": "mine"}])
        assert saved["error"] is None and saved["view"]["dirty"] == [], saved
    finally:
        tab.kill()
        for vault in (admin, member):
            vault.lock()


def test_a_key_that_does_not_open_does_not_stop_the_change(account):
    """SPEC G4: an own key sealed under a KEK nobody here has stays as it is
    and is told; everything else opens under the new password."""
    dek_id = new_ulid()
    client = _client(account.desktop, account.url)
    client._request("POST", "/api/sync", {"key_epoch": 0, "objects": [client._make_sync_object(
        dek_id, "dek", encrypt_dek_wrap(
            dek_to_wrap=os.urandom(32), wrapping_key=os.urandom(32), wrapping_key_id=ulid_to_bytes(new_ulid()),
            dek_archive_id=ulid_to_bytes(dek_id), version=1))]}, auth=True)
    result = account.tab().do("change_password", password=PASSWORD, new_password=NEW)
    assert result["error"] is None and account.server_takes(NEW), result
    assert any(a.startswith("key_change.unopened") and '"count":1' in a for a in result["alerts"]), result
    held = next(o for o in account.db._storage["vault_objects"] if o["id"] == dek_id)
    assert held["version"] == 1
    assert opened(account.tab(NEW, fresh=True).do("refresh")) == SECRETS
