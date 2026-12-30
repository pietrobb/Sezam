"""R13 d13-tle1 (product part): a /api/sync POST refused for a stale key epoch ends the session, named.

The page sends its session's key_epoch with every write. When another
device changed the account's key material while this session's token stayed
valid (a server reseeded or restored under it), the server answers 409
stale_key_epoch. The pull maps a newer epoch to error.key_epoch_changed
(the session ends; sign in again). The push did not: the save showed the
server's raw "Stale key epoch; pull and recover ..." and every Retry sent the
same request into the same 409, for ever. Now the save, Retry and the
re-key batch of a member removal end the session the same way, the queue
(or the re-key journal) stays in IndexedDB, and the next sign-in sends it.
Mutants KE1 (the push), KE2 (the re-key batch).

Driven through the page (tests/web_tab.py) against the real server; the
server's 409 is the reply the page would get, injected (a reseed no longer
revives a revoked token, reseed-authority; a backup restore still can).
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _entry_value, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab

# Every POST of the step: the server keeps refusing the session's epoch.
STALE = {"method": "POST", "path": "/api/sync", "mode": "status", "status": 409, "code": "stale_key_epoch",
         "detail": "Stale key epoch; pull and recover current key material before push.", "always": True}


def _ended(result: dict) -> bool:
    return not (result["view"]["token"] and result["view"]["unlocked"])


def _laptop(url, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Mine")
    laptop.create_entry(folder, "e1", [{"key": "password", "value": "e1-secret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    return laptop, folder


def test_a_save_refused_for_a_stale_key_epoch_ends_the_session_and_lands_after_the_sign_in(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, folder = _laptop(url, tmp_path)
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", name="w1", parent=folder,
                       fields=[{"key": "password", "value": "w1-secret"}], fail=STALE)
        assert saved["error"] == "error.key_epoch_changed", saved["error"]
        assert _ended(saved), "the session goes on with a key epoch the server refused"
    finally:
        idb = tab.close()
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        login = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        assert login["error"] is None and len(login["view"]["dirty"]) == 1, login["view"]["dirty"]
        retried = tab.do("retry")
        assert retried["error"] is None and not retried["view"]["dirty"], retried
    finally:
        tab.kill()
    _client(laptop, url).pull()
    assert _entry_value(laptop, "Mine", "w1", "password") == "w1-secret"
    laptop.lock()


def test_a_retry_refused_for_a_stale_key_epoch_ends_the_session_instead_of_repeating(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, folder = _laptop(url, tmp_path)
    laptop.lock()
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        tab.do("save_object", mode="entry", name="w1", parent=folder,
               fields=[{"key": "password", "value": "w1-secret"}],
               fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        retried = tab.do("retry", fail=STALE)
        assert retried["error"] == "error.key_epoch_changed", retried["error"]
        assert _ended(retried), "Retry left the session on a key epoch the server refused"
    finally:
        idb = tab.close()
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="admin", password=PASSWORD, confirm=True)["error"] is None
        retried = tab.do("retry")
        assert retried["error"] is None and not retried["view"]["dirty"], retried
    finally:
        tab.kill()


def test_a_member_removal_refused_for_a_stale_key_epoch_ends_the_session_and_its_rekey_lands_later(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "pw"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tab.do("revoke", user_id=member, fail=STALE)
        assert any(c.get("status") == "injected status" for c in revoked["calls"]), revoked["calls"]
        assert "error.key_epoch_changed" in (revoked["error"] or ""), revoked["error"]
        assert "Stale key epoch" not in (revoked["error"] or ""), revoked["error"]
        assert _ended(revoked), "the session goes on with a key epoch the server refused"
    finally:
        idb = tab.close()
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        login = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        assert login["error"] is None, login
        # The journal waits in IndexedDB; the admin's Revoke (its retry) sends it.
        again = tab.do("revoke", user_id=member)
        assert again["error"] is None, again
    finally:
        tab.kill()
    desk.pull()
    assert laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0] != old_dek, \
        "the removal's re-key never landed"
    laptop.lock()
