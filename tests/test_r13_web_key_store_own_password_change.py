"""D2 on the page's own password changes (review 1 of WP8, B2): the old password opens no kept key.

The page changes the account's KEK itself with a new password: in the
settings, with the publication of the team anchor and in an org recovery. The
first version of the web key store (plan WP8, R1) sealed nothing again there:
every key the browser kept stayed under the old KEK, so the old password (the
one an org recovery assumes may have leaked) opened them until a later sign-in
dropped them, and a kept key the server no longer served was then lost.

Step 3.1: the kept keys are sealed again in the one IndexedDB transaction that
takes the new password over, once the server has it. A change the server never
took moves none of them; one it took without this browser hearing of it is
taken over at the next sign-in, which asks for the old password. There is no
journal in between.

Driven through the page (tests/web_tab.py) against the real server; the key
store is read from the browser profile's IndexedDB only.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.crypto.keys import compute_fingerprint
from sezam.vault.revocation import grant_member
from tests.key_changes import change_keys
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_web_key_store import _entry_key, _kept
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops
from tests.web_tab import WebTab

NEW = "Web-Own-Change-2026!"
DEAD = {"dead": True}  # nothing answers for the rest of the step
ELSEWHERE = "Desktop-Third-2026!"


def _keks(idb: dict) -> set[str]:
    return set().union(*_kept(idb).values()) if _kept(idb) else set()


def test_an_org_recovery_seals_the_kept_keys_under_the_new_password(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Mine")
    laptop.create_entry(folder, "e1", [{"key": "password", "value": "e1-secret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    laptop.lock()
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        setup = tab.do("org_recovery_setup", threshold=2, total_shares=3, password=PASSWORD)
        assert setup["error"] is None, setup
    finally:
        idb = tab.close()
    old = _keks(idb)
    assert len(old) == 1, old
    key = _entry_key(db)
    # The server loses the entry's key: only this browser has it.
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] != key]
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        # The reload takes the server's state (confirmed); the entry opens from the kept key.
        reload = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        assert [(e["name"], e["password"]) for e in reload["view"]["entries"]] == [("e1", "e1-secret")], reload
    finally:
        idb = tab.close()

    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        recovered = tab.do("org_recovery", shares=setup["shares"][:2], total_shares=3, password=NEW, confirm=True)
        assert recovered["error"] is None, recovered
    finally:
        idb = tab.close()
    kept = _kept(idb)
    assert kept.get(key), "the key the server lost is no longer kept"
    assert not old & _keks(idb), f"D2: kept keys under the old KEK after the recovery: {kept}"
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])

    tab = WebTab(url, tmp_path / "d.log", idb)
    try:
        login = tab.do("login", username="admin", password=NEW, confirm=True)
        assert login["error"] is None and login["alerts"] == [], login
        assert [(e["name"], e["undecryptable"], e["password"]) for e in login["view"]["entries"]] == [
            ("e1", False, "e1-secret")], login["view"]["entries"]
    finally:
        tab.kill()


@pytest.mark.parametrize("case", ["direct", "response-lost"])
def test_an_anchor_publication_with_a_new_password_seals_the_kept_keys_under_it(case, team, server, tmp_path):  # noqa: F811
    """A member's page publishes the anchor with a new password; a lost reply
    is found out in the same step (the server serves the change's salt)."""
    url, _db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    folder = _ops(admin)
    admin.create_entry(folder, "shared", [{"key": "password", "value": "shared-secret"}])
    grant_member(admin, client, bob.db.get_meta("user_id"), folder, "read")
    assert client.push()["conflicts"] == []
    fingerprint = compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk)
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        # The founder confirmed (the pin only): the shared folder's key opens and is kept.
        pinned = tab.do("founder", open=True, fingerprint=fingerprint)
        assert pinned["error"] is None, pinned
        assert any(e["password"] == "shared-secret" for e in pinned["view"]["entries"]), pinned["view"]
    finally:
        idb = tab.close()
    old = _keks(idb)
    assert len(old) == 1, old
    fail = {"method": "POST", "path": "/api/sync", "mode": "after"} if case == "response-lost" else None
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD,
                           new_password=NEW, fail=fail)
        assert published["error"] is None, published
        assert any(e["password"] == "shared-secret" for e in published["view"]["entries"]), published
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    kept = _kept(idb)
    assert kept and len(_keks(idb)) == 1, kept
    assert not old & _keks(idb), f"D2: kept keys under the old KEK after the change: {kept}"


def _bob_keeps_the_shared_key(team, url, tmp_path):
    """Bob's page pins the founder and keeps the shared folder's key. Returns
    (profile, the KEK ids it is under, the founder's fingerprint, the key's id)."""
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    folder = _ops(admin)
    admin.create_entry(folder, "shared", [{"key": "password", "value": "shared-secret"}])
    grant_member(admin, client, bob.db.get_meta("user_id"), folder, "read")
    assert client.push()["conflicts"] == []
    fingerprint = compute_fingerprint(admin.keypair.signing_pk, admin.keypair.encryption_pk)
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        assert tab.do("founder", open=True, fingerprint=fingerprint)["error"] is None
    finally:
        idb = tab.close()
    old = _keks(idb)
    assert len(old) == 1, old
    (key,) = [k for k, keks in _kept(idb).items() if keks == old and k == admin.db.fetchone(
        "SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]]
    return idb, old, fingerprint, key


def _shared(view) -> list:
    return [(e["name"], e["undecryptable"], e["password"]) for e in view["entries"]]


def _lose_key(db, key: str) -> None:
    """The server loses the key's object and every envelope or archive naming
    it (in its payload, or as its parent: a member's envelope names the key
    only there; review B3-1 of WP8, note 1)."""
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"]
                                   if o["object_type"] in ("entry", "node")
                                   or (o["id"] != key and o.get("parent_ref") != key
                                       and key not in str(o.get("payload", "")))]
    assert not any(o["object_type"] not in ("entry", "node") and o.get("parent_ref") == key
                   for o in db._storage["vault_objects"])


@pytest.mark.parametrize("cut", ["conflict", "stale_key_epoch", "never arrived"])
def test_a_change_that_did_not_happen_moves_no_kept_key(cut, team, server, tmp_path):  # noqa: F811
    """The server refuses the publication's new password (a 409, or a stale key
    epoch: another device changed the password first), or never sees it: the
    account KEK is still the old one and so is every kept key's. The session
    goes on under it, and what its next pull keeps (a folder shared since)
    opens at the next sign-in although the server lost both keys (x1)."""
    url, db = server
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    before = sorted(row["id"] for row in idb["keys"] if row["id"].startswith("key_store:"))
    _, admin, client, bob, _ = team
    fail = {"method": "POST", "path": "/api/sync", "always": True, **(
        {"mode": "before"} if cut == "never arrived" else {"mode": "status", "status": 409, "detail": (
            "Stale key epoch; another device changed the key material first."
            if cut == "stale_key_epoch" else "Atomic batch conflict")})}
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail=fail)
        assert (published["error"] or "").startswith("team.saved_publish_failed"), published
        assert published["view"]["unlocked"], published
        folder2 = admin.create_node("Ops2")
        admin.create_entry(folder2, "s2", [{"key": "password", "value": "s2-secret"}])
        grant_member(admin, client, bob.db.get_meta("user_id"), folder2, "read")
        assert client.push()["conflicts"] == []
        assert ("s2", False, "s2-secret") in _shared(tab.do("refresh")["view"])
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    after = sorted(row["id"] for row in idb["keys"] if row["id"].startswith("key_store:"))
    assert set(before) < set(after) and _keks(idb) == old, f"the change moved kept keys: {before} -> {after}"
    _lose_key(db, key)
    for made_since in set(_kept(idb)) - {row.split(":", 3)[3].split("#")[0] for row in before}:
        _lose_key(db, made_since)
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=PASSWORD, confirm=True)
        assert login["error"] is None and login["alerts"] == [], login
        assert {("shared", False, "shared-secret"), ("s2", False, "s2-secret")} <= set(_shared(login["view"])), \
            _shared(login["view"])
    finally:
        tab.kill()


def test_a_change_nobody_heard_of_seals_the_kept_keys_at_the_next_sign_in(team, server, tmp_path):  # noqa: F811
    """The server took the publication's new password and nothing answered any
    more: this browser does not know. The sign-in with the new password asks
    for the old one, which opens the kept keys, and seals them under the new."""
    url, db = server
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "after", "then": DEAD})
        assert "key_change.not_confirmed" in (published["error"] or ""), published
    finally:
        idb = tab.close()
    assert _keks(idb) == old
    _lose_key(db, key)
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=NEW, confirm=True, old_password=PASSWORD)
        assert login["error"] is None and login["alerts"] == [], login
        assert ("shared", False, "shared-secret") in _shared(login["view"]), _shared(login["view"])
    finally:
        idb = tab.close()
    kept = _kept(idb)
    assert kept.get(key) and not old & _keks(idb), f"D2: a key under the old KEK after the change: {kept}"


def test_a_change_the_server_never_saw_hides_nothing_after_a_change_elsewhere(team, server, tmp_path):  # noqa: F811
    """Review B3-1 of WP8 (B1, x1 and D2): the publication's request never
    reached the server; then the password is changed on bob's desktop and the
    server loses the shared folder's key. The sign-in with that password asks
    for the old one, which seals the kept key again, and the entry opens."""
    url, db = server
    _, admin, client, bob, _ = team
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "before", "always": True})
        assert (published["error"] or "").startswith("team.saved_publish_failed"), published
    finally:
        idb = tab.close()
    assert _keks(idb) == old, "something is kept under a password the server never took"
    _confirm_founder(admin, bob)
    change_keys(bob, PASSWORD, ELSEWHERE)
    bob.unlock(ELSEWHERE)
    _client(bob, url).push()
    _lose_key(db, key)
    for name in ("c", "d"):
        tab = WebTab(url, tmp_path / f"{name}.log", idb)
        try:
            login = tab.do("login", username="bob", password=ELSEWHERE, confirm=True, old_password=PASSWORD)
            assert login["error"] is None and login["alerts"] == [], login
            assert ("shared", False, "shared-secret") in _shared(login["view"]), \
                f"x1: the kept key is not used: {_shared(login['view'])}"
        finally:
            idb = tab.close()
        kept = _kept(idb)
        assert key in kept and len(_keks(idb)) == 1 and not old & _keks(idb), f"D2: a kept key under the old KEK: {kept}"
