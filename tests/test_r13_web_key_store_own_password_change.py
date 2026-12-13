"""D2 on the page's own password changes (review 1 of WP8, B2): the old password opens no kept key.

The page changes the account's KEK itself in two places: an org recovery
with a new password (handleOrgRecovery) and the publication of the team
anchor with a new password (publishWebTeamAnchorLocked). The first version of
the web key store (plan WP8, R1) sealed nothing again there: every key the
browser kept stayed under the old KEK, so the old password (the one an org
recovery assumes may have leaked) opened them until a later sign-in dropped
them, and a kept key the server no longer served was then lost.

Now the kept keys are sealed again under the new KEK in the IndexedDB
transaction that saves the change's journal, and the records under the old
KEK go in the one that clears it once the server took the change (also when
a lost reply is finished by the next sign-in, resumeKekRotation). Mutants WB8
(recovery) and WB8b (anchor publication).

Driven through the page (tests/web_tab.py) against the real server; the key
store is read from the browser profile's IndexedDB only.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.crypto.keys import compute_fingerprint
from sezam.vault.revocation import grant_member
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_web_key_store import _entry_key, _kept
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops
from tests.web_tab import WebTab

NEW = "Web-Own-Change-2026!"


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
    """A member's page publishes the anchor with a new password; with a lost
    reply the next sign-in (the new password) finishes it (resumeKekRotation)."""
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
        if fail:
            assert "reply lost" in (published["error"] or ""), published
        else:
            assert published["error"] is None, published
        assert any(e["password"] == "shared-secret" for e in published["view"]["entries"]), published
    finally:
        idb = tab.close()
    if fail:
        # Sealed under the new KEK with the journal, before the server answered.
        assert _keks(idb) - old, f"no kept key sealed under the new password with the journal: {_kept(idb)}"
        tab = WebTab(url, tmp_path / "c.log", idb)
        try:
            login = tab.do("login", username="bob", password=NEW, confirm=True)
            assert login["error"] is None and login["alerts"] == [], login
            assert any(e["password"] == "shared-secret" for e in login["view"]["entries"]), login["view"]
        finally:
            idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    kept = _kept(idb)
    assert kept and len(_keks(idb)) == 1, kept
    assert not old & _keks(idb), f"D2: kept keys under the old KEK after the change: {kept}"
