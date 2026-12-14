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
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_web_key_store import _entry_key, _kept
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops
from tests.web_tab import WebTab

NEW = "Web-Own-Change-2026!"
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


def test_a_key_kept_after_the_journal_was_written_survives_its_resume(team, server, tmp_path):  # noqa: F811
    """Review 2 of WP8 (B1, x1): the anchor publication's POST never reaches
    the server, so the session goes on under the old KEK and a key its pull
    keeps then (a newly shared folder) is under the old KEK only. The next
    sign-in with the new password finishes the change (resumeKekRotation); its
    clear takes only the records the journal sealed again, so the interim key
    is still there for the old-password question, which seals it under the new
    KEK. The server has lost that key meanwhile: the entry still opens. On the
    parent the clear dropped every record under the old KEK (mutant WB14)."""
    url, db = server
    _, admin, client, bob, _ = team
    _found_with_bob(client, bob)
    folder = _ops(admin)
    admin.create_entry(folder, "shared", [{"key": "password", "value": "shared-secret"}])
    bob_id = bob.db.get_meta("user_id")
    grant_member(admin, client, bob_id, folder, "read")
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
    before = set(_kept(idb))
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        assert (published["error"] or "").startswith("team.saved_publish_failed"), published
        envelopes = {o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "envelope"}
        folder2 = admin.create_node("Ops2")
        admin.create_entry(folder2, "s2", [{"key": "password", "value": "s2-secret"}])
        grant_member(admin, client, bob_id, folder2, "read")
        assert client.push()["conflicts"] == []
        view = tab.do("refresh")["view"]
        assert ("s2", "s2-secret") in [(e["name"], e["password"]) for e in view["entries"]], view["entries"]
    finally:
        idb = tab.close()
    assert any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"]), "no journal pending"
    kept = _kept(idb)
    (k2,) = set(kept) - before
    assert kept[k2] == old, f"the interim key is not under the old KEK only: {kept}"
    # The server loses every object that lets bob open K2 but the entry.
    lost = {o["id"] for o in db._storage["vault_objects"]
            if o["object_type"] not in ("entry", "node") and (o["id"] == k2 or k2 in str(o.get("payload", "")))}
    lost |= {o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "envelope"
             and o["id"] not in envelopes and o.get("target_user_id") == bob_id}
    assert lost
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] not in lost]
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=NEW, confirm=True, old_password=PASSWORD)
        assert login["error"] is None and login["alerts"] == [], login
        entries = [(e["name"], e["undecryptable"], e["password"]) for e in login["view"]["entries"]]
        assert ("s2", False, "s2-secret") in entries, f"x1: the interim key is gone: {entries}"
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    kept = _kept(idb)
    assert kept.get(k2) and not old & _keks(idb), f"D2: a key under the old KEK after the question: {kept}"


# Review 2 of WP8 (B2): the journal's other branches, each with a mutant.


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


@pytest.mark.parametrize("refusal", ["conflict", "stale_key_epoch"])
def test_a_change_the_server_refused_keeps_the_kept_keys_under_the_old_password(refusal, team, server, tmp_path):  # noqa: F811
    """The server refuses the anchor publication's password change (a 409, or
    a stale key epoch: another device changed the password first): the
    account KEK is still the old one, so the records under it stay and the
    journal's copies under the new KEK (which never took effect) go with it.
    Mutants WB15 (409: the originals dropped instead, x1), WB16 (stale epoch:
    the same), WB17 (the copies kept)."""
    url, db = server
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    before = sorted(row["id"] for row in idb["keys"] if row["id"].startswith("key_store:"))
    detail = ("Stale key epoch; another device changed the key material first." if refusal == "stale_key_epoch"
              else "Atomic batch conflict")
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "status", "status": 409,
                                 "detail": detail})
        assert published["error"], published
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    after = sorted(row["id"] for row in idb["keys"] if row["id"].startswith("key_store:"))
    assert after == before, f"a refused change moved the kept keys: {before} -> {after}"
    _lose_key(db, key)
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=PASSWORD, confirm=True)
        assert login["error"] is None and login["alerts"] == [], login
        assert ("shared", False, "shared-secret") in _shared(login["view"]), _shared(login["view"])
    finally:
        tab.kill()


def test_a_sign_in_with_the_old_password_keeps_the_copies_of_a_change_still_in_flight(team, server, tmp_path):  # noqa: F811
    """The anchor publication's POST never reached the server; the user signs
    in again with the old password (the server's). The journal is pending: its
    copies under the new KEK are neither offered nor dropped (no password
    state of this browser derives that KEK yet). The next sign-in with the new
    password finishes the change, and the key the server lost meanwhile opens
    from the copy. Mutant WB18 (the copies counted as another KEK's: dropped
    at the old-password sign-in, then the resume dropped the originals, x1)."""
    url, db = server
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        assert (published["error"] or "").startswith("team.saved_publish_failed"), published
    finally:
        idb = tab.close()
    copies = _keks(idb) - old
    assert copies, "no copy under the new KEK with the journal"
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=PASSWORD, confirm=True)
        assert login["error"] is None and login["alerts"] == [], login
    finally:
        idb = tab.close()
    assert any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"]), "the journal is gone"
    assert copies <= _kept(idb).get(key, set()), f"the journal's copy was dropped: {_kept(idb)}"
    _lose_key(db, key)
    tab = WebTab(url, tmp_path / "d.log", idb)
    try:
        login = tab.do("login", username="bob", password=NEW, confirm=True)
        assert login["error"] is None and login["alerts"] == [], login
        assert ("shared", False, "shared-secret") in _shared(login["view"]), _shared(login["view"])
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"])
    assert not old & _keks(idb), f"D2: a key under the old KEK after the change: {_kept(idb)}"


def test_a_change_settled_after_its_resume_failed_drops_the_originals_without_asking(team, server, tmp_path):  # noqa: F811
    """The anchor publication's reply is lost (the server took the change);
    the next sign-in's resume fails too (its POST never arrives), so the
    sign-in settles the journal once it sees the server serves its key
    material (settleUnfinishedKekRotation). The originals the journal sealed
    again go with it, and nothing asks for the old password: they have their
    copy. Mutant WB19 (the settle kept them: the old password opened them,
    D2), WB24 (the originals the pending journal sealed again counted as
    another KEK's: the sign-in asked for the old password for nothing)."""
    url, db = server
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "after"})
        assert "reply lost" in (published["error"] or ""), published
    finally:
        idb = tab.close()
    tab = WebTab(url, tmp_path / "c.log", idb)
    try:
        login = tab.do("login", username="bob", password=NEW, confirm=True,
                       fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        assert login["error"] is None and login["alerts"] == [], login
        assert ("shared", False, "shared-secret") in _shared(login["view"]), _shared(login["view"])
        assert any(c.get("status") == "injected before" for c in login["calls"]), "the resume did not fail"
    finally:
        idb = tab.close()
    assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"]), "not settled"
    kept = _kept(idb)
    assert kept.get(key) and not old & _keks(idb), f"D2: a key under the old KEK after the settle: {kept}"


def test_a_change_the_server_never_saw_hides_nothing_after_a_change_elsewhere(team, server, tmp_path):  # noqa: F811
    """Review B3-1 of WP8 (B1, x1 and D2): the anchor publication's POST never
    reached the server, so its journal is pending; then the password is
    changed on bob's desktop (P0 -> P3) and the server loses the shared
    folder's key. The journal can never finish: its new password is not the
    account's (resumeKekRotation) and the server does not serve its key
    material (settleUnfinishedKekRotation). The sign-in with P3 drops that
    dead journal, so the records it sealed again count as another KEK's: it
    asks for the old password, which seals the kept key again under P3, and
    the entry whose key the server lost opens. On the parent the pending
    journal hid them for good: nothing was asked, the entry stayed encrypted
    at every sign-in and P0 still opened the kept key. Mutant WB27 (the dead
    journal kept, its copies under a password the server never took); WB26
    (the originals hidden under any KEK) is killed by
    tests/test_r13_web_key_store_rules.py, as this test cannot tell it once
    the dead journal is gone."""
    url, db = server
    _, admin, client, bob, _ = team
    idb, old, fingerprint, key = _bob_keeps_the_shared_key(team, url, tmp_path)
    tab = WebTab(url, tmp_path / "b.log", idb)
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        published = tab.do("founder", open=True, fingerprint=fingerprint, password=PASSWORD, new_password=NEW,
                           fail={"method": "POST", "path": "/api/sync", "mode": "before"})
        assert (published["error"] or "").startswith("team.saved_publish_failed"), published
    finally:
        idb = tab.close()
    assert any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"]), "no journal pending"
    copies = _keks(idb) - old
    assert copies, "no copy under the journal's KEK"
    _confirm_founder(admin, bob)
    proof = bob.change_password(PASSWORD, ELSEWHERE)
    proof[:] = b"\x00" * len(proof)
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
        assert not any(row["id"].startswith("pending_kek_rotation:") for row in idb["keys"]), "the dead journal stays"
        kept = _kept(idb)
        assert key in kept and len(_keks(idb)) == 1 and not (old | copies) & _keks(idb), \
            f"D2: a kept key under the old KEK or the dead journal's: {kept}"
