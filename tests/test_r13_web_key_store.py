"""R1 on the web (plan WP8, review C10; R13 sadk2, r12-tl lineage): the page keeps the keys it opened.

The page rebuilt its folder keys from the server's copies at every sign-in
and full pull. A key the server no longer served (a reseed from a copy
without it, a pruned archive) was gone from the browser for good: what it
sealed showed as "encrypted entry", and a change set aside under it (a
password change elsewhere) was re-signed unchanged at its restore, so the
server refused it for ever ('sealed with an old key generation', sadk2).

Now every key a pull opens under the log's authority is kept in IndexedDB,
sealed under a key derived from the KEK with its provenance in the AAD, and
each use is the shared core's held_key_use decision against the log. A
restore of set-aside changes seals a change under a replaced key again under
the folder's current key (reseal_target). Review C10 / D2: after a password
change elsewhere, the kept keys are sealed again under the new KEK only when
the user gives the old password (the set-aside restore asks for it, and with
nothing set aside the sign-in asks once); declined, they are dropped, so the
old password opens nothing.

Driven through the page (tests/web_tab.py) against the real server; the key
store is read from the browser profile's IndexedDB only.
"""

from __future__ import annotations

import base64
import json

from sezam import cli
from sezam.vault import revocation
from tests import web_tab
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    NEW_PASSWORD,
    PASSWORD,
    _client,
    _entry_value,
    _vault,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _entry_dek, _member
from tests.web_tab import WebTab

OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}

# Restore the set-aside changes without the Retry that follows it in the
# banner (tests/web_tab.py restore_set_aside): what the restore queued, and
# under which key each item is sealed.
RESTORE_ONLY = """const tabActions = {
  async restore_only(step) {
    const _sodium = await page('ensureSodium')();
    await page('restoreAllSetAsideWebChanges')(step.password, _sodium);
    return 'QUEUED' + JSON.stringify(Object.values(page('state').outbox)
      .filter(o => o.object_type === 'entry').map(o => [o.id, page('payloadDekId')(o)]));
  },"""


def _kept(idb: dict) -> dict[str, set[str]]:
    """Key id -> the KEK ids the browser keeps it under (key_store:<user>:<kek id>:<key id>)."""
    out: dict[str, set[str]] = {}
    for row in idb.get("keys", []):
        if row["id"].startswith("key_store:"):
            _prefix, _user, kek_id, dek_id = row["id"].split(":", 3)
            out.setdefault(dek_id.split("#")[0], set()).add(kek_id)
    return out


def _entry_key(db) -> str:
    (entry,) = [o for o in db._storage["vault_objects"] if o["object_type"] == "entry"]
    payload = entry["payload"]
    payload = base64.b64decode(payload) if isinstance(payload, str) else bytes(payload)
    return payload[7:33].decode()


def test_a_key_the_server_no_longer_serves_still_opens_after_a_reload(server, tmp_path):  # noqa: F811
    """Plan WP8 key_survives_server_prune; mutant KR5 (the store is not read on a full pull)."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Mine")
    laptop.create_entry(folder, "e1", [{"key": "password", "value": "e1-secret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    laptop.lock()

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        first = tab.do("login", username="admin", password=PASSWORD)
        assert first["error"] is None, first
        assert [(e["name"], e["password"]) for e in first["view"]["entries"]] == [("e1", "e1-secret")]
    finally:
        idb = tab.close()
    key = _entry_key(db)

    # A restore or reseed from a copy without the folder's key.
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] != key]
    tab = WebTab(url, tmp_path / "tab.log", idb)
    try:
        # The reload's full pull (the server's state is taken: confirmed).
        again = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        assert again["error"] is None, again
        assert [(e["name"], e["undecryptable"], e["password"]) for e in again["view"]["entries"]] == [
            ("e1", False, "e1-secret")], again["view"]["entries"]
    finally:
        idb = tab.close()
    assert key in _kept(idb), "the page keeps no key it opened"


def test_a_change_set_aside_under_a_replaced_key_is_sealed_again_by_its_restore(server, tmp_path, monkeypatch):  # noqa: F811
    """R13 sadk2: the restore seals the set-aside change under the folder's
    current key from the key the browser kept; the server had lost the old
    key. Mutant WB1 (the restore re-signs without the reseal). Review C10 /
    D2: the old password re-wraps the kept keys; none stays under the old KEK."""
    monkeypatch.setattr(web_tab, "TAB", web_tab.TAB.replace("const tabActions = {", RESTORE_ONLY, 1))
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)
    old = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", name="db01", parent=folder,
                       fields=[{"key": "password", "value": "web-secret"}], fail=OFFLINE)
        (entry,) = saved["view"]["dirty"]
    finally:
        idb = tab.close()
    old_keks = _kept(idb).get(old, set())

    # The member is removed (the folder is re-keyed), the password is changed
    # on the desktop, and the server loses the folder's first key.
    desk.pull()
    assert revocation.revoke_member(laptop, desk, member) == 1
    new = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    assert new != old
    proof = laptop.change_password(PASSWORD, NEW_PASSWORD)
    proof[:] = b"\x00" * len(proof)
    laptop.unlock(NEW_PASSWORD)
    _client(laptop, url).push()
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"]
                                   if o["object_type"] != "dek_archive" and o["id"] != old]

    tab = WebTab(url, tmp_path / "tab2.log", idb)
    try:
        login = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True)
        assert login["error"] is None and login["view"]["set_aside"], login
        # Review 2 of WP8 (mutant WB22): with set-aside changes the sign-in
        # does not ask for the old password itself; their restore asks.
        assert "key_store.old_password_wrong" not in login["alerts"], login["alerts"]
        restored = tab.do("restore_only", password=PASSWORD)["error"]
        assert restored.startswith("QUEUED"), restored
        assert json.loads(restored[len("QUEUED"):]) == [[entry, new]], "the restore re-signed the old key's blob"
        retried = tab.do("retry")
        assert retried["error"] is None and not retried["view"]["dirty"], retried
    finally:
        idb = tab.close()
    assert _entry_dek(db, entry) == new
    # D2: the kept keys are under the new KEK only; the old password opens none.
    kept = _kept(idb)
    assert old_keks and kept.get(old) and not old_keks & kept[old], (old_keks, kept.get(old))
    assert all(not old_keks & keks for keks in kept.values()), kept
    desk = _client(laptop, url)
    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "web-secret"
    laptop.lock()


def _changed_elsewhere(url, db, tmp_path, prune: bool, laptops: list | None = None):
    """The page kept the keys of e1's folder; then the password is changed on
    the desktop (nothing unsent here: nothing set aside), and with `prune`
    the server loses e1's key (a reseed without it). Returns (profile, old KEK ids, e1's key)."""
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Mine")
    laptop.create_entry(folder, "e1", [{"key": "password", "value": "e1-secret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
    finally:
        idb = tab.close()
    before = _kept(idb)
    assert before, "the page keeps no key it opened"
    key = _entry_key(db)
    proof = laptop.change_password(PASSWORD, NEW_PASSWORD)
    proof[:] = b"\x00" * len(proof)
    laptop.unlock(NEW_PASSWORD)
    _client(laptop, url).push()
    laptop.lock()
    if laptops is not None:
        laptops.append(laptop)
    if prune:
        db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] != key]
    return idb, set().union(*before.values()), key


def test_after_a_password_change_elsewhere_a_declined_old_password_drops_the_kept_keys(server, tmp_path):  # noqa: F811
    """Review C10 / D2: the sign-in asks once for the previous password; the
    user declines (cancels the dialog), so what the browser kept under it is
    dropped; the keys the new sign-in opens are kept under the new KEK.
    Mutant WB4."""
    url, db = server
    idb, old_keks, _key = _changed_elsewhere(url, db, tmp_path, prune=False)
    tab = WebTab(url, tmp_path / "tab2.log", idb)
    try:
        login = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True, cancel_password=True)
        assert login["error"] is None and not login["view"]["set_aside"], login
        assert [(e["name"], e["password"]) for e in login["view"]["entries"]] == [("e1", "e1-secret")]
        assert login["alerts"] == [], login["alerts"]
    finally:
        idb = tab.close()
    after = _kept(idb)
    assert after, "the keys the sign-in opened are not kept"
    assert all(not old_keks & keks for keks in after.values()), "a key is still kept under the old password"


def test_after_a_password_change_elsewhere_the_old_password_seals_the_kept_keys_again(server, tmp_path):  # noqa: F811
    """Review 1 of WP8 (B3), C10 / D2: with nothing set aside, the sign-in
    asks once for the previous password. A wrong one leaves the kept keys for
    the next sign-in to ask again; the right one seals them under the new
    KEK, and a key the server no longer serves still opens what it sealed.
    The first version dropped them at the sign-in without asking: the entry
    showed as encrypted for good (an x1). Mutant WB9."""
    url, db = server
    idb, old_keks, key = _changed_elsewhere(url, db, tmp_path, prune=True)
    tab = WebTab(url, tmp_path / "tab2.log", idb)
    try:
        wrong = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True,
                       old_password="Not-The-Previous-2026!")
        assert wrong["error"] is None, wrong
        assert wrong["alerts"] == ["key_store.old_password_wrong"], wrong["alerts"]
        assert [(e["name"], e["undecryptable"]) for e in wrong["view"]["entries"]] == [("tree.encrypted_entry", True)]
    finally:
        idb = tab.close()
    assert old_keks & _kept(idb).get(key, set()), "a wrong password dropped the kept key"
    tab = WebTab(url, tmp_path / "tab3.log", idb)
    try:
        login = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True, old_password=PASSWORD)
        assert login["error"] is None and login["alerts"] == [], login
        assert [(e["name"], e["undecryptable"], e["password"]) for e in login["view"]["entries"]] == [
            ("e1", False, "e1-secret")], login["view"]["entries"]
    finally:
        idb = tab.close()
    kept = _kept(idb)
    assert kept.get(key), "the key the server lost is no longer kept"
    assert all(not old_keks & keks for keks in kept.values()), "a key is still kept under the old password"
    tab = WebTab(url, tmp_path / "tab4.log", idb)
    try:
        again = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True)
        # Nothing is left under the old KEK: nothing is asked again.
        assert again["error"] is None and again["alerts"] == [], again
        assert [(e["name"], e["password"]) for e in again["view"]["entries"]] == [("e1", "e1-secret")]
    finally:
        tab.kill()


THIRD_PASSWORD = "Third-Password-2026!"


def test_the_old_password_seals_its_keys_again_and_an_even_older_kek_goes(server, tmp_path):  # noqa: F811
    """Review 2 of WP8 (mutant WB20), C10 / D2: two password changes elsewhere,
    and a wrong answer in between, leave kept keys under two old KEKs. The
    user gives the newer old password: its records are sealed under the
    current KEK, and the records under the even older KEK go (the user
    answered the question once; the old password opens nothing)."""
    url, db = server
    laptops: list = []
    idb, first_keks, key = _changed_elsewhere(url, db, tmp_path, prune=False, laptops=laptops)
    tab = WebTab(url, tmp_path / "tab2.log", idb)
    try:
        wrong = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True,
                       old_password="Not-The-Previous-2026!")
        assert wrong["alerts"] == ["key_store.old_password_wrong"], wrong
    finally:
        idb = tab.close()
    second_keks = _kept(idb)[key] - first_keks
    assert first_keks & _kept(idb)[key] and second_keks, _kept(idb)
    (laptop,) = laptops
    laptop.unlock(NEW_PASSWORD)
    _client(laptop, url).pull()
    proof = laptop.change_password(NEW_PASSWORD, THIRD_PASSWORD)
    proof[:] = b"\x00" * len(proof)
    laptop.unlock(THIRD_PASSWORD)
    _client(laptop, url).push()
    laptop.lock()
    db._storage["vault_objects"] = [o for o in db._storage["vault_objects"] if o["id"] != key]
    tab = WebTab(url, tmp_path / "tab3.log", idb)
    try:
        login = tab.do("login", username="admin", password=THIRD_PASSWORD, confirm=True, old_password=NEW_PASSWORD)
        assert login["error"] is None and login["alerts"] == [], login
        assert [(e["name"], e["password"]) for e in login["view"]["entries"]] == [("e1", "e1-secret")]
    finally:
        idb = tab.close()
    kept = _kept(idb)
    assert kept.get(key) and not (first_keks | second_keks) & kept[key], kept
    assert all(not first_keks & keks for keks in kept.values()), f"D2: a key under the oldest KEK: {kept}"


def test_a_lock_while_the_old_password_is_asked_declines_nothing(server, tmp_path):  # noqa: F811
    """Review 2 of WP8 (mutant WB21): the vault is locked while the sign-in's
    old-password dialog is open. That answers the dialog but declines
    nothing: the kept keys stay for the next sign-in, which seals them again
    with the old password; the key the server lost still opens."""
    url, db = server
    idb, old_keks, key = _changed_elsewhere(url, db, tmp_path, prune=True)
    tab = WebTab(url, tmp_path / "tab2.log", idb)
    try:
        tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True, lock_in_dialog=True)
    finally:
        idb = tab.close()
    assert old_keks & _kept(idb).get(key, set()), f"a lock in the dialog dropped the kept key: {_kept(idb)}"
    tab = WebTab(url, tmp_path / "tab3.log", idb)
    try:
        login = tab.do("login", username="admin", password=NEW_PASSWORD, confirm=True, old_password=PASSWORD)
        assert login["error"] is None and login["alerts"] == [], login
        assert [(e["name"], e["password"]) for e in login["view"]["entries"]] == [("e1", "e1-secret")]
    finally:
        tab.kill()
