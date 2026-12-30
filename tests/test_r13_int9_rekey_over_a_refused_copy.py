"""R13 int9-fix review 1 (B1, B2): the page's re-key never seals a copy it
took on a version the server no longer holds.

web-p7 keeps a copy the pull refused apart (state.refusedCopies);
state.syncObjects keeps the copy taken before. The re-key
(buildWebRekeyBatch) sealed that copy again on its own version, while the
server held the refused copy above it: the server refused the whole batch
('Atomic batch conflict') on every try, on Retry and after a reload that
keeps IndexedDB, and the member was never removed from that browser.

- B1 (an honest server, a lost reply and a lost log): Bob, a writer, edited
  his item under K2, the page's lost re-key of K1; the log lost K2, so his
  copy is refused. Before web-p7 the page took Bob's copy and left it alone
  (another key, not its own copy). Now too: a refused copy sealed with
  another key of the same folder is left alone (sealing the copy taken over
  it would lose Bob's write).
- B2 (web-p7's forged move): Carol, with the server, re-signed Sub and x
  into Ops. The copy taken is written back one version above the refused
  copy, on its base, under the new key (as restoreRefusedFoldersAbove and
  the desktop do): Sub is in Fin again, signed by the admin, and Carol is
  removed.
- Review 2 B1: only a copy refused for good is written back: signed by the
  member removed now or by one the log holds as removed (the desktop's
  refused_for_good). A log the server lost refuses a member's real move too
  (tests/test_r13_int9_rekey_leaves_a_real_move.py); any other refused copy
  is left alone. The key the refused copy names chooses nothing (review 2 N1).
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault import revocation
from tests.restored_team import _join, _state, _sync
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import LOST, _carol_holds_nothing_current, _sealed_with
from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _lose_the_log, _reads
from tests.test_r13_web_rebase_over_a_forged_move import _reads as _reads_x
from tests.test_r13_web_refused_copies_apart import _forge_move, _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (node 24)
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.web_tab import WebTab

SCRIPT = """(async () => {
    const variant = VARIANT;
    state.deks[K2] = new Uint8Array(32).fill(2);
    state.kekDekIds = [ids.K8, K2];
    state.syncObjects[K2] = rec(K2, 'dek', ids.F1, ids.A, null, { scope: 'folder' });
    state.syncObjects.ARCH2 = rec('ARCH2', 'dek_archive', K2, ids.A, null);
    // Dan (no access) made a folder in F1: held back, and what is below it.
    state.syncObjects.SUB = rec('SUB', 'node', ids.F1, ids.D, ids.K1);
    unwrapDEK = (_bytes, _key, id) => {
      if (id !== 'ARCH2') throw new Error('not an archive under this key');
      return new Uint8Array(32).fill(1);  // K1
    };
    // The copy this page took: in F1, under K1, version 1.
    const taken = rec('TAKEN', 'entry', ids.F1, ids.A, ids.K1, { payload_hash: 'h1' });
    state.syncObjects.TAKEN = taken;
    state.refusedCopies = {};
    const apart = (copy, byTeamLog = true) => { state.refusedCopies[copy.id] = { copy, byTeamLog }; };
    const server = (parent, signer, dek, version, extra = {}) =>
        apart(rec('TAKEN', 'entry', parent, signer, dek, { version, payload_hash: 'h' + version, ...extra }));
    if (variant === "a member's write under the lost key") server(ids.F1, ids.B, K2, 3);
    if (variant === "a member's tombstone under the lost key") server(ids.F1, ids.B, K2, 3, { is_deleted: 1 });
    if (variant === 'own copy under the lost key below a folder held back') server('SUB', ids.A, K2, 2);
    if (variant === 'not by the log') apart(rec('TAKEN', 'entry', ids.OTHER, ids.C, ids.K8,
        { version: 2, payload_hash: 'h2' }), false);
    if (variant === 'a forged move') server(ids.OTHER, ids.C, ids.K8, 2);
    if (variant === 'a forged edit under the old key') server(ids.F1, ids.C, ids.K1, 2);
    // Review 2 B1: refused for good only when signed by the member removed
    // now (Carol, ids.C) or one the log holds as removed (Dan, in REMOVED).
    if (variant === "a member's real move") server(ids.OTHER, ids.B, ids.K8, 2);
    if (variant === 'an own move from another device') server(ids.OTHER, ids.A, ids.K8, 2);
    if (variant === 'a move by a signer the log does not hold') server(ids.OTHER, 'NEWBIE', ids.K8, 2);
    if (variant === 'a move by a member the log removed') server(ids.OTHER, ids.D, ids.K8, 2);
    if (variant === "the removed member's write under the lost key") server(ids.F1, ids.C, K2, 3);
    if (variant === 'a key named by a folder') {
        state.syncObjects.NAMED = rec('NAMED', 'node', ids.F1, ids.A, ids.K1);
        server(ids.F1, ids.C, 'NAMED', 2);
    }
    if (variant === 'replaced by itself') apart({ ...taken });
    const byCarol = { signer: ids.C, owner_id: ids.C };
    if (variant === 'the same version, another hash') apart({ ...taken, ...byCarol, payload_hash: 'hX' });
    if (variant === 'the same hash, another version') apart({ ...taken, ...byCarol, version: 2 });
    if (variant === 'sent above it') {
        server(ids.OTHER, ids.C, ids.K8, 2);
        state.outboxSent = { TAKEN: [[5, 'h5']] };
    }
    if (variant === 'no version left') server(ids.OTHER, ids.C, ids.K8, 2147483647);
    const batch = await attempt();
    if (typeof batch === 'string') return batch;
    return batch.objects.filter(o => o.object_type === 'entry' && o.id === 'TAKEN')
        .map(o => [o.base_version, o.base_payload_hash, o.version, o.parent_ref]);
})()"""


# Review 2 B1: the variants whose refused copy is signed by Dan, whom the log
# holds as removed.
REMOVED = ("a move by a member the log removed",)


def _sealed(variant: str):
    from tests.team_log_vectors import D, K
    from tests.test_team_log_web_rekey import _run as _run_rekey, _team as _rekey_team

    script = SCRIPT.replace("VARIANT", json.dumps(variant)).replace(
        "(async () => {", "(async () => {\n    const K2 = " + json.dumps(K[2]) + ";", 1)
    log = _rekey_team()
    return _run_rekey(script, log.remove(D) if variant in REMOVED else log)


def test_a_members_or_own_copy_under_the_lost_key_is_left_alone():
    """B1: Bob's write under the lost key K2 (and his delete there) is not
    overwritten with the copy taken, nor is the copy taken sealed on its
    stale version (the server refused the batch). N1: nor an own copy under
    K2 below a folder held back (not this account's lost copy to seal).
    Review 2: neither is refused for good (Bob stays, the other is own)."""
    for variant in ("a member's write under the lost key", "a member's tombstone under the lost key",
                    "own copy under the lost key below a folder held back"):
        assert _sealed(variant) == [], variant


def test_a_copy_refused_not_for_good_is_left_alone():
    """Review 2 B1: a log the server lost or held back refuses a member's
    real move too. Only a copy signed by the member removed now or by one the
    log holds as removed is written back; any other is left alone (nothing is
    built on its stale base), as before web-p7 and as a new tab does."""
    for variant in ("a member's real move", "an own move from another device",
                    "a move by a signer the log does not hold"):
        assert _sealed(variant) == [], variant


def test_a_copy_refused_for_another_reason_than_the_log_is_left_alone():
    assert _sealed("not by the log") == []


def test_a_copy_taken_is_written_back_above_a_refused_copy_on_its_base():
    """B2: one version above the refused copy, on its version and hash, in
    the folder taken (F1); never on the version taken (1)."""
    from tests.team_log_vectors import F1

    for variant in ("a forged move", "a forged edit under the old key", "a key named by a folder",
                    "a move by a member the log removed"):
        assert _sealed(variant) == [[2, "h2", 3, F1]], variant
    # Review 2 (N1): the key a copy signed by the member removed names
    # chooses nothing; under the lost key too it is written back.
    assert _sealed("the removed member's write under the lost key") == [[3, "h3", 4, F1]]
    assert _sealed("the same version, another hash") == [[1, "hX", 2, F1]]
    assert _sealed("the same hash, another version") == [[2, "h1", 3, F1]]
    # Above every version this browser sent of it too.
    assert _sealed("sent above it") == [[2, "h2", 6, F1]]
    # No version left above it: left alone (the batch would be refused).
    assert _sealed("no version left") == []


def test_the_copy_taken_that_is_the_servers_copy_is_sealed_as_before():
    from tests.team_log_vectors import F1

    # Refused as it is taken (the log refuses its signer now): on its own version.
    assert _sealed("replaced by itself") == [[1, "h1", 2, F1]]


def _entries(db):
    return {o["id"]: o for o in db._storage["vault_objects"] if o["object_type"] == "entry"}


@pytest.mark.parametrize("reload", [False, True], ids=["old tab", "old tab reloaded"])
def test_an_old_tab_revokes_again_over_a_members_write_under_the_lost_key(
        server, tmp_path, monkeypatch, reload):  # noqa: F811
    """B1 on the real server. Red on 4d75282: 'Atomic batch conflict' on every
    try (and after a reload that keeps IndexedDB), Carol stayed a member."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, _carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    revocation.grant_member(laptop, laptop_client, bob_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    _client(phone, url).pull()
    _sync(bob, url)
    bobs = bob.create_entry(folder, "bobs", [{"key": "password", "value": "bob-v1", "sensitive": True}])
    _sync(bob, url)
    k1 = teamlog.current_key(_state(db), folder)
    tabs = []
    try:
        tabs.append(WebTab(url, tmp_path / "old.log"))  # takes 'bobs' v1 under K1
        assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        tab = WebTab(url, tmp_path / "a.log")
        try:
            assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
            lost = tab.do("revoke", user_id=carol_id, fail=LOST)
            assert lost["failure"]["fired"] and lost["error"]
        finally:
            tab.kill()
        k2 = teamlog.current_key(_state(db), folder)
        assert k2 != k1
        _sync(bob, url)
        bob.update_entry(bobs, fields=[{"key": "password", "value": "bob-v2", "sensitive": True}])
        _sync(bob, url)  # Bob's v3 under K2: the log named K2 then
        bobs_v3 = dict(_entries(db)[bobs])
        assert _sealed_with(bobs_v3) == k2
        _lose_the_log(db)
        phone_client = _client(phone, url)
        phone_client.push()  # its shorter copy goes back
        phone_client.pull()
        assert _state(db).members[carol_id].active and teamlog.current_key(_state(db), folder) == k1
        assert tabs[-1].do("refresh")["error"] is None  # Bob's copy under K2 is refused, kept apart
        if reload:
            idb = tabs[-1].close()
            tabs.append(WebTab(url, tmp_path / "reload.log", idb=idb))
            assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tabs[-1].do("revoke", user_id=carol_id)
        assert revoked["error"] is None, revoked  # 'Atomic batch conflict' before
    finally:
        for tab in tabs:
            tab.kill()
    team = _state(db)
    k3 = teamlog.current_key(team, folder)
    assert k3 not in (k1, k2) and not team.members[carol_id].active
    items = _entries(db)
    vpn = next(i for i, o in items.items() if i != bobs)
    assert _sealed_with(items[vpn]) == k3
    # Bob's write is left as it is (before web-p7 too), never sealed over.
    assert {k: items[bobs][k] for k in ("version", "payload_hash")} == \
        {k: bobs_v3[k] for k in ("version", "payload_hash")}
    _carol_holds_nothing_current(SimpleNamespace(db=db, carol_id=carol_id))
    for vault in (phone, laptop):
        _sync(vault, url)
    assert "ops-pw" in _reads(laptop, folder)


@pytest.mark.parametrize("reload", [False, True], ids=["old tab", "old tab reloaded"])
def test_an_old_tab_revokes_the_forger_and_writes_the_forged_move_back(server, tmp_path, reload):  # noqa: F811
    """B2: web-p7's forged move (Carol, with the server, re-signed Sub and x
    into Ops) and a tab that took Sub and x before. Red on 4d75282: 'Atomic
    batch conflict' on every try and after a reload; Retry and Keep my
    changes answered the same, and Carol stayed a member."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tabs = [WebTab(url, tmp_path / "old.log")]
    try:
        assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_move(db, t)
        assert tabs[-1].do("refresh")["error"] is None
        if reload:
            idb = tabs[-1].close()
            tabs.append(WebTab(url, tmp_path / "reload.log", idb=idb))
            assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tabs[-1].do("revoke", user_id=t["carol_id"])
        assert revoked["error"] is None, revoked  # 'Atomic batch conflict' before
        team = _state(db)
        assert not team.members[t["carol_id"]].active
        fin_key = teamlog.current_key(team, t["fin"])
        sub, x = _server_object(db, t["sub"]), _server_object(db, t["x"])
        # Written back one version above the forged copies, in Fin, under its new key.
        assert sub["parent_ref"] == t["fin"] and sub["signature_user_id"] == admin_id and sub["version"] == 3
        assert x["parent_ref"] == t["sub"] and x["signature_user_id"] == admin_id and x["version"] == 3
        assert _server_entry_dek(db, t["x"]) == fin_key
        assert _reads_x(t["alice"], url, t["x"]) == "v1"
        assert _reads_x(t["bob"], url, t["x"]) != "v1"  # Ops's reader, never in Fin
        # The page's edit goes through with no conflict (the way out was closed before).
        saved = tabs[-1].do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        assert saved["error"] is None and saved["view"]["dirty"] == [] and saved["view"]["conflicts"] == [], saved
    finally:
        for tab in tabs:
            tab.kill()
    assert _reads_x(t["alice"], url, t["x"]) == "web-edit"
    assert _reads_x(t["bob"], url, t["x"]) != "web-edit"
