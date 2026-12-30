"""R13 int9-fix: d15-sa's re-key of a lost re-key's copies, with web-p7's
refused copies kept apart (the page's buildWebRekeyBatch, unit by unit).

d15-sa (review 5 B2): a new tab revoking again re-keys K1 -> K3 while the
server's copies are this account's own, sealed with K2, its re-key of K1 the
server's team log lost; they are sealed again under K3. web-p7: a copy the
authority rule refuses (the log does not know K2) is kept apart, in
state.refusedCopies, and state.syncObjects keeps the copy taken before, or
none (a new tab). Merged, the re-key read only state.syncObjects, never saw
the lost copy, and left the server's item on K2 for good: Bob, a reader,
read nothing, on his desktop and his phone (x1;
tests/test_r13_d15_sa_web_lost_rekey.py::
test_a_new_tab_revoking_again_keeps_what_the_lost_re_key_sealed, the real
server). A tab that took the copy under the old key before (open since
before the lost revocation) sealed that copy again on its own version: the
server refused the batch ('Atomic batch conflict') on every try, so the page
could not remove Carol, who kept K1 (a removal the admin cannot make), until
a desktop of the account put the lost re-key back.

Now an own lost copy the log refused is the server's copy sealed again, in
place of any copy taken of it; any other refused copy (a member's, one below
a folder held back, a tombstone, one refused for another reason than the
log, an own copy under the old key the log refused) never takes the place
of the copy taken.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault import revocation
from tests.phone_device import PhoneDevice
from tests.restored_team import _join, _state, _sync
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import (
    LOST,
    _carol_holds_nothing_current,
    _sealed_with,
)
from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _lose_the_log, _reads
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
    const lost = (id, signer, extra = {}) => rec(id, 'entry', ids.F1, signer, K2, { version: 2, ...extra });
    const apart = (copy, byTeamLog = true) => { state.refusedCopies[copy.id] = { copy, byTeamLog }; };
    state.refusedCopies = {};
    if (variant === 'new tab') apart(lost('LOST_OWN', ids.A));
    if (variant === 'over a taken copy') {
        state.syncObjects.LOST_OWN = rec('LOST_OWN', 'entry', ids.F1, ids.A, ids.K1);
        apart(lost('LOST_OWN', ids.A));
    }
    if (variant === 'the same as the copy taken') {
        state.syncObjects.LOST_OWN = lost('LOST_OWN', ids.A);
        apart(lost('LOST_OWN', ids.A));
    }
    if (variant === 'not by the log') apart(lost('LOST_OWN', ids.A), false);
    if (variant === 'a tombstone') apart(lost('LOST_OWN', ids.A, { is_deleted: 1 }));
    if (variant === "a member's") apart(lost('LOST_BOB', ids.B));
    if (variant === 'below a folder held back') apart(lost('LOST_SUB', ids.A, { parent_ref: 'SUB' }));
    if (variant === 'own copy under the old key') {
        // Taken in F1; the server's copy (its parent the folder held back,
        // under the old key) is refused by the log: never the one sealed.
        state.syncObjects.LOST_OWN = rec('LOST_OWN', 'entry', ids.F1, ids.A, ids.K1);
        apart(rec('LOST_OWN', 'entry', 'SUB', ids.A, ids.K1, { version: 2 }));
    }
    const batch = await attempt();
    if (typeof batch === 'string') return batch;
    return batch.objects.filter(o => o.object_type === 'entry')
        .map(o => [o.id, o.base_version, o.version, o.parent_ref]).sort();
})()"""


def _sealed(variant: str):
    from tests.team_log_vectors import K
    from tests.test_team_log_web_rekey import _run as _run_rekey, _team

    script = SCRIPT.replace("VARIANT", json.dumps(variant)).replace(
        "(async () => {", "(async () => {\n    const K2 = " + json.dumps(K[2]) + ";", 1)
    return _run_rekey(script, _team())


def test_an_own_lost_copy_kept_apart_is_sealed_again_in_place_of_the_copy_taken():
    from tests.team_log_vectors import F1, ITEM

    item = [ITEM, 1, 2, F1]
    # A new tab: no copy taken, the server's copy is the refused one.
    assert _sealed("new tab") == sorted([item, ["LOST_OWN", 2, 3, F1]])
    # A tab that took the copy under K1 before: once, on the server's copy.
    assert _sealed("over a taken copy") == sorted([item, ["LOST_OWN", 2, 3, F1]])
    # One that took this very copy before the log was lost: once as well. In
    # the batch twice, the server refused it on every try.
    assert _sealed("the same as the copy taken") == sorted([item, ["LOST_OWN", 2, 3, F1]])


def test_no_other_refused_copy_takes_the_place_of_the_copy_taken():
    from tests.team_log_vectors import F1, ITEM

    item = [ITEM, 1, 2, F1]
    for variant in ("not by the log", "a tombstone", "a member's", "below a folder held back"):
        assert _sealed(variant) == [item], variant
    # The refused copy is never the one sealed (its parent the folder held
    # back). Review 1 B2: nor the copy taken on its own version 1 (the server
    # refused the batch, 'Atomic batch conflict'). Review 2 B1: the refused
    # copy is this account's own, not refused for good (a log the server lost
    # refuses a real move too), so the copy taken is not written back over it
    # either: left alone, as a new tab does
    # (tests/test_r13_int9_rekey_over_a_refused_copy.py).
    assert _sealed("own copy under the old key") == [item]


def _item(db) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["object_type"] == "entry")


def _lost_with_the_log(server, tmp_path, monkeypatch, *, old_tab=False, bob_phone=False):  # noqa: F811
    """d15-sa's steps 1-4 (tests/test_r13_d15_sa_web_lost_rekey.py), then the
    admin revokes Carol again from a page: a new tab, or (``old_tab``) a tab
    open since before the lost revocation, which took the item under K1."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, _carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    revocation.grant_member(laptop, laptop_client, bob_id, folder, "read", confirm_fingerprint=lambda _fp: True)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    _client(phone, url).pull()
    k1 = teamlog.current_key(_state(db), folder)
    reader = None
    if bob_phone:
        _sync(bob, url)  # Bob's root, for his phone
        reader = PhoneDevice(url, tmp_path / "bob-phone")
    tabs = []
    try:
        if reader:
            assert reader.do("connect", username="bob", password=PASSWORD)["error"] is None
            assert [e["name"] for e in reader.do("pull")["view"]["entries"]] == ["vpn"]
        if old_tab:
            tabs.append(WebTab(url, tmp_path / "old.log"))
            assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        tab = WebTab(url, tmp_path / "a.log")
        try:
            assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
            lost = tab.do("revoke", user_id=carol_id, fail=LOST)
            assert lost["failure"]["fired"] and lost["error"]
        finally:
            tab.kill()
        k2 = teamlog.current_key(_state(db), folder)
        assert k2 != k1 and _sealed_with(_item(db)) == k2
        _lose_the_log(db)
        phone_client = _client(phone, url)
        phone_client.push()  # its shorter copy goes back
        phone_client.pull()
        assert _state(db).members[carol_id].active and teamlog.current_key(_state(db), folder) == k1
        if old_tab:
            assert tabs[-1].do("refresh")["error"] is None  # the copy under K2 is refused, kept apart
        else:
            tabs.append(WebTab(url, tmp_path / "b.log"))
            assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tabs[-1].do("revoke", user_id=carol_id)
        assert revoked["error"] is None, revoked  # 'Atomic batch conflict' for the old tab before
        team = _state(db)
        k3 = teamlog.current_key(team, folder)
        assert k3 not in (k1, k2) and not team.members[carol_id].active
        assert _sealed_with(_item(db)) == k3  # K2 for good for a new tab before
        if reader:
            for step in ("pull", "pull", "full_resync"):
                shown = reader.do(step)
                assert shown["error"] is None and [e["name"] for e in shown["view"]["entries"]] == ["vpn"], \
                    (step, shown)  # nothing for a new tab before
    finally:
        for tab in tabs:
            tab.kill()
        if reader:
            reader.close()
    for _ in range(2):
        for vault in (phone, laptop, bob):
            _sync(vault, url)
    assert _reads(bob, folder) == ["ops-pw"]
    assert _reads(laptop, folder) == ["ops-pw"]
    _carol_holds_nothing_current(SimpleNamespace(db=db, carol_id=carol_id))


def test_a_tab_that_took_the_copy_before_revokes_again_and_seals_the_servers_copy(
        server, tmp_path, monkeypatch):  # noqa: F811
    _lost_with_the_log(server, tmp_path, monkeypatch, old_tab=True)


@pytest.mark.parametrize("old_tab", [False, True], ids=["new tab", "old tab"])
def test_a_readers_phone_keeps_the_item_the_lost_re_key_sealed(server, tmp_path, monkeypatch, old_tab):  # noqa: F811
    _lost_with_the_log(server, tmp_path, monkeypatch, old_tab=old_tab, bob_phone=True)
