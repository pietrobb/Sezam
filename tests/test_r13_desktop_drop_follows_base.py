"""web-p7 review 8 B1 (OPERATOR RULE, real server): the desktop's drop of a
change below a refused copy goes back to the last verified copy the change
builds on, never to an older one.

The team and forgery of tests/test_r13_desktop_member_drops_refused_change.py:
Alice (Fin write) has S2 in Fin and x2 in it; Carol and the server forge S2's
move into Ops (and, but for `only_s2`, x2 under Ops's key).

Before (review 8, HEAD c6f20c3): '--keep server' and the full resync put back
the row as it was when the write was first queued (queued_base.copy_of); a
rebase re-queues with INSERT OR IGNORE, so that copy never followed the base.
(a) The admin repairs: '--keep local' is refused again, then the admin (who
    writes both trees) puts S2 back in Fin and edits x2 ('admin-v2'). Alice's
    pull holds that verified copy as a conflict shadow; get_pull_conflicts()
    listed x2 twice, '--keep server' put back x2 v1 'a1' and deleted the
    shadow, and the second entry raised KeyError.
(b) Keep on an honest conflict, then the forgery: Alice keeps her edit over
    the admin's honest v2 (rebased on it), then S2 is forged. '--keep server'
    and the full resync put back x2 v1 'a1'.
Either way Alice showed 'a1' while the server held 'admin-v2', with no queue
and no conflict, for good (no delta pull brings the newer copy again).

Now a verified server copy the pull holds (the conflict shadow) is taken
first, an id is listed once, and a rebase onto a verified copy makes that
copy the one held (queued_base.follow). Every path ends with x2 the server's
honest 'admin-v2', S2 in Fin, nothing queued, no conflict, clean syncs,
nothing of Alice's on the server, and Bob reading nothing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam.vault.sync_client import SyncClient
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_member_drops_refused_change import _forge_all
from tests.test_r13_phone_keep_below_refused_review3 import _alice_folder
from tests.test_r13_web_rebase_over_a_forged_move import _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object

assert PASSWORD

ALICES = ("alice-desk", "alice-1")


def _value(member, x2):
    return [f["value"] for f in member.read_entry(x2)["fields"]]


def _server(db, *ids):
    return {i: (_server_object(db, i)["version"], _server_object(db, i)["payload_hash"]) for i in ids}


def _drop(desk, tmp_path, x2, way):
    if way == "resync":
        res = desk.full_resync(confirmed=True, dirty_export_path=tmp_path / "unsent.db")
        assert Path(res["saved_to"]).is_file()
    else:  # the change is saved to a file first, as every drop of it
        saved = desk.resolve_conflict(x2, "server")
        assert saved and Path(saved).is_file(), saved


def _ends_on_the_honest_copy(desk, db, t, url, s2, x2, server_s2_in, bob_may_read=(), value="admin-v2"):
    alice = t["alice"]
    after = _server(db, s2, x2)
    for _ in range(2):
        pushed = desk.push()
        # (A member's audit records are the admin's to send: 'admin only'.)
        refused = [c for c in pushed["conflicts"] if c.get("error") != "admin only"]
        assert refused == [], refused
        desk.pull()
        assert desk.get_pull_conflicts() == []
        assert not alice.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")
    assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (s2,))[0] == t["fin"]
    assert _value(alice, x2) == [value]
    assert alice.get_field_value(x2, "password") == value
    assert _server(db, s2, x2) == after  # nothing of Alice's reached the server
    assert _server_object(db, s2)["parent_ref"] == server_s2_in(t)
    # (Carol's forged x2 is her own copy of what Fin's readers read: hers, not Alice's.)
    assert _reads(t["bob"], url, x2) not in {*ALICES, "admin-v2", "alice-lost"} - set(bob_may_read)


def _admin_repairs(t, url, x2):
    """The admin (writes Fin and Ops, held S2 before the forgery) edits x2,
    keeps his copy over the forged one, and so puts S2 back in Fin."""
    laptop = t["laptop"]
    adm = _client(laptop, url)
    adm.pull()
    laptop.update_entry(x2, fields=[{"key": "password", "value": "admin-v2", "sensitive": True}])
    adm.push()
    adm.pull()
    adm.resolve_conflict(x2, "local")
    for _ in range(2):
        adm.push()
        adm.pull()
    assert laptop.get_field_value(x2, "password") == "admin-v2"


@pytest.mark.parametrize("way", ["server", "resync"])
@pytest.mark.parametrize("only_s2", [True, False], ids=["only_s2", "x2_forged"])
def test_the_drop_takes_the_admins_repair(server, tmp_path, only_s2, way):  # noqa: F811
    """Path (a). Red on the parent ('--keep server'): x2 listed twice, put
    back to v1 'a1' while the server holds 'admin-v2'."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    _client(t["laptop"], url).pull()  # the admin holds S2 and x2 before the forgery
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-desk", "sensitive": True}])
    desk.push()
    desk.pull()
    assert [(c["id"], c.get("below_refused_folder")) for c in desk.get_pull_conflicts()] == [(x2, s2)]
    desk.resolve_conflict(x2, "local")
    desk.push()
    desk.pull()
    _admin_repairs(t, url, x2)
    assert _server_object(db, s2)["parent_ref"] == t["fin"]
    desk.pull()
    listed = [c["id"] for c in desk.get_pull_conflicts()]
    assert listed == [x2], listed  # once
    _drop(desk, tmp_path, x2, way)
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["fin"])


@pytest.mark.parametrize("way", ["server", "resync"])
@pytest.mark.parametrize("only_s2", [True, False], ids=["only_s2", "x2_forged"])
def test_the_drop_after_a_rebase_takes_the_copy_it_was_rebased_on(server, tmp_path, only_s2, way):  # noqa: F811
    """Path (b). Red on the parent: both ways end with x2 v1 'a1' while the
    server holds the admin's honest v2 (which a pull holds back below the
    forged S2, so no later pull brings it)."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    laptop = t["laptop"]
    adm = _client(laptop, url)
    adm.pull()
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-1", "sensitive": True}])
    laptop.update_entry(x2, fields=[{"key": "password", "value": "admin-v2", "sensitive": True}])
    assert adm.push()["conflicts"] == []
    desk.pull()
    assert [c["id"] for c in desk.get_pull_conflicts()] == [x2]
    desk.resolve_conflict(x2, "local")  # rebased on the admin's v2
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    desk.push()
    desk.pull()
    if way == "server":
        assert [(c["id"], c.get("below_refused_folder")) for c in desk.get_pull_conflicts()] == [(x2, s2)]
    _drop(desk, tmp_path, x2, way)
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["ops"], () if only_s2 else ("admin-v2",))


def test_a_full_resync_before_the_pull_takes_the_admins_repair(server, tmp_path):  # noqa: F811
    """Path (a), the full resync run before any pull brought the repair: the
    copy put back is the older one, and the snapshot takes the server's
    honest copy over it (at its own version: kept_put_back keeps only a row
    whose server copy the snapshot refuses)."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    _client(t["laptop"], url).pull()
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    _forge_all(db, t, s2, x2, True)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-desk", "sensitive": True}])
    desk.push()
    desk.pull()
    desk.resolve_conflict(x2, "local")
    desk.push()
    desk.pull()
    _admin_repairs(t, url, x2)
    _drop(desk, tmp_path, x2, "resync")
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["fin"])


@pytest.mark.parametrize("way", ["server", "resync"])
def test_the_drop_after_an_own_push_whose_reply_was_lost(server, tmp_path, way):  # noqa: F811
    """Path (c), a pull's rebase: Alice's push of 'alice-lost' lands but its
    reply is lost; she edits x2 again and pulls, which takes her own landed
    write as the base (adopt_as_base). S2 is then forged and her change
    refused. Red on the parent ('--keep server'): x2 went back to v1 'a1'
    while the server holds v2 'alice-lost'."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-lost", "sensitive": True}])
    real = SyncClient._request

    def lose_reply(self, method, path, *args, **kwargs):
        result = real(self, method, path, *args, **kwargs)
        if method == "POST" and path == "/api/sync":
            raise RuntimeError("reply lost")
        return result

    desk._request = lose_reply.__get__(desk)
    with pytest.raises(RuntimeError, match="reply lost"):
        desk.push()
    desk._request = real.__get__(desk)
    assert _server_object(db, x2)["version"] == 2
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-2", "sensitive": True}])
    desk.pull()  # her own landed write becomes the base
    assert alice.db.fetchone("SELECT base_version FROM entries WHERE id = ?", (x2,))[0] == 2
    _forge_all(db, t, s2, x2, True)
    desk.pull()
    desk.push()
    desk.pull()
    if way == "server":
        assert [(c["id"], c.get("below_refused_folder")) for c in desk.get_pull_conflicts()] == [(x2, s2)]
    _drop(desk, tmp_path, x2, way)
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["ops"], value="alice-lost")
