"""web-p7 review 7 B2 (OPERATOR RULE, real server): the desktop of a member
who may not write the tree a forged move put her folder in.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read).
Alice makes S2 in Fin and x2 in it. Carol, with the server, forges S2's move
into Ops (and, but for `only_s2`, x2 under Ops's key). Alice's desktop
refuses both and keeps S2 in Fin (no leak). Her edit of x2 is refused by the
server on every push, and so is her S2 put back by ``--keep local``: leaving
Ops needs write access there (core move_refusal), which she has not.

Before (HEAD of review 7, and f9e3773): no path ended synced.
``--keep local`` put S2 back, the server refused it on every push, and the
conflict vanished from get_pull_conflicts() while x2 stayed queued;
``--keep server`` raised (KeyError, or 'not one this device may take'); the
full resync queued S2 again (R16-N8 sends her own copy back over the
refused one) and left x2 showing her unsent edit, not queued.

Now:
* ``--keep server`` drops the change and the folder ``--keep local`` put
  back, after saving the vault to a file. Each goes back to the copy this
  device held when the write was queued (queued_base.py), never to the
  server's refused copy;
* the conflict stays listed while a change kept under it is refused;
* the full resync goes back so too, and queues no copy of its own whose
  move back the log refuses this account.

Every path ends with nothing queued, no conflict, clean pushes and pulls,
S2 in Fin, x2 the copy Alice took ('a1'). Nothing new reaches the server:
S2 stays Carol's copy and x2 the server's, Bob reads nothing of Alice's.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from sezam.vault import outbox
from sezam.vault.revocation import grant_member
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_phone_keep_below_refused_review3 import _alice_folder, _fin_key, _forge_move_of
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object

assert PASSWORD


def _forge_all(db, t, s2, x2, only_s2):
    _forge_move_of(db, t, s2)
    if not only_s2:
        laptop = t["laptop"]
        ops_dek = _key_of(laptop, t["ops"])
        _, fin_key = _fin_key(t)
        ops_key = bytes(laptop.dek_mgr.unlock_dek(ops_dek))
        _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, x2)), fin_key, ops_key, ops_dek, s2)


def _refused_edit(url, db, t, only_s2, demote):
    """Alice's desktop with her edit of x2 named a conflict below S2."""
    s2, x2 = _alice_folder(t, url)
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (s2,))[0] == t["fin"]
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-desk", "sensitive": True}])
    assert x2 in [c["id"] for c in desk.push()["conflicts"]]
    desk.pull()
    assert [(c["id"], c.get("below_refused_folder")) for c in desk.get_pull_conflicts()] == [(x2, s2)]
    if demote:
        grant_member(t["laptop"], _client(t["laptop"], url), alice.db.get_meta("user_id"), t["fin"], "read",
                     confirm_fingerprint=lambda fp: True)
        desk.pull()
    held = {i: dict(_server_object(db, i)) for i in (s2, x2)}
    return desk, s2, x2, held


def _ends_synced(desk, db, t, url, s2, x2, before):
    alice = t["alice"]
    for _ in range(2):
        pushed = desk.push()
        # (A member's audit records are the admin's to send: 'admin only'.)
        refused = [c for c in pushed["conflicts"] if c.get("error") != "admin only"]
        assert refused == [], refused
        desk.pull()
        assert desk.get_pull_conflicts() == []
        assert not alice.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")
    assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (s2,))[0] == t["fin"]
    assert [f["value"] for f in alice.read_entry(x2)["fields"]] == ["a1"]
    for i in (s2, x2):  # nothing of Alice's reached the server
        now = _server_object(db, i)
        assert (now["version"], now["payload_hash"]) == (before[i]["version"], before[i]["payload_hash"]), i
    assert _server_object(db, s2)["parent_ref"] == t["ops"]
    assert _reads(t["bob"], url, x2) != "alice-desk"


@pytest.mark.parametrize("only_s2", [False, True], ids=["x2_forged", "only_s2"])
@pytest.mark.parametrize("demote", [False, True], ids=["writer", "demoted"])
@pytest.mark.parametrize("keep_first", [False, True], ids=["server", "local_then_server"])
def test_keep_server_drops_the_change_and_ends_synced(server, tmp_path, only_s2, demote, keep_first):  # noqa: F811
    """Red on the parent: --keep server raised (KeyError after --keep local,
    else 'not one this device may take' with x2 forged); after --keep local
    every push refused S2 and x2 while get_pull_conflicts() was empty."""
    url, db = server
    t = _team(url, tmp_path)
    desk, s2, x2, before = _refused_edit(url, db, t, only_s2, demote)
    alice = t["alice"]
    if keep_first:
        desk.resolve_conflict(x2, "local")
        for _ in range(2):  # refused by the server, and still named
            refused = {c["id"] for c in desk.push()["conflicts"]}
            assert s2 in refused, refused
            desk.pull()
            assert [(c["id"], c.get("kept_refused")) for c in desk.get_pull_conflicts()] == [(x2, True)]
        with pytest.raises(RuntimeError, match="--keep server"):
            desk.resolve_conflict(x2, "local")
    saved = desk.resolve_conflict(x2, "server")
    assert saved and Path(saved).is_file(), saved
    assert not outbox.has_write(alice.db, x2) and not outbox.has_write(alice.db, s2)
    _ends_synced(desk, db, t, url, s2, x2, before)


@pytest.mark.parametrize("only_s2", [False, True], ids=["x2_forged", "only_s2"])
@pytest.mark.parametrize("demote", [False, True], ids=["writer", "demoted"])
@pytest.mark.parametrize("keep_first", [False, True], ids=["resync", "local_then_resync"])
def test_the_full_resync_queues_no_refused_copy_and_ends_synced(server, tmp_path, only_s2, demote, keep_first):  # noqa: F811
    """Red on the parent (and on f9e3773): the resync queued S2 again
    (refused on every push: 'team log gives no write access here'), and
    with x2 forged left x2 showing 'alice-desk', not queued."""
    url, db = server
    t = _team(url, tmp_path)
    desk, s2, x2, before = _refused_edit(url, db, t, only_s2, demote)
    if keep_first:
        desk.resolve_conflict(x2, "local")
        desk.push()
        desk.pull()
    res = desk.full_resync(confirmed=True, dirty_export_path=tmp_path / "unsent.db")
    assert Path(res["saved_to"]).is_file()
    _ends_synced(desk, db, t, url, s2, x2, before)


def test_the_admin_keeps_the_put_back_after_a_resync(server, tmp_path):  # noqa: F811
    """The guard of the resync's rule: the admin may write Ops, so her own
    S2's move back is one the server takes (R16-N8 sends it as before) and
    ends saved in Fin."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    s2 = laptop.create_node("S2", parent_id=t["fin"])
    assert _client(laptop, url).push()["conflicts"] == []
    _forge_move_of(db, t, s2)
    desk = _client(laptop, url)
    desk.pull()
    desk.full_resync(confirmed=True, dirty_export_path=tmp_path / "unsent.db")
    for _ in range(2):
        assert desk.push()["conflicts"] == []
        desk.pull()
    row = _server_object(db, s2)
    assert row["parent_ref"] == t["fin"] and row["signature_user_id"] == laptop.db.get_meta("user_id"), row


@pytest.mark.parametrize("only_s2", [False, True], ids=["x2_forged", "only_s2"])
def test_a_full_resync_after_the_drop_keeps_s2(server, tmp_path, only_s2):  # noqa: F811
    """'--keep local', refused, then '--keep server', then a full resync. The
    rebase of '--keep local' forgot that S2 v1 was Alice's own copy the
    server confirmed; the drop puts that back, else the resync took S2 for
    none of hers and dropped it (x2 shown below the root)."""
    url, db = server
    t = _team(url, tmp_path)
    desk, s2, x2, before = _refused_edit(url, db, t, only_s2, demote=False)
    desk.resolve_conflict(x2, "local")
    desk.push()
    desk.pull()
    desk.resolve_conflict(x2, "server")
    desk.full_resync(confirmed=True, dirty_export_path=tmp_path / "unsent.db")
    _ends_synced(desk, db, t, url, s2, x2, before)

