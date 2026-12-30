"""web-p7 review 1 B4 (OPERATOR RULE, real server): the desktop under P7.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read);
Fin/Sub (no key of its own) holds x. Carol, with the server, forges Sub's
move into Ops (and, but for `only_sub`, x under Ops's key).

The desktop's pull refuses both and keeps Sub in Fin (no leak), and its edit
of x goes out under Fin's key. The server judges it in its forged tree and
refuses it on every push. Before, nothing named it: get_pull_conflicts() was
empty ("No sync conflicts"), refused_server_copy declined (x is below a
refused folder) and so did supersede_refused_folder_above (refused_for_good:
Carol is an active member, so a log tail the server held back could be what
refuses her); only a full resync ended it, with the edit in a file. Now it is
a conflict the user resolves:

* ``--keep local`` (the user's choice, not gated by refused_for_good): the
  device's Sub supersedes the refused copy, and the edit ends saved under
  Fin's key, Sub in Fin: Alice reads it, Bob never does;
* ``--keep server``: the change is dropped and x goes back to the copy it was
  made on, the copy this device held when the edit was queued (review 7 B2;
  before, with x forged too, the refusal named only ``--keep local``);
* the same for a new item in Sub: kept, it ends saved in Fin; with
  ``--keep server`` it is dropped.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam.vault import oplock, outbox, pending_states, queued_base
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _forge_move, _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object

assert PASSWORD  # (the team's password; the desktops are signed in by _team)


def _named(desk, object_id, sub):
    return [(c["id"] == object_id, c.get("below_refused_folder") == sub) for c in desk.get_pull_conflicts()]


def _sync(desk, rounds=3):
    for _ in range(rounds):
        assert desk.push()["conflicts"] == []
        desk.pull()


def _edit_conflicts(url, db, t, only_sub):
    laptop = t["laptop"]
    _forge_move(db, t, only_sub=only_sub)
    if only_sub:  # the server serves its x with the refused Sub: held back below it
        counter = db._storage["commit_counter"][0]
        _server_object(db, t["x"])["commit_seq"] = counter["next_seq"]
        counter["next_seq"] += 1
    desk = _client(laptop, url)
    desk.pull()
    assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t["sub"],))[0] == t["fin"]
    laptop.update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    for _ in range(2):  # refused on every push: named each time
        assert [c["id"] for c in desk.push()["conflicts"]] == [t["x"]]
        assert _named(desk, t["x"], t["sub"]) == [(True, True)]
        desk.pull()
    return desk


@pytest.mark.parametrize("only_sub", [False, True])
def test_keep_local_puts_the_folder_back_and_the_edit_ends_saved_in_fin(server, tmp_path, only_sub):  # noqa: F811
    """Red on the parent: get_pull_conflicts() named nothing (and resolve
    raised KeyError), the edit conflicted on every push."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    desk = _edit_conflicts(url, db, t, only_sub)
    desk.resolve_conflict(t["x"], "local")
    desk.push()  # Sub back in Fin first; x goes on top (on Carol's refused x when forged)
    desk.pull()
    _sync(desk)
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, t["x"])
    x_row, sub_row = _server_object(db, t["x"]), _server_object(db, t["sub"])
    assert x_row["signature_user_id"] == admin_id and _server_entry_dek(db, t["x"]) == _key_of(laptop, t["fin"])
    assert sub_row["parent_ref"] == t["fin"] and sub_row["signature_user_id"] == admin_id, sub_row
    assert _reads(t["alice"], url, t["x"]) == "desk-edit"
    assert _reads(t["bob"], url, t["x"]) != "desk-edit"


def test_keep_server_takes_back_the_copy_the_edit_was_made_on(server, tmp_path):  # noqa: F811
    """Only Sub forged: the server's x is the copy the edit was made on."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    before = dict(_server_object(db, t["x"]))
    desk = _edit_conflicts(url, db, t, only_sub=True)
    desk.resolve_conflict(t["x"], "server")
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, t["x"])
    assert [f["value"] for f in laptop.read_entry(t["x"])["fields"]] == ["v1"]
    _sync(desk)
    assert desk.get_pull_conflicts() == []
    assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t["sub"],))[0] == t["fin"]
    assert _server_object(db, t["x"])["payload_hash"] == before["payload_hash"]


def test_keep_server_takes_no_refused_copy(server, tmp_path):  # noqa: F811
    """x forged too: the server's x is Carol's copy the log refused; nothing
    of it is taken (it would follow Carol's tree). Review 7 B2: the change is
    dropped, after the vault is saved to a file, and x goes back to the copy
    this device held when the edit was queued (before, the refusal named
    only --keep local, and for a member who may not write where the server
    holds x the server refused that for good). Nothing is sent."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _edit_conflicts(url, db, t, only_sub=False)
    # As any conflict: not while the change is part of a re-key still pending.
    with oplock.exclusive(laptop.db.path):  # INV-6
        pending_states.set_rekey_batch(laptop.db, {"object_ids": [t["x"]]})
    for keep in ("local", "server"):
        with pytest.raises(RuntimeError, match="pending re-key"):
            desk.resolve_conflict(t["x"], keep)
    with oplock.exclusive(laptop.db.path):
        pending_states.clear_rekey_batch(laptop.db)
    assert _named(desk, t["x"], t["sub"]) == [(True, True)] and outbox.has_write(laptop.db, t["x"])
    carols = dict(_server_object(db, t["x"]))
    saved = desk.resolve_conflict(t["x"], "server")
    assert saved and Path(saved).is_file(), saved
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, t["x"])
    assert [f["value"] for f in laptop.read_entry(t["x"])["fields"]] == ["v1"]
    _sync(desk)
    assert desk.get_pull_conflicts() == []
    assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t["sub"],))[0] == t["fin"]
    assert _server_object(db, t["x"])["payload_hash"] == carols["payload_hash"]


@pytest.mark.parametrize("only_sub", [False, True])
def test_keep_server_without_the_copy_held(server, tmp_path, only_sub):  # noqa: F811
    """A change queued by an older Sezam holds no copy it was made on
    (queued_base.py). Only Sub forged: the server's x held back below Sub is
    that copy and is taken. x forged too: nothing is taken (Carol's x would
    follow her tree), nothing changes, and the refusal names the resync."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _edit_conflicts(url, db, t, only_sub=only_sub)
    with oplock.exclusive(laptop.db.path):
        laptop.db.execute("DELETE FROM vault_meta WHERE key = ?", (queued_base.PREFIX + t["x"],))
    if only_sub:
        desk.resolve_conflict(t["x"], "server")
        assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, t["x"])
        assert [f["value"] for f in laptop.read_entry(t["x"])["fields"]] == ["v1"]
        _sync(desk)
    else:
        with pytest.raises(RuntimeError, match="full-resync"):
            desk.resolve_conflict(t["x"], "server")
        assert _named(desk, t["x"], t["sub"]) == [(True, True)] and outbox.has_write(laptop.db, t["x"])
        assert [f["value"] for f in laptop.read_entry(t["x"])["fields"]] == ["desk-edit"]


def test_a_change_no_longer_queued_is_no_conflict(server, tmp_path):  # noqa: F811
    """A change no longer queued (any other way out) is no conflict any more."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _edit_conflicts(url, db, t, only_sub=False)
    with oplock.exclusive(laptop.db.path):
        outbox.drop_write(laptop.db, t["x"])
    assert desk.get_pull_conflicts() == []


@pytest.mark.parametrize("keep", ["local", "server"])
def test_a_new_item_below_a_forged_folder_move(server, tmp_path, keep):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    _forge_move(db, t, only_sub=True)
    desk = _client(laptop, url)
    desk.pull()
    new = laptop.create_entry(t["sub"], "n", [{"key": "password", "value": "new", "sensitive": True}])
    for _ in range(2):
        assert [c["id"] for c in desk.push()["conflicts"]] == [new]
        assert _named(desk, new, t["sub"]) == [(True, True)]
        desk.pull()
    desk.resolve_conflict(new, keep)
    _sync(desk)
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, new)
    rows = [o for o in db._storage["vault_objects"] if o["id"] == new]
    if keep == "local":
        assert rows and rows[0]["signature_user_id"] == admin_id and rows[0]["parent_ref"] == t["sub"], rows
        assert _server_entry_dek(db, new) == _key_of(laptop, t["fin"])
        assert _server_object(db, t["sub"])["parent_ref"] == t["fin"]
        assert _reads(t["alice"], url, new) == "new"
        assert _reads(t["bob"], url, new) != "new"
    else:
        assert not rows, rows
        assert laptop.db.fetchone("SELECT is_deleted FROM entries WHERE id = ?", (new,))[0] == 1
