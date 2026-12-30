"""web-p7 review 3 B1, B3, B4, B5 (OPERATOR RULE, real server): the phone's
conflict below a copy the pulls refused.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read);
Fin/Sub (no key of its own) holds x. The phone is the unmodified app
services (tests/phone_device.py).

* B1: two changes below one refused folder and one 'Keep my changes'. The
  first Keep put Sub back; for the second, Sub no longer counted as refused
  and the change was rebased on a server copy given by version only, which
  the server refuses (426) for the whole request: every later Sync failed
  and nothing was sent. And no Keep queues a rebase without a hash.
* B3: Carol re-signs x in place (no folder above refused): the phone's edit
  conflicted on every push and nothing named it. Kept and refused once
  more, it does not stop the pulls.
* B4: 'Use the server's version' of an honest edit (the admin's laptop)
  below a folder Carol re-signed in place raised KeepMineRequired, and Keep,
  the only choice left, overwrote the laptop's edit. The pull judged copies
  in the tree after it, refused copies included; it judges them in the tree
  of the copies taken now, and a copy it took and held aside is taken.
* B5: a folder put back that the log does not let this account write: Keep
  is refused, named, and nothing is queued or sent; the way out is the
  full resync (the change into the export file).
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault.revocation import grant_member
from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_phone_conflict_below_refused_folder import _parent, _phone, _saved_in_fin, _value
from tests.test_r13_phone_state_hash_queued_change import _honest, _Refusing
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object


def _fin_key(t):
    laptop = t["laptop"]
    dek = _key_of(laptop, t["fin"])
    return dek, bytes(laptop.dek_mgr.unlock_dek(dek))


def _forge_in_place(db, t, oid, parent):
    """Carol (Fin read) re-signs `oid` one version up, same parent, Fin's key."""
    dek, key = _fin_key(t)
    _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, oid)), key, key, dek, parent)


def _admin(t):
    return t["laptop"].db.get_meta("user_id")


@pytest.mark.parametrize("only_sub", [False, True], ids=["x_and_y_forged", "only_sub"])
def test_two_changes_below_the_forged_move_and_one_keep_end_saved(server, tmp_path, only_sub):  # noqa: F811
    """Red on the parent: from the Keep on, every Sync failed with HTTP 426
    and nothing was sent (x, y and the folder put back stayed queued)."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    y = laptop.create_entry(t["sub"], "y", [{"key": "password", "value": "y1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    phone = _phone(url, tmp_path, db, t, only_sub)
    try:
        if not only_sub:
            ops_dek = _key_of(laptop, t["ops"])
            _, fin_key = _fin_key(t)
            ops_key = bytes(laptop.dek_mgr.unlock_dek(ops_dek))
            _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, y)), fin_key, ops_key,
                   ops_dek, t["sub"])
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        assert phone.do("edit_entry", id=y, name="y", value="phone-edit-y")["error"] is None
        for _ in range(2):
            phone.do("push")
            r = phone.do("pull")
            assert r["error"] is None, r
        assert sorted(r["view"]["conflicts"]) == sorted([t["x"], y]), r["view"]
        r = phone.do("sync", keep="mine")  # the dialog keeps both, one by one
        assert "426" not in str(r["error"]), r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [], r
        assert _value(r["view"], y) == "phone-edit-y" and _parent(r["view"], t["sub"]) == t["fin"]
    finally:
        phone.close()
    _saved_in_fin(db, t, url, t["x"], "phone-edit")
    row = _server_object(db, y)
    assert row["signature_user_id"] == _admin(t) and _server_entry_dek(db, y) == _key_of(laptop, t["fin"])
    assert _reads(t["alice"], url, y) == "phone-edit-y"
    assert _reads(t["bob"], url, y) != "phone-edit-y"


def test_a_keep_never_rebases_on_a_server_copy_it_holds_no_hash_of(server, tmp_path):  # noqa: F811
    """An honest conflict (the laptop edited x too); the dialog's Keep comes
    with a server version the phone holds no copy of (a later pull held
    another aside meanwhile). Red on the parent: the edit was rebased on that
    version with no hash, and the server refused every later push (426):
    the phone's new item never went out."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    phone = _honest(url, tmp_path)
    try:
        _client(laptop, url).pull()
        laptop.update_entry(t["x"], fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
        assert _client(laptop, url).push()["conflicts"] == []
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        phone.do("push")  # a conflict
        r = phone.do("pull")  # the laptop's copy held aside
        assert r["view"]["conflicts"] == [t["x"]], r["view"]
        r = phone.do("keep", id=t["x"], server_version=7)
        assert r["error"] == "not kept", r
        r = phone.do("create_entry", parent=t["fin"], name="other", value="o")
        assert r["error"] is None, r
        [new] = [d for d in r["view"]["dirty"] if d != t["x"]]
        r = phone.do("push")
        assert "426" not in str(r["error"]), r
        assert r["view"]["dirty"] == [t["x"]], r["view"]  # the new item went out
        r = phone.do("sync", keep="mine")
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    assert _server_object(db, new)["signature_user_id"] == _admin(t)
    assert _reads(t["alice"], url, t["x"]) == "phone-edit"


@pytest.mark.parametrize("order", ["edit_first", "pull_first"])
def test_an_item_forged_in_place_is_a_conflict_keep_ends_saved(server, tmp_path, order):  # noqa: F811
    """Carol re-signs x in place; the log refuses it and no folder above is
    refused. Red on the parent: the edit conflicted on every push, nothing
    named it (edit first), or every Sync said STATE MISMATCH (pull first)."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _honest(url, tmp_path)
    try:
        _forge_in_place(db, t, t["x"], t["sub"])
        if order == "pull_first":
            r = phone.do("pull")
            assert r["error"] is None and _value(r["view"], t["x"]) == "v1", r
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        shown = []
        for _ in range(3):
            # The server's x is Carol's copy the log refused; Keep builds on it.
            r = phone.do("sync", keep="mine")
            assert "MISMATCH" not in str(r["error"]), r
            shown.append(r["pulled_conflicts"])
            if r["view"]["dirty"] == []:
                break
        assert [t["x"]] in shown, shown  # the app's dialog is given it
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [], r
        assert _value(r["view"], t["x"]) == "phone-edit"
    finally:
        phone.close()
    row = _server_object(db, t["x"])
    assert row["signature_user_id"] == _admin(t) and row["parent_ref"] == t["sub"], row
    assert _server_entry_dek(db, t["x"]) == _key_of(t["laptop"], t["fin"])
    assert _reads(t["alice"], url, t["x"]) == "phone-edit"


def test_a_change_kept_on_a_refused_copy_that_does_not_go_out_stops_no_pull(server, tmp_path, monkeypatch):  # noqa: F811
    """Carol re-signs x in place, and the user keeps the phone's edit: it
    builds on her copy now. Then the server refuses it a few times. A pull
    that finds nothing new passes all the same (counted with its new base,
    the vault looked changed: STATE MISMATCH on every Sync), and once the
    server takes the edit it is saved."""
    url, db = server
    t = _team(url, tmp_path)
    refusing = _Refusing(monkeypatch)
    phone = _honest(url, tmp_path)
    try:
        _forge_in_place(db, t, t["x"], t["sub"])
        assert phone.do("pull")["error"] is None
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        r = phone.do("push")  # refused: the server's x is Carol's
        assert r["view"]["conflicts"] == [t["x"]], r
        assert phone.do("keep", id=t["x"], server_version=_server_object(db, t["x"])["version"])["error"] is None
        refusing.on = True
        for _ in range(2):
            r = phone.do("sync", keep="mine")
            assert r["error"] == f"push: {t['x']}: refused by this server", r
            r = phone.do("pull")
            assert r["error"] is None and r["view"]["dirty"] == [t["x"]], r
        refusing.on = False
        r = phone.do("sync", keep="mine")
        assert r["error"] is None and r["view"]["dirty"] == [], r
    finally:
        phone.close()
    assert _server_object(db, t["x"])["signature_user_id"] == _admin(t)
    assert _reads(t["alice"], url, t["x"]) == "phone-edit"


@pytest.mark.parametrize("keep", ["server", "mine"])
def test_an_honest_edit_below_a_folder_refused_in_place_is_a_conflict_either_way(server, tmp_path, keep):  # noqa: F811
    """Carol re-signs Sub in place (the log refuses it); then the admin's
    laptop edits x (accepted, Fin's key) and the phone edits x. The pull
    takes the laptop's copy and holds it aside. Red on the parent: 'Use the
    server's version' raised KeepMineRequired, and Keep, the only choice
    left, overwrote the laptop's edit. Now 'Use the server's version' takes
    the laptop's copy; Keep builds on it (and puts Sub back)."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    phone = _honest(url, tmp_path)
    try:
        _forge_in_place(db, t, t["sub"], t["fin"])
        assert phone.do("pull")["error"] is None
        _client(laptop, url).pull()
        laptop.update_entry(t["x"], fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
        assert _client(laptop, url).push()["conflicts"] == []
        assert phone.do("edit_entry", id=t["x"], name="x", value="phone-edit")["error"] is None
        r = phone.do("sync", keep=keep)
        assert r["pulled_conflicts"] == [t["x"]], r
        assert "KeepMineRequired" not in str(r["error"]), r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
        r = phone.do("sync")
        want = "laptop-edit" if keep == "server" else "phone-edit"
        assert r["error"] is None and _value(r["view"], t["x"]) == want, r
    finally:
        phone.close()
    row = _server_object(db, t["x"])
    assert row["version"] == (2 if keep == "server" else 3) and row["signature_user_id"] == _admin(t), row
    assert _server_entry_dek(db, t["x"]) == _key_of(laptop, t["fin"])
    assert _reads(t["bob"], url, t["x"]) != want


@pytest.mark.parametrize("keep", ["mine", "server"])
def test_carols_x_is_not_taken_when_the_phone_deleted_x(server, tmp_path, keep):  # noqa: F811
    """The phone deletes x; Carol forges Sub's move and x under Ops's key.
    With no live x held, her x was judged in the tree after the pull (Sub in
    Ops, where she writes) and held aside as a conflict. Judged in the tree
    taken, it is refused: nothing of it is taken. Keep sends the delete on
    top of it; 'Use the server's version' (review 7 B1) drops the delete and
    x is back as the phone held it, not Carol's."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(url, tmp_path, db, t, only_sub=False)
    try:
        assert phone.do("delete_entry", id=t["x"])["error"] is None
        phone.do("push")
        r = phone.do("pull")
        assert r["error"] is None, r
        assert r["view"]["dirty"] == [t["x"]] and _value(r["view"], t["x"]) is None, r["view"]
        carols = dict(_server_object(db, t["x"]))
        r = phone.do("sync", keep=keep)
        r = phone.do("sync", keep=keep)
        assert r["error"] is None and r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r
        assert _value(r["view"], t["x"]) == (None if keep == "mine" else "v1")
    finally:
        phone.close()
    row = _server_object(db, t["x"])
    if keep == "mine":
        assert row["is_deleted"] and row["signature_user_id"] == _admin(t), row
    else:
        assert row["payload_hash"] == carols["payload_hash"], row


def _alice_folder(t, url):
    """Alice (Fin write) makes S2 in Fin and x2 in it (hers: she may write
    there; the admin's Sub is owner-only), pushed."""
    alice = t["alice"]
    _client(alice, url).pull()
    s2 = alice.create_node("S2", parent_id=t["fin"])
    x2 = alice.create_entry(s2, "x2", [{"key": "password", "value": "a1", "sensitive": True}])
    _pushed(alice, url, s2, x2)
    return s2, x2


def _pushed(member, url, *ids):
    """`ids` accepted (a member's audit records are the admin's to send)."""
    accepted = {a["id"] for a in _client(member, url).push()["accepted"]}
    assert set(ids) <= accepted, (ids, accepted)


def _forge_move_of(db, t, oid):
    """Carol's copy of folder `oid` moved into Ops, under Ops's key."""
    laptop = t["laptop"]
    ops_dek = _key_of(laptop, t["ops"])
    _, fin_key = _fin_key(t)
    ops_key = bytes(laptop.dek_mgr.unlock_dek(ops_dek))
    _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, oid)), fin_key, ops_key, ops_dek,
           t["ops"])


def test_an_honest_item_pulled_with_the_forged_move_is_taken(server, tmp_path):  # noqa: F811
    """Alice adds z to her folder S2 in Fin, then Carol forges S2's move
    into Ops; the phone pulls both at once. Judged in the tree after the
    pull, Alice's z under Fin's key landed in Ops (where she may not write)
    and was refused too: the phone never showed it. Judged in the tree taken
    (S2 in Fin), it is Alice's honest item."""
    url, db = server
    t = _team(url, tmp_path)
    s2, _x2 = _alice_folder(t, url)
    phone = _honest(url, tmp_path)
    try:
        alice = t["alice"]
        z = alice.create_entry(s2, "z", [{"key": "password", "value": "alice-z", "sensitive": True}])
        _pushed(alice, url, z)
        _forge_move_of(db, t, s2)
        r = phone.do("pull")
        assert r["error"] is None, r
        assert _parent(r["view"], s2) == t["fin"], r["view"]["nodes"]
        assert _value(r["view"], z) == "alice-z", r["view"]["entries"]
        assert r["view"]["dirty"] == [], r["view"]
    finally:
        phone.close()


def _root_key_for(db, t, url, member):
    """The admin's root key for `member` (as tests/test_team_log_phone.py's
    test_phone_unconfirmed_team_writes_preserve_queue): the phone walks a
    write's folders up to the root, and Fin hangs below the admin's root."""
    from sezam.crypto.aead import encrypt_dek_wrap
    from sezam.models import ulid_to_bytes

    laptop = t["laptop"]
    root_key, raw_key = laptop.dek_mgr.get_dek_for_node(laptop.db.get_meta("root_node_id"))
    root_row = _server_object(db, root_key)
    payload = encrypt_dek_wrap(raw_key, member.dek_mgr._kek, ulid_to_bytes(member.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = _client(laptop, url)._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))


def test_keep_refused_by_the_write_rule_queues_nothing_and_names_no_keep(server, tmp_path):  # noqa: F811
    """Alice's phone: Carol's forged move of Alice's S2 pulled, her edit of
    x2 conflicts (named), then the admin lets her only read Fin. Keep would
    re-sign S2, which the log no longer lets her write: refused, named,
    nothing queued or sent. 'Use the server's version' then leaves it to
    the full resync (Keep is no way out). Red on the parent: 'Use the
    server's version' raised KeepMineRequired, which names the Keep the log
    refuses."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    alice_id = t["alice"].db.get_meta("user_id")
    s2, x2 = _alice_folder(t, url)
    _root_key_for(db, t, url, t["alice"])
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="alice", password=PASSWORD)["error"] is None
        assert phone.do("pull")["error"] is None
        _forge_move_of(db, t, s2)
        r = phone.do("pull")
        assert r["error"] is None and _parent(r["view"], s2) == t["fin"], r
        assert phone.do("edit_entry", id=x2, name="x2", value="alice-phone")["error"] is None
        r = phone.do("push")
        assert r["error"], r
        r = phone.do("pull")
        assert r["error"] is None and r["view"]["conflicts"] == [x2], r
        grant_member(laptop, _client(laptop, url), alice_id, t["fin"], "read", confirm_fingerprint=lambda fp: True)
        r = phone.do("sync", keep="mine")
        assert r["error"] and "TeamLogRefused" in r["error"], r
        assert r["view"]["dirty"] == [x2], r["view"]  # S2 is not queued
        s2_row = _server_object(db, s2)
        assert s2_row["signature_user_id"] == t["carol_id"] and s2_row["parent_ref"] == t["ops"], s2_row
        r = phone.do("sync", keep="server")
        # Review 7 B3: the change is dropped (the user's choice, exported
        # first). Before, it was left unresolved on every Sync for good.
        assert x2 in r["resolved"], r
        assert r["view"]["dirty"] == [] and r["view"]["conflicts"] == [], r["view"]
    finally:
        phone.close()
    s2_row = _server_object(db, s2)
    assert s2_row["signature_user_id"] == t["carol_id"] and s2_row["parent_ref"] == t["ops"], s2_row
    assert _server_object(db, x2)["version"] == 1
