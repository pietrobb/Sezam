"""phone-demote review 1 B1/B2: what a member did while she could write in a
team folder, then made a reader of it, is followed on every device - a move
out of the folder and a deletion too, not only a live copy.

Ops is a second team folder (Alice writes, Carol reads). Alice moves x2 from
Fin/S2 to Ops while she writes Fin; the admin then makes her a reader of Fin.
Nothing is forged. A pulled copy's move out of a team folder was judged by
today's access on the folder the device's held copy is in (rules::
move_refusal asked may_write), so a device that still held x2 in Fin refused
Alice's move and every later version of x2:

- Alice's phone kept x2 at S2 after the demotion, also after its full
  resync; once she edited x2 in Ops and the downgrade's re-key replaced Fin's
  key, x2 was gone from her phone for good;
- Carol's delta pull skipped the move and every later version (she kept v1
  in Fin); her full resync, inside the window or after the re-key, deleted
  x2 (only a second one brought it back).

Now a pulled move is judged as a pulled copy is (wrote_there: a writer lowered
while the folder's key is current), and leaving a held copy that is no part
of the folder any more (under its replaced key generation) removes nothing
from it. A reader's move out of the folder under its current key is still
refused, in the window and after the re-key. The deletion half (B2): Alice
deletes x2 while she writes Fin; a device that pulls the deletion only after
the demotion follows it.
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.vault.revocation import push_with_queued_revocations
from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_demoted_writer_keeps_her_items import _make_reader, _root_key_for, _value
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of
from tests.test_rekey_rebase_review8 import _server_object


def _team(url, tmp_path):
    """Fin and Ops (Alice writes both, Carol reads both); Alice's S2 and x2 in Fin."""
    laptop = _vault(tmp_path / "laptop", "admin")
    fin = laptop.create_node("Fin")
    ops = laptop.create_node("Ops")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    carol_id, carol = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    for folder in (fin, ops):
        _share_with_logged_member(url, laptop, alice_id, folder, "write")
        _share_with_logged_member(url, laptop, carol_id, folder, "read")
    _client(alice, url).pull()
    s2 = alice.create_node("S2", parent_id=fin)
    x2 = alice.create_entry(s2, "x2", [{"key": "password", "value": "a1", "sensitive": True}])
    accepted = {a["id"] for a in _client(alice, url).push()["accepted"]}
    assert {s2, x2} <= accepted, accepted
    return {"laptop": laptop, "alice": alice, "alice_id": alice_id, "carol": carol, "carol_id": carol_id,
            "fin": fin, "ops": ops, "s2": s2, "x2": x2}


def _edit(t, url, value):
    t["alice"].update_entry(t["x2"], fields=[{"key": "password", "value": value, "sensitive": True}])
    assert t["x2"] in {a["id"] for a in _client(t["alice"], url).push()["accepted"]}, value


def _move_to_ops(t, url):
    t["alice"].move_entry(t["x2"], t["ops"])
    assert t["x2"] in {a["id"] for a in _client(t["alice"], url).push()["accepted"]}


def _rekey(t, url):
    laptop = t["laptop"]
    old = _key_of(laptop, t["fin"])
    push_with_queued_revocations(laptop, _client(laptop, url))
    assert _key_of(laptop, t["fin"]) != old, "the downgrade's re-key was not made"


def _where(vault, oid):
    row = vault.db.fetchone("SELECT node_id FROM entries WHERE id = ? AND is_deleted = 0", (oid,))
    return (row[0] if row else None), _value(vault, oid)


def _on_the_phone(r, t, value, step):
    assert r["error"] is None, (step, r)
    view = r["view"]
    shown = [(e.get("parent"), e.get("value")) for e in view["entries"] if e["id"] == t["x2"]]
    assert shown == [(t["ops"], value)], (step, shown)
    assert not view["dirty"] and not view["conflicts"], (step, view)


def _phone(db, t, url, tmp_path):
    _root_key_for(db, t, url, t["alice"])
    phone = PhoneDevice(url, tmp_path / "phone")
    assert phone.do("connect", username="alice", password=PASSWORD)["error"] is None
    before = phone.do("pull")
    assert [e["parent"] for e in before["view"]["entries"] if e["id"] == t["x2"]] == [t["s2"]], before
    return phone


def test_her_phone_follows_the_move_she_made_before_she_was_made_a_reader(server, tmp_path):  # noqa: F811
    """Red on 9515b95: after the demotion the phone kept x2 at S2 (pull and
    full resync); after her edit in Ops and the re-key x2 was gone from it."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(db, t, url, tmp_path)
    try:
        _move_to_ops(t, url)
        _make_reader(t, url)
        for step in ("pull", "full_resync"):
            _on_the_phone(phone.do(step), t, "a1", step)
        _edit(t, url, "a5")
        _rekey(t, url)
        for step in ("pull", "full_resync", "sync"):
            _on_the_phone(phone.do(step), t, "a5", f"after the re-key: {step}")
    finally:
        phone.close()


def test_a_phone_that_pulls_only_after_the_rekey_follows_the_move(server, tmp_path):  # noqa: F811
    """Red on 9515b95: the phone still held x2 at S2 under Fin's replaced key
    and refused the move (Alice is no writer of Fin any more): x2 was gone."""
    url, db = server
    t = _team(url, tmp_path)
    phone = _phone(db, t, url, tmp_path)
    try:
        _move_to_ops(t, url)
        _make_reader(t, url)
        _edit(t, url, "a5")
        _rekey(t, url)
        for step in ("pull", "full_resync"):
            _on_the_phone(phone.do(step), t, "a5", step)
    finally:
        phone.close()


def test_carol_follows_the_move_in_the_window_and_after_the_rekey(server, tmp_path):  # noqa: F811
    """Red on 9515b95: Carol's delta pull skipped the move and every later
    version (x2 v1 'a1' stayed in Fin); her full resync deleted x2."""
    url, db = server
    t = _team(url, tmp_path)
    carol = _client(t["carol"], url)
    carol.pull()
    assert _where(t["carol"], t["x2"]) == (t["s2"], "a1")
    _move_to_ops(t, url)
    _edit(t, url, "a2")
    _make_reader(t, url)
    carol.pull()
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a2")
    carol.full_resync(confirmed=True)
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a2")
    _rekey(t, url)
    _edit(t, url, "a3")
    carol.pull()
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a3")
    carol.full_resync(confirmed=True)
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a3")


def test_carol_pulling_only_after_the_rekey_follows_the_move(server, tmp_path):  # noqa: F811
    """Red on 9515b95: Carol held x2 in Fin under its replaced key; her pull
    skipped the move and her first full resync deleted x2."""
    url, db = server
    t = _team(url, tmp_path)
    carol = _client(t["carol"], url)
    carol.pull()
    _move_to_ops(t, url)
    _make_reader(t, url)
    _rekey(t, url)
    _edit(t, url, "a3")
    carol.pull()
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a3")
    carol.full_resync(confirmed=True)
    assert _where(t["carol"], t["x2"]) == (t["ops"], "a3")


def test_a_deletion_she_made_before_she_was_made_a_reader_is_followed(server, tmp_path):  # noqa: F811
    """B2 (red on 94d4098, the parent's parent): Carol and Alice's phone pull
    Alice's deletion of x2 only after the demotion; both follow it."""
    url, db = server
    t = _team(url, tmp_path)
    carol = _client(t["carol"], url)
    carol.pull()
    phone = _phone(db, t, url, tmp_path)
    try:
        t["alice"].delete_entry(t["x2"])
        assert t["x2"] in {a["id"] for a in _client(t["alice"], url).push()["accepted"]}
        _make_reader(t, url)
        r = phone.do("pull")
        assert r["error"] is None and t["x2"] not in {e["id"] for e in r["view"]["entries"]}, r
        assert not r["view"]["dirty"] and not r["view"]["conflicts"], r
    finally:
        phone.close()
    carol.pull()
    assert _where(t["carol"], t["x2"])[0] is None
    carol.full_resync(confirmed=True)
    assert _where(t["carol"], t["x2"])[0] is None


def test_a_readers_move_out_of_the_folder_stays_refused(server, tmp_path):  # noqa: F811
    """Guard: Carol (a reader of Fin, of Ops too) signs x2 one version up in
    Ops, sealed with Ops' key, and the server serves it: the admin's pull
    refuses it while Fin waits for the re-key and once Fin has its next key
    (x2 under Fin's current key is part of Fin)."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _client(laptop, url)
    desk.pull()
    _make_reader(t, url)
    ops_dek = _key_of(laptop, t["ops"])
    ops_key = bytes(laptop.dek_mgr.unlock_dek(ops_dek))
    for phase in ("window", "rekeyed"):
        if phase == "rekeyed":
            _rekey(t, url)
            desk.pull()
        fin_dek = _key_of(laptop, t["fin"])
        fin_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek))
        row = copy.deepcopy(_server_object(db, t["x2"]))
        _forge(db, t["carol"], t["carol_id"], row, fin_key, ops_key, ops_dek, t["ops"])
        pulled = desk.pull()
        assert pulled.get("skipped", 0) >= 1, (phase, pulled)
        assert _where(laptop, t["x2"]) == (t["s2"], "a1"), phase
        # The server's own copy again, for the admin's re-key.
        _server_object(db, t["x2"]).update(row)


def test_her_move_out_of_the_folder_after_she_was_made_a_reader_is_refused(server, tmp_path):  # noqa: F811
    """Guard: once a reader of Fin, Alice's move of x2 from Fin to Ops (a push)
    is not taken: the server keeps x2 in Fin, at her version from before."""
    url, db = server
    t = _team(url, tmp_path)
    _make_reader(t, url)
    mine = _client(t["alice"], url)
    mine.pull()
    before = copy.deepcopy(_server_object(db, t["x2"]))
    try:
        t["alice"].move_entry(t["x2"], t["ops"])
        queued = True
    except Exception:  # noqa: BLE001  (refused before it is queued: just as good)
        queued = False
    if queued:
        result = mine.push()
        assert t["x2"] not in {a["id"] for a in result["accepted"]}, result
    row = _server_object(db, t["x2"])
    assert (row["parent_ref"], row["version"]) == (t["s2"], before["version"]), row
