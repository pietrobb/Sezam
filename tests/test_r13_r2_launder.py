"""R13 r2-launder: a member's forged move and the admin's new device (D4 (2)).

Carol writes in Ops and works with the server. It serves Fin's folder Sub one
version up in Ops, signed by Carol. A device with no earlier copy of Sub takes
it, and its next re-key or edit of Sub signs it: from then on the move is the
admin's own on every device. Red on bfc33ec, each on a real server:

- the honest laptop that wrote item x in Sub followed the move and sealed x
  under Ops's key: Bob, an Ops reader never in Fin, read it (Carol needs no
  access to Fin for that); so did the next edit of x on an open page;
- the removal of Carol by the new device left x on the key it replaced: no
  new device read it again;
- a copy of x whose name is sealed with Ops's key and whose fields are the
  original ones, under Fin's: the page opened both and its re-key or edit
  gave Bob the password; the desktop could not finish the removal;
- the admin's own folder, moved into Ops the same way: the admin's laptop
  sealed all of it under Ops's key with its next pull.

What a new device cannot tell (Carol, a Fin reader, sealed x again under Ops's
key herself) has a way back: the last test.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from sezam import cli, key_vouchers
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from sezam.vault import misplaced, revocation, trash
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_d15_sa_web_lost_rekey import _sealed_with
from tests.test_r13_web_rebase_over_a_forged_move import OFFLINE, _forge, _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab

EDIT = [{"key": "password", "value": "v2", "sensitive": True}]


def _team(url, tmp_path, carol_in_fin=True):
    """Fin (Alice writes; Carol reads or is not in it), Ops (Carol writes, Bob
    reads), Fin/Sub with x, and the admin's own folder Mine with s."""
    laptop = _vault(tmp_path / "laptop", "admin")
    t = {"laptop": laptop, "ops": laptop.create_node("Ops"), "fin": laptop.create_node("Fin")}
    cli._server_connect_flow(url, laptop, PASSWORD)
    for name in ("alice", "bob", "carol"):
        t[f"{name}_id"], t[name] = _logged_member(url, tmp_path, laptop, name, keep=True)
    _share_with_logged_member(url, laptop, t["alice_id"], t["fin"], "write")
    if carol_in_fin:
        _share_with_logged_member(url, laptop, t["carol_id"], t["fin"], "read")
    _share_with_logged_member(url, laptop, t["carol_id"], t["ops"], "write")
    _share_with_logged_member(url, laptop, t["bob_id"], t["ops"], "read")
    t["sub"] = laptop.create_node("Sub", parent_id=t["fin"])
    t["x"] = laptop.create_entry(t["sub"], "x", [{"key": "password", "value": "v1", "sensitive": True}])
    t["mine"] = laptop.create_node("Mine")
    t["s"] = laptop.create_entry(t["mine"], "s", [{"key": "password", "value": "own", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    t["admin_id"] = laptop.db.get_meta("user_id")
    for member in ("alice", "bob", "carol"):
        _client(t[member], url).pull()
    return t


def _forge_folder(db, t, folder):
    """Carol's copy of ``folder``, one version up below Ops, under Ops's key."""
    row, dek = copy.deepcopy(_server_object(db, folder)), t["laptop"].dek_mgr.unlock_dek
    ops_dek = _key_of(t["laptop"], t["ops"])
    named = bytes(row["payload"])[3:29].decode()
    _forge(db, t["carol"], t["carol_id"], row, bytes(dek(named)), bytes(dek(ops_dek)), ops_dek, t["ops"])


def _forge_x(db, t):
    """Carol, a Fin reader, seals x again under Ops's key."""
    dek, ops_dek = t["laptop"].dek_mgr.unlock_dek, _key_of(t["laptop"], t["ops"])
    row = copy.deepcopy(_server_object(db, t["x"]))
    _forge(db, t["carol"], t["carol_id"], row, bytes(dek(_sealed_with(row))), bytes(dek(ops_dek)), ops_dek, t["sub"])


def _split(db, t, item):
    """The server's copy of ``item`` at its version, in Ops, signed by Carol:
    a name she made under Ops's key before the fields as they are."""
    row, ops_dek = _server_object(db, item), _key_of(t["laptop"], t["ops"])
    payload = bytes(row["payload"])
    fields = payload[4 + int.from_bytes(payload[:4], "big"):]
    name = encrypt(json.dumps({"name": "gift"}).encode(), bytes(t["laptop"].dek_mgr.unlock_dek(ops_dek)),
                   ulid_to_bytes(ops_dek), ulid_to_bytes(item), version=row["version"], blob_kind=BlobKind.ENTRY_META)
    forged = len(name).to_bytes(4, "big") + name + fields
    digest = hashlib.sha256(forged).hexdigest()
    signature = t["carol"].keypair.to_nacl_signing_key().sign(
        key_vouchers.signed_message(item, "entry", t["ops"], None, 0, row["version"], digest)).signature
    row.update(payload=forged, payload_hash=digest, parent_ref=t["ops"], signature_user_id=t["carol_id"],
               client_signature=(signature if isinstance(row["client_signature"], (bytes, bytearray))
                                 else signature.hex()))


def _new_desktop(url, tmp_path, name="new"):
    vault = _vault(tmp_path / name, "admin")
    cli._server_connect_flow(url, vault, PASSWORD)
    client = _client(vault, url)
    client.pull()
    return vault, client


def _page(url, tmp_path, name="page"):
    tab = WebTab(url, tmp_path / f"{name}.log")
    answer = tab.do("login", username="admin", password=PASSWORD)
    assert answer["error"] is None, answer
    return tab


def _signed_by_a_new_device(db, t, url, tmp_path, folder):
    """The admin renames ``folder`` on a new device: the forged move is his."""
    vault, client = _new_desktop(url, tmp_path, "renames")
    vault.rename_node(folder, "Renamed")
    assert client.push()["conflicts"] == []
    row = _server_object(db, folder)
    assert (row["parent_ref"], row["signature_user_id"]) == (t["ops"], t["admin_id"])


def _remove_carol(url, tmp_path, t, device):
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        finally:
            tab.kill()
    else:
        vault, client = _new_desktop(url, tmp_path)
        assert revocation.revoke_member(vault, client, t["carol_id"]) >= 1
        assert client.push()["conflicts"] == []


def _fin_reads(t, url, tmp_path, value):
    """Alice and the admin's next new device read x, Bob does not."""
    assert _reads(t["alice"], url, t["x"]) == value
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, t["x"]) == value
    assert _reads(t["bob"], url, t["x"]).startswith("<")


@pytest.mark.parametrize("device", ["web", "desktop"])
def test_the_removal_by_a_new_device_keeps_the_items_of_fin(server, tmp_path, device):  # noqa: F811
    """Red on bfc33ec: x stayed under Fin's replaced key inside Ops."""
    url, db = server
    t = _team(url, tmp_path)
    _forge_folder(db, t, t["sub"])
    _remove_carol(url, tmp_path, t, device)
    row = _server_object(db, t["x"])
    assert (row["parent_ref"], row["signature_user_id"]) == (t["fin"], t["admin_id"])
    _fin_reads(t, url, tmp_path, "v1")
    client = _client(t["laptop"], url)
    client.pull()
    assert client.push()["conflicts"] == []
    _fin_reads(t, url, tmp_path / "later", "v1")
    assert t["laptop"].get_field_value(t["x"], "password") == "v1"


@pytest.mark.parametrize("carol_in_fin", [True, False])
def test_the_laptop_does_not_seal_its_item_for_ops(server, tmp_path, carol_in_fin):  # noqa: F811
    """Red on bfc33ec: x went out under Ops's key, Bob read 'v1'."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin)
    _forge_folder(db, t, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    client = _client(t["laptop"], url)
    client.pull()
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, t["x"]).startswith("<")
    assert _server_object(db, t["x"])["parent_ref"] == t["fin"]
    _fin_reads(t, url, tmp_path, "v1")
    t["laptop"].update_entry(t["x"], fields=EDIT)
    assert client.push()["conflicts"] == []
    _fin_reads(t, url, tmp_path / "later", "v2")


def test_two_laptops_put_the_item_back_without_a_conflict(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    second, other = _new_desktop(url, tmp_path, "second")
    second.update_entry(t["x"], fields=EDIT)
    other.push()
    first = _client(t["laptop"], url)
    first.pull()
    t["laptop"].update_entry(t["x"], fields=EDIT)
    first.push()
    other.pull()
    _forge_folder(db, t, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    for client in (first, other):
        client.pull()
    for client in (first, other, first, other):
        client.push()
        client.pull()
    for vault in (t["laptop"], second):
        assert not vault.db.fetchall("SELECT object_id FROM sync_conflicts")
        assert not vault.db.fetchall("SELECT * FROM outbox")
        assert vault.get_field_value(t["x"], "password") == "v2"
    _fin_reads(t, url, tmp_path, "v2")


def test_an_unsent_edit_stays_with_the_readers_of_fin(server, tmp_path):  # noqa: F811
    """The laptop edited x and had not sent it; Carol, a Fin reader, sealed x
    under Ops's key as well and the new device signed both. The edit is a
    conflict; kept, it stays on the laptop and is named (package 3.2: it does
    not go home by itself any more), never sent to Ops's readers. The user
    puts it into Fin."""
    url, db = server
    t = _team(url, tmp_path)
    t["laptop"].update_entry(t["x"], fields=EDIT)
    _forge_folder(db, t, t["sub"])
    _forge_x(db, t)
    _remove_carol(url, tmp_path, t, "desktop")
    client = _client(t["laptop"], url)
    client.pull()
    client.push()
    assert _reads(t["bob"], url, t["x"]) == "v1"  # what Carol gave away herself
    assert [r[0] for r in t["laptop"].db.fetchall("SELECT object_id FROM sync_conflicts")] == [t["x"]]
    client.resolve_conflict(t["x"], "local")
    there = _server_object(db, t["x"])
    sent = client.push()
    assert sent["conflicts"] == [] and sent["reseal_waits"] == {t["x"]: misplaced.SEALED_FOR_OTHERS}
    assert _server_object(db, t["x"]) == there and _reads(t["bob"], url, t["x"]) == "v1"
    assert t["laptop"].get_field_value(t["x"], "password") == "v2"
    t["laptop"].move_entry(t["x"], t["fin"])
    assert client.push()["conflicts"] == []
    assert _server_object(db, t["x"])["parent_ref"] == t["fin"]
    _fin_reads(t, url, tmp_path, "v2")


@pytest.mark.parametrize("device", ["web", "desktop"])
def test_what_carol_alone_signed_never_goes_into_fin(server, tmp_path, device):  # noqa: F811
    """Carol only reads Fin; an item she seals with its key and puts in Ops is
    refused by every client and stays so: no re-key signs it into Fin."""
    url, db = server
    t = _team(url, tmp_path)
    row, fin_dek = copy.deepcopy(_server_object(db, t["x"])), _key_of(t["laptop"], t["fin"])
    fin_key = bytes(t["laptop"].dek_mgr.unlock_dek(fin_dek))
    _forge(db, t["carol"], t["carol_id"], row, fin_key, fin_key, fin_dek, t["ops"])
    _remove_carol(url, tmp_path, t, device)
    row = _server_object(db, t["x"])
    assert (row["parent_ref"], row["signature_user_id"]) == (t["ops"], t["carol_id"])


def test_an_item_of_a_member_stays_with_the_readers_of_fin(server, tmp_path):  # noqa: F811
    """Alice's y in her folder in Fin: the laptop puts back only what this account wrote.
    The admin's edit of y there waits under Fin's key (no reader of Ops gets
    it). His re-key of Fin does not take it back: it can be one meant for Ops
    (review 1 B2). It waits with the way out; moved into Fin it goes there."""
    url, db = server
    t = _team(url, tmp_path)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", [{"key": "password", "value": "alice", "sensitive": True}])
    assert y in {done["id"] for done in _client(t["alice"], url).push()["accepted"]}
    client = _client(t["laptop"], url)
    client.pull()
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    client.pull()
    client.push()
    client.pull()
    assert t["laptop"].get_field_value(y, "password") == "alice"
    t["laptop"].update_entry(y, fields=EDIT)
    client.push()
    assert _reads(t["bob"], url, y).startswith("<")
    revocation.revoke_member(t["laptop"], client, t["carol_id"])
    assert "Move it into the folder it belongs to" in client.push()["reseal_waits"][y]
    assert t["laptop"].get_field_value(y, "password") == "v2"
    assert _reads(t["alice"], url, y) != "v2"
    assert _reads(t["bob"], url, y).startswith("<")
    t["laptop"].move_entry(y, t["fin"])
    assert client.push()["conflicts"] == []
    assert _server_object(db, y)["parent_ref"] == t["fin"]
    assert _reads(t["alice"], url, y) == "v2"
    assert _reads(t["bob"], url, y).startswith("<")
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == "v2"


def test_an_item_of_a_member_stops_no_removal(server, tmp_path):  # noqa: F811
    """Carol is not in Fin, so only Ops is re-keyed: Alice's y, under Fin's
    key below Ops, stays as it is; moved back, her folder shows it again."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", [{"key": "password", "value": "alice", "sensitive": True}])
    _client(t["alice"], url).push()
    client = _client(t["laptop"], url)
    client.pull()
    _forge_folder(db, t, hers)
    _signed_by_a_new_device(db, t, url, tmp_path, hers)
    client.pull()
    assert revocation.revoke_member(t["laptop"], client, t["carol_id"]) == 1
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, y).startswith("<")
    t["laptop"].move_node(hers, t["fin"])
    assert client.push()["conflicts"] == []
    assert _reads(t["alice"], url, y) == "alice"
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == "alice"


def test_a_subfolder_goes_back_with_what_it_holds(server, tmp_path):  # noqa: F811
    """Sub/Deep and its item y: the folder goes back into Fin, y stays in it."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, client = t["laptop"], _client(t["laptop"], url)
    deep = laptop.create_node("Deep", parent_id=t["sub"])
    y = laptop.create_entry(deep, "y", [{"key": "password", "value": "deep", "sensitive": True}])
    client.push()
    _forge_folder(db, t, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    client.pull()
    assert client.push()["conflicts"] == []
    assert _server_object(db, deep)["parent_ref"] == t["fin"]
    assert _server_object(db, y)["parent_ref"] == deep
    assert _reads(t["alice"], url, y) == "deep"
    assert _reads(t["bob"], url, y).startswith("<")
    _fin_reads(t, url, tmp_path, "v1")


@pytest.mark.parametrize("device", ["web", "desktop"])
def test_the_removal_takes_a_subfolder_back_with_what_it_holds(server, tmp_path, device):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    laptop, client = t["laptop"], _client(t["laptop"], url)
    deep = laptop.create_node("Deep", parent_id=t["sub"])
    y = laptop.create_entry(deep, "y", [{"key": "password", "value": "deep", "sensitive": True}])
    client.push()
    _forge_folder(db, t, t["sub"])
    _remove_carol(url, tmp_path, t, device)
    assert _server_object(db, deep)["parent_ref"] == t["fin"]
    assert _server_object(db, y)["parent_ref"] == deep
    for value, item in (("deep", y), ("v1", t["x"])):
        assert _reads(t["alice"], url, item) == value
        assert _reads(t["bob"], url, item).startswith("<")
        assert _reads(_new_desktop(url, tmp_path, f"next-{value}")[0], url, item) == value


def test_an_open_page_seals_its_item_for_other_readers_only_on_a_move(server, tmp_path):  # noqa: F811
    """Red on bfc33ec: the edit went out under Ops's key, Bob read 'v2'. The
    page refuses it and names the way: the user moves x into Fin there, a
    page-only admin's way back."""
    url, db = server
    t = _team(url, tmp_path)
    tab = _page(url, tmp_path)
    try:
        _forge_folder(db, t, t["sub"])
        _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
        assert tab.do("refresh")["error"] is None
        fields = [{"key": "password", "value": "v2"}]
        refused = tab.do("save_object", mode="entry", id=t["x"], name="x", fields=fields)
        assert "sealed for another folder" in refused["error"], refused
        assert not refused["view"]["dirty"], refused["view"]
        assert _reads(t["bob"], url, t["x"]).startswith("<")
        moved = tab.do("save_object", mode="entry", id=t["x"], name="x", parent=t["fin"], fields=fields)
        assert moved["error"] is None and not moved["view"]["dirty"], moved
    finally:
        tab.kill()
    _fin_reads(t, url, tmp_path, "v2")


def test_keep_my_changes_gives_them_to_no_new_reader(server, tmp_path):  # noqa: F811
    """An edit of x queued on the page before the move: Keep answers whose text
    counts, not who reads it (package 3.2). The change stays here, readable and
    named, until the user puts x where it may go."""
    url, db = server
    t = _team(url, tmp_path)
    tab = _page(url, tmp_path)
    try:
        fields = [{"key": "password", "value": "v2"}]
        queued = tab.do("save_object", mode="entry", id=t["x"], name="x", fields=fields, fail=OFFLINE)
        assert queued["view"]["dirty"] == [t["x"]], queued
        _forge_folder(db, t, t["sub"])
        _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
        tab.do("refresh")
        assert tab.do("retry")["view"]["conflicts"] == [t["x"]]
        kept = tab.do("keep_mine", confirm=True)
        assert t["x"] in kept["error"] and kept["view"]["dirty"] == [t["x"]], kept
        assert [e["password"] for e in kept["view"]["entries"] if e["id"] == t["x"]] == ["v2"], kept["view"]
        assert _reads(t["bob"], url, t["x"]).startswith("<")
        moved = tab.do("save_object", mode="entry", id=t["x"], name="x", parent=t["fin"], fields=fields)
        assert moved["error"] is None and not moved["view"]["dirty"], moved
    finally:
        tab.kill()
    _fin_reads(t, url, tmp_path, "v2")


@pytest.mark.parametrize("item", ["x", "s"])
@pytest.mark.parametrize("action", ["revoke", "edit"])
def test_a_name_put_before_foreign_fields_opens_nothing(server, tmp_path, item, action):  # noqa: F811
    """Red on bfc33ec: the page showed the password as an item of Ops and
    sealed it for Bob, also one of the admin's own folder."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    _split(db, t, t[item])
    tab = _page(url, tmp_path)
    try:
        shown = [e["id"] for e in tab.do("refresh")["view"]["entries"]]
        assert t[item] not in shown
        if action == "revoke":
            assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
    finally:
        tab.kill()
    assert _reads(t["bob"], url, t[item]).startswith("<")
    client = _client(t["laptop"], url)
    client.pull()
    assert t["laptop"].get_field_value(t[item], "password") == ("v1" if item == "x" else "own")
    t["laptop"].update_entry(t[item], fields=EDIT)
    assert client.push()["conflicts"] == []
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, t[item]) == "v2"
    assert _reads(t["bob"], url, t[item]).startswith("<")


def test_a_name_put_before_foreign_fields_stops_no_removal(server, tmp_path):  # noqa: F811
    """Red on bfc33ec: 'Cannot decrypt entry; re-key rolled back' for good."""
    url, db = server
    t = _team(url, tmp_path)
    _split(db, t, t["x"])
    _remove_carol(url, tmp_path, t, "desktop")
    assert _reads(t["bob"], url, t["x"]).startswith("<")


def test_the_admins_own_folder_moved_by_a_member_goes_back(server, tmp_path):  # noqa: F811
    """Red on bfc33ec: the laptop, which had Mine all along, sealed what it
    holds under Ops's key with the pull (fold_unlogged_folder_keys)."""
    url, db = server
    t = _team(url, tmp_path)
    own_root = t["laptop"].db.get_meta("root_node_id")
    _forge_folder(db, t, t["mine"])
    client = _client(t["laptop"], url)
    client.pull()
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, t["s"]).startswith("<")
    row = _server_object(db, t["mine"])
    assert (row["parent_ref"], row["signature_user_id"]) == (own_root, t["admin_id"])
    assert _server_object(db, t["s"])["version"] == 1
    assert _reads(t["bob"], url, t["s"]).startswith("<")
    assert _reads(_new_desktop(url, tmp_path)[0], url, t["s"]) == "own"


@pytest.mark.parametrize("ended", [False, True])
def test_the_admins_own_items_stay_his_after_his_new_device_signed_the_move(
        server, tmp_path, monkeypatch, ended):  # noqa: F811
    """Red on bfc33ec, as above. ``ended``: the laptop ended between the pull
    and what follows it; the next push would have folded the folder."""
    url, db = server
    t = _team(url, tmp_path)
    second, other = _new_desktop(url, tmp_path, "second")  # lost before it pulls the move
    s2 = second.create_entry(t["mine"], "s2", [{"key": "password", "value": "own2", "sensitive": True}])
    assert other.push()["conflicts"] == []
    client = _client(t["laptop"], url)
    client.pull()
    _forge_folder(db, t, t["mine"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["mine"])
    if ended:
        with monkeypatch.context() as patch:
            for step in ("fold_unlogged_folder_keys", "_follow_pulled_moves"):
                patch.setattr(type(client), step, lambda self: None)
            client.pull()
        assert list(t["laptop"].db.get_meta_json("folders_moved_by_a_pull")) == [t["mine"]]
        client = _client(t["laptop"], url)
    else:
        client.pull()
    assert client.push()["conflicts"] == []
    assert not t["laptop"].db.get_meta_json("folders_moved_by_a_pull")
    assert _reads(t["bob"], url, t["s"]).startswith("<")
    assert t["laptop"].get_field_value(t["s"], "password") == "own"
    new = _new_desktop(url, tmp_path)[0]
    assert [_reads(new, url, item) for item in (t["s"], s2)] == ["own", "own2"]


@pytest.mark.parametrize("then", ["full_resync", "move", "own_move"])
def test_no_other_step_seals_the_item_for_ops(server, tmp_path, then):  # noqa: F811
    """After the signed move: the laptop's full resync, a new device's move of
    Sub deeper into Ops, and the laptop's own; then the removal. x stays Fin's."""
    url, db = server
    t = _team(url, tmp_path)
    deeper = t["laptop"].create_node("Deeper", parent_id=t["ops"])
    client = _client(t["laptop"], url)
    client.push()
    _forge_folder(db, t, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    if then == "full_resync":
        client.full_resync(confirmed=True)
    elif then == "move":
        vault, new = _new_desktop(url, tmp_path, "moves")
        vault.move_node(t["sub"], deeper)
        assert new.push()["conflicts"] == []
        client.pull()
    else:
        client.pull()
        t["laptop"].move_node(t["sub"], deeper)
    client.push()
    assert _reads(t["bob"], url, t["x"]).startswith("<")
    assert revocation.revoke_member(t["laptop"], client, t["carol_id"]) >= 1
    assert client.push()["conflicts"] == []
    assert t["laptop"].get_field_value(t["x"], "password") == "v1"
    _fin_reads(t, url, tmp_path, "v1")


@pytest.mark.parametrize("by", ["laptop", "new_device"])
def test_a_reseed_after_the_signed_move_gives_ops_nothing(server, tmp_path, monkeypatch, by):  # noqa: F811
    """The server is emptied; the laptop, or the device that signed the move
    and holds no x, seeds it again. Then x is only in the copy the laptop's
    full resync saves, and 'sezam restore' of it sends x again, for Fin."""
    from sezam.vault.reseed import reseed_server
    from tests.test_ai_r3_reseed import _wipe
    from tests.test_r13_saved_copy_restores_in_one_step import _restore_with_cli

    url, db = server
    t = _team(url, tmp_path)
    fin_key = _key_of(t["laptop"], t["fin"])
    _forge_folder(db, t, t["sub"])
    vault, client = _new_desktop(url, tmp_path)
    vault.rename_node(t["sub"], "Renamed")
    assert client.push()["conflicts"] == []
    laptop = t["laptop"]
    _client(laptop, url).pull()
    _wipe(db)
    if by == "laptop":
        assert reseed_server(laptop, url, PASSWORD)["conflicts"] == []
    else:
        assert reseed_server(vault, url, PASSWORD)["conflicts"] == []
        cli._server_connect_flow(url, laptop, PASSWORD)
        saved = _client(laptop, url).full_resync(confirmed=True)["saved_to"]
        laptop = _restore_with_cli(laptop, Path(saved), monkeypatch)
        _client(laptop, url).pull()
        assert _client(laptop, url).push()["conflicts"] == []
    assert _sealed_with(_server_object(db, t["x"])) == fin_key
    assert laptop.get_field_value(t["x"], "password") == "v1"
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, t["x"]) == "v1"


def test_a_put_back_removal_after_the_signed_move_gives_ops_nothing(server, tmp_path):  # noqa: F811
    """The laptop removes Carol; the server loses its log; the device that
    signed the forged move puts the removal and its re-keys back."""
    from tests.test_r13_rotation_meets_a_key_the_log_lost import _lose_the_log

    url, db = server
    t = _team(url, tmp_path)
    _forge_folder(db, t, t["sub"])
    vault, client = _new_desktop(url, tmp_path)
    vault.rename_node(t["sub"], "Renamed")
    assert client.push()["conflicts"] == []
    laptop = _client(t["laptop"], url)
    laptop.pull()
    assert revocation.revoke_member(t["laptop"], laptop, t["carol_id"]) >= 1
    laptop.push()
    _lose_the_log(db)
    for device in (vault, vault, t["laptop"], vault, t["laptop"]):
        device_client = _client(device, url)
        device_client.push()
        device_client.pull()
    removed = [json.loads(r["body"])["type"] for r in db._storage["team_log"]].count("member.remove")
    assert removed == 1
    _fin_reads(t, url, tmp_path, "v1")


def test_an_item_the_new_device_never_saw_is_judged_again_after_the_move_back(server, tmp_path):  # noqa: F811
    """Refused inside Ops ("sealed with another folder's team key") x is kept
    apart; the admin moves Sub back on that device and x is there at once."""
    url, db = server
    t = _team(url, tmp_path)
    _forge_folder(db, t, t["sub"])
    vault, client = _new_desktop(url, tmp_path)
    assert list(vault.db.get_meta_json("writes_under_another_folders_key")) == [t["x"]]
    vault.move_node(t["sub"], t["fin"])
    assert client.push()["conflicts"] == []
    client.pull()
    assert vault.get_field_value(t["x"], "password") == "v1"
    assert not vault.db.get_meta_json("writes_under_another_folders_key")
    _fin_reads(t, url, tmp_path, "v1")


@pytest.mark.parametrize("device", ["web", "desktop"])
def test_what_a_new_device_cannot_tell_has_a_way_back(server, tmp_path, device):  # noqa: F811
    """D4 (3). Carol, who reads Fin, sealed x (with fields of her own) under
    Ops's key as well; the new device takes and signs both. No copy of 'v1'
    leaves its readers by that. Once the server is honest the admin moves Sub
    back on a desktop: Alice reads x again, Bob does not. What x held before
    is in its history on the laptop (red on bfc33ec: nowhere)."""
    url, db = server
    t = _team(url, tmp_path)
    _forge_folder(db, t, t["sub"])
    _forge_x(db, t)
    _remove_carol(url, tmp_path, t, device)
    laptop, client = t["laptop"], _client(t["laptop"], url)
    client.pull()
    assert client.push()["conflicts"] == []
    versions = trash.list_history(laptop, t["x"])
    assert "v1" in [f["value"] for v in versions for f in trash.read_history(laptop, t["x"], v["id"])]
    laptop.move_node(t["sub"], t["fin"])
    assert client.push()["conflicts"] == []
    _fin_reads(t, url, tmp_path, "v1")
