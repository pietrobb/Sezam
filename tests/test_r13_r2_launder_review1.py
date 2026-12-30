"""R13 r2-launder, review 1: what a re-key takes along, and what it must not.

1ead4fa made the re-key of a team folder take along every copy its key seals,
wherever it sits. Two of those it must not touch (red on 1ead4fa, on a real
server):

- B1: a member with the server put an item no device shows (damaged, content
  that is no item, at the highest version) into another folder's tree under
  Fin's key. The re-key took it along and failed on it: no member was ever
  removed again, on the page or on any desktop.
- B2: what the admin himself moved on into his own folder or another team
  folder and edited there came back into Fin: its readers read the edit. The
  move now takes what the folder holds under another folder's key along, and
  an edit under such a key waits for a move instead.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from sezam import key_vouchers, teamlog
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from sezam.vault import misplaced, revocation
from sezam.vault.bring_home import HOME_TRIES_META
from sezam.vault.rekey_net import stay_lines
from sezam.vault.team_log_state import local_team_state
from sezam.vault.sync_client import SyncClient
from tests.restored_team import _state
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    _client,
    _logged_member,
    _share_with_logged_member,
    server,
)
from tests.test_r13_d15_sa_web_lost_rekey import _sealed_with
from tests.test_r13_r2_launder import (
    _forge_folder,
    _forge_x,
    _new_desktop,
    _page,
    _signed_by_a_new_device,
    _team,
)
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import _run, pytestmark  # noqa: F401  (needs node)

MAX_OBJECT_VERSION = 2**31 - 1  # the server's


def _pw(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _serve(db, t, item, signer, parent, version, payload, is_deleted=0):
    """The server's copy of ``item`` replaced by ``payload``, signed by member ``signer``."""
    row, digest = _server_object(db, item), hashlib.sha256(payload).hexdigest()
    signature = t[signer].keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
        item, row["object_type"], parent, None, is_deleted, version, digest)).signature
    counter = db._storage["commit_counter"][0]
    row.update(payload=payload, payload_hash=digest, version=version, parent_ref=parent, is_deleted=is_deleted,
               signature_user_id=t[f"{signer}_id"], commit_seq=counter["next_seq"],
               client_signature=(signature if isinstance(row["client_signature"], (bytes, bytearray))
                                 else signature.hex()))
    counter["next_seq"] += 1


def _sealed(t, item, key_id, version, *plain):
    """``plain`` (a folder's name; an item's name and fields) under ``key_id``."""
    key = bytes(t["laptop"].dek_mgr.unlock_dek(key_id))
    kinds = [BlobKind.NODE_META] if len(plain) == 1 else [BlobKind.ENTRY_META, BlobKind.ENTRY_DATA]
    blobs = [encrypt(p, key, ulid_to_bytes(key_id), ulid_to_bytes(item), version=version, blob_kind=kind)
             for p, kind in zip(plain, kinds)]
    return blobs[0] if len(blobs) == 1 else len(blobs[0]).to_bytes(4, "big") + blobs[0] + blobs[1]


def _damage(payload, part=-1):
    payload = bytearray(payload)
    payload[part] ^= 1
    return bytes(payload)


def _bad(db, t, item, what, parent):
    """Alice, a Fin writer, and the server: ``item`` under Fin's current key below ``parent``."""
    row, fin = _server_object(db, item), _key_of(t["laptop"], t["fin"])
    version, payload = row["version"] + 1, bytes(row["payload"])
    name, fields = json.dumps({"name": "y"}).encode(), json.dumps({"fields": []}).encode()
    if what == "fields":
        payload = _damage(_sealed(t, item, fin, version, name, fields))
    elif what == "name":
        payload = _sealed(t, item, fin, version, name, fields)
        payload = _damage(payload, 3 + int.from_bytes(payload[:4], "big"))
    elif what == "no_item":
        payload = _sealed(t, item, fin, version, name, b"[1]")
    elif what == "name_no_text":
        payload = _sealed(t, item, fin, version, b'{"name": 5}', fields)
    elif what == "last_version":
        version = MAX_OBJECT_VERSION
        payload = _sealed(t, item, fin, version, name, fields)
    elif what == "folder":
        payload = _damage(_sealed(t, item, fin, version, name))
    _serve(db, t, item, "alice", parent, version, payload)


def _removed(t, url, member, old, client=None):
    """The member is out and Fin has a new key; the laptop syncs clean."""
    vault, client = t["laptop"], client or _client(t["laptop"], url)
    client.pull()
    for _ in range(2):
        assert client.push()["conflicts"] == []
        client.pull()
    team = local_team_state(vault.db)
    assert not team.members[t[f"{member}_id"]].active
    assert teamlog.current_key(team, t["fin"]) != old
    after = vault.create_entry(t["fin"], "after", _pw("after"))
    assert after in {done["id"] for done in client.push()["accepted"]}
    reader = "carol" if member == "alice" else "alice"
    assert _reads(t[reader], url, after) == "after"


@pytest.mark.parametrize("what", ["fields", "name", "no_item", "name_no_text", "last_version", "folder"])
@pytest.mark.parametrize("device", ["web", "laptop", "new_desktop"])
def test_a_copy_no_device_shows_stops_no_removal(server, tmp_path, device, what):  # noqa: F811
    """B1. Red on 1ead4fa: 'ciphertext cannot be decrypted using that key' on
    the page, 'Cannot decrypt entry; re-key rolled back' (or a 422 for the
    whole batch) on every push of a desktop. Alice, who made it, is removed."""
    url, db = server
    t = _team(url, tmp_path)
    y = (t["alice"].create_node("y", parent_id=t["fin"]) if what == "folder"
         else t["alice"].create_entry(t["fin"], "y", _pw("a")))
    _client(t["alice"], url).push()
    _bad(db, t, y, what, t["ops"])
    old = _key_of(t["laptop"], t["fin"])
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            assert tab.do("revoke", user_id=t["alice_id"])["error"] is None
        finally:
            tab.kill()
    else:
        vault, client = ((t["laptop"], _client(t["laptop"], url)) if device == "laptop"
                         else _new_desktop(url, tmp_path))
        client.pull()
        revocation.revoke_member(vault, client, t["alice_id"])
        assert client.push()["conflicts"] == []
    _removed(t, url, "alice", old)
    assert _server_object(db, y)["parent_ref"] == t["ops"]  # left where it was
    assert t["laptop"].get_field_value(t["x"], "password") == "v1"


@pytest.mark.parametrize("what", ["last_version", "folder"])
@pytest.mark.parametrize("device", ["web", "laptop"])
def test_an_item_of_the_folder_itself_at_the_last_version_stops_no_removal(  # noqa: F811
        server, tmp_path, device, what):  # noqa: F811
    """The same item in Fin itself, or a folder there: the desktop's batch was
    a 422 on every push. The page's removal leaves it alone too, and names it."""
    url, db = server
    t = _team(url, tmp_path)
    y = (t["alice"].create_node("y", parent_id=t["fin"]) if what == "folder"
         else t["alice"].create_entry(t["fin"], "y", _pw("a")))
    _client(t["alice"], url).push()
    old = _key_of(t["laptop"], t["fin"])
    if what == "folder":
        _serve(db, t, y, "alice", t["fin"], MAX_OBJECT_VERSION, _sealed(
            t, y, old, MAX_OBJECT_VERSION, json.dumps({"name": "y"}).encode()))
    else:
        _bad(db, t, y, "last_version", t["fin"])
    client = _client(t["laptop"], url)
    client.pull()
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            said = tab.do("revoke", user_id=t["carol_id"])["error"]  # an alert, the removal is done (_removed)
            assert said.startswith("admin.rekey_items_left ") and y in said
        finally:
            tab.kill()
    else:
        revocation.revoke_member(t["laptop"], client, t["carol_id"])
        client.push()
        assert [line for line in stay_lines(t["laptop"].db) if y in line and "last version" in line]
        assert not t["laptop"].db.get_meta_json(HOME_TRIES_META)  # it is in Fin: nothing to bring home
    _removed(t, url, "carol", old)


def _hers(db, t, url):
    """Alice's folder Hers in Fin: y, a damaged w, and Hers/Deep with y2, a
    damaged w2 (both fields, as her writes on the server)."""
    alice, client = t["alice"], _client(t["alice"], url)
    ids = {"hers": alice.create_node("Hers", parent_id=t["fin"])}
    ids["deep"] = alice.create_node("Deep", parent_id=ids["hers"])
    for name, folder in (("y", "hers"), ("w", "hers"), ("y2", "deep"), ("w2", "deep")):
        ids[name] = alice.create_entry(ids[folder], name, _pw(name))
    client.push()
    alice.rename_node(ids["deep"], "Deeper")  # served after what it holds
    client.push()
    for name, folder in (("w", "hers"), ("w2", "deep")):
        row = _server_object(db, ids[name])
        _serve(db, t, ids[name], "alice", ids[folder], row["version"], _damage(bytes(row["payload"])))
    return ids


@pytest.mark.parametrize("removed", ["carol", "alice"])
@pytest.mark.parametrize("device", ["open_page", "laptop"])
def test_what_an_admin_device_held_goes_back_as_far_as_it_opens(server, tmp_path, device, removed):  # noqa: F811
    """The device held Alice's Hers before Carol's forged move and the admin's
    new device signed it. The removal brings back y and Deep with y2 in it; the
    damaged w and w2 stay and stop nothing, then or later. z, which the
    admin wrote into Deep while it was shown in Ops, stays with Ops's readers."""
    url, db = server
    t = _team(url, tmp_path)
    h, laptop = _hers(db, t, url), t["laptop"]
    client = _client(laptop, url)
    client.pull()
    tab = _page(url, tmp_path) if device == "open_page" else None
    old = _key_of(laptop, t["fin"])
    try:
        _forge_folder(db, t, h["hers"])
        _signed_by_a_new_device(db, t, url, tmp_path, h["hers"])
        client.pull()
        assert laptop.get_field_value(h["y"], "password") == "y"  # at once, not with the next pull
        assert laptop.read_node(h["deep"])["name"] == "Deeper"
        z = laptop.create_entry(h["deep"], "z", _pw("z"))
        client.push()
        if tab:
            tab.do("refresh")
            assert tab.do("revoke", user_id=t[f"{removed}_id"])["error"] is None
        else:
            client.pull()
            revocation.revoke_member(laptop, client, t[f"{removed}_id"])
            assert client.push()["conflicts"] == []
    finally:
        if tab:
            tab.kill()
    _removed(t, url, removed, old, client)
    parents = {name: _server_object(db, h[name])["parent_ref"] for name in h}
    assert parents == {"hers": t["ops"], "y": t["fin"], "w": h["hers"], "deep": t["fin"],
                       "y2": h["deep"], "w2": h["deep"]}
    reader = t["alice"] if removed == "carol" else t["carol"]
    n = laptop.create_entry(h["deep"], "n", _pw("n"))
    assert client.push()["conflicts"] == []
    assert [_reads(reader, url, i) for i in (h["y"], h["y2"], n)] == ["y", "y2", "n"]
    assert [_reads(t["bob"], url, i)[0] for i in (h["y"], h["y2"], n)] == ["<"] * 3
    assert laptop.get_field_value(z, "password") == "z"
    if removed == "carol":  # Ops was re-keyed too; Carol may read Ops, Alice may not
        assert _reads(reader, url, z).startswith("<")
        assert _server_object(db, z)["parent_ref"] == t["ops"]
        assert _reads(t["bob"], url, z) == "z"


def _push_and_no_pull(client):
    """A push whose closing pull does not get through."""
    def no_pull():
        raise RuntimeError("no connection")

    client.pull = no_pull
    try:
        assert client.push()["not_confirmed"]
    finally:
        del client.pull


def _moved_away(db, t, url, tmp_path, move):
    """Alice's folder Hers with y goes from Fin to Ops: really, by the admin's
    second device while Alice's newer edit of y lands, or forged and signed by
    a new device. On the laptop y stays under Fin's key. Returns Hers and y."""
    lap, client, alice, hers_client = t["laptop"], _client(t["laptop"], url), t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("alice"))
    hers_client.push()
    client.pull()
    if move == "forged":
        _forge_folder(db, t, hers)
        _signed_by_a_new_device(db, t, url, tmp_path, hers)
    else:
        second, other = _new_desktop(url, tmp_path, "second")
        alice.update_entry(y, fields=_pw("alice2"))
        hers_client.push()
        second.move_node(hers, t["ops"])
        _push_and_no_pull(other)  # else Alice's edit goes along to Ops with it (package 3.2)
    for _ in range(2):
        client.pull()
        client.push()
    assert lap.db.fetchone("SELECT dek_id FROM entries WHERE id = ?", (y,))["dek_id"] == _key_of(lap, t["fin"])
    return hers, y, "alice" if move == "forged" else "alice2"


def _with_hr(t, url):
    """HR, which only Bob reads besides the admin."""
    t["hr"] = t["laptop"].create_node("HR")
    _client(t["laptop"], url).push()
    _share_with_logged_member(url, t["laptop"], t["bob_id"], t["hr"], "read")


def _remove(t, url, tmp_path, device, member="carol"):
    if device == "web":
        tab = _page(url, tmp_path)
        try:
            assert tab.do("revoke", user_id=t[f"{member}_id"])["error"] is None
        finally:
            tab.kill()
        _client(t["laptop"], url).pull()
    client = _client(t["laptop"], url)
    if device != "web":
        assert revocation.revoke_member(t["laptop"], client, t[f"{member}_id"]) >= 1
    assert client.push()["conflicts"] == []
    client.pull()


@pytest.mark.parametrize("device", ["web", "laptop"])
@pytest.mark.parametrize("target", ["mine", "hr"])
@pytest.mark.parametrize("move", ["honest", "forged"])
def test_what_the_admin_moved_on_and_edited_stays_out_of_fin(server, tmp_path, move, target, device):  # noqa: F811
    """B2. Red on 1ead4fa: Alice reads 'private-edit'."""
    url, db = server
    t = _team(url, tmp_path)
    _with_hr(t, url)
    hers, y, _ = _moved_away(db, t, url, tmp_path, move)
    lap, client = t["laptop"], _client(t["laptop"], url)
    lap.move_node(hers, t[target])
    assert client.push()["conflicts"] == []
    assert _sealed_with(_server_object(db, y)) == _key_of(lap, t[target])
    lap.update_entry(y, fields=_pw("private-edit"))
    assert client.push()["conflicts"] == []
    _remove(t, url, tmp_path, device)
    assert _server_object(db, y)["parent_ref"] == hers
    assert lap.get_field_value(y, "password") == "private-edit"
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == "private-edit"
    assert _reads(t["alice"], url, y) != "private-edit"
    assert (_reads(t["bob"], url, y) == "private-edit") is (target == "hr")


def _left_by_an_older_version(monkeypatch, lap, *steps):
    """``steps`` as bfc33ec did them: a move leaves an item noted on another
    folder's key there, an edit keeps that key."""
    from sezam.vault import crud

    with monkeypatch.context() as patch:
        patch.setattr(crud, "take_strays_along", lambda *a: None)
        patch.setattr(crud, "sealed_for_readers_here", lambda *a: False)
        for step in steps:
            step(lap)


@pytest.mark.parametrize("device", ["web", "laptop"])
@pytest.mark.parametrize("edited", ["before", "after", "never"])
def test_a_vault_of_an_older_version_keeps_the_private_folder_private(
        server, tmp_path, monkeypatch, edited, device):  # noqa: F811
    """bfc33ec left y under Fin's key in the admin's own folder. Edited there
    with this version it goes under the folder's key; left as it is, the re-key
    of Fin does not take it back but seals it for the folder it is in. What was
    typed there with bfc33ec and is unsent waits, named, for the admin's own
    move (package 3.2: only the sender gives it another key, never other
    readers)."""
    url, db = server
    t = _team(url, tmp_path)
    hers, y, value = _moved_away(db, t, url, tmp_path, "honest")
    lap, client = t["laptop"], _client(t["laptop"], url)
    steps = [lambda v: v.move_node(hers, t["mine"])]
    if edited == "before":
        steps.append(lambda v: v.update_entry(y, fields=_pw("private-edit")))
    _left_by_an_older_version(monkeypatch, lap, *steps)
    client.push()
    if edited == "after":
        lap.update_entry(y, fields=_pw("private-edit"))
        assert client.push()["conflicts"] == []
    value = value if edited == "never" else "private-edit"
    _remove(t, url, tmp_path, device)
    if edited == "before":
        assert client.push()["reseal_waits"] == {y: misplaced.SEALED_FOR_OTHERS}
        lap.move_entry(y, hers)
        assert client.push()["conflicts"] == []
    assert lap.get_field_value(y, "password") == value
    assert _server_object(db, y)["parent_ref"] == hers
    assert _sealed_with(_server_object(db, y)) == _key_of(lap, t["mine"])
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, y) == value
    assert _reads(t["alice"], url, y) != "private-edit"


@pytest.mark.parametrize("place", ["ops", "hr"])
def test_an_edit_an_older_version_made_in_place_goes_to_nobody_new(server, tmp_path, monkeypatch, place):  # noqa: F811
    """y edited with bfc33ec in Ops or HR, still under Fin's key: the server
    never took that edit. Carol's removal re-keys Fin and Ops in one batch; the
    edit goes neither back into Fin nor under the new key of the folder it is
    in. It waits with the reason; the admin's move of it lets it out."""
    url, db = server
    t = _team(url, tmp_path)
    _with_hr(t, url)
    hers, y, _ = _moved_away(db, t, url, tmp_path, "honest")
    lap, client = t["laptop"], _client(t["laptop"], url)
    steps = [lambda v: v.update_entry(y, fields=_pw("edit"))]
    if place == "hr":
        steps.insert(0, lambda v: v.move_node(hers, t["hr"]))
    _left_by_an_older_version(monkeypatch, lap, *steps)
    client.push()
    _remove(t, url, tmp_path, "laptop")
    sent = client.push()
    assert "readers of another folder" in sent["reseal_waits"][y], sent
    assert lap.get_field_value(y, "password") == "edit"
    assert _reads(t["alice"], url, y) != "edit"
    assert _reads(t["bob"], url, y) != "edit"
    lap.move_entry(y, t["ops"])
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, y) == "edit"
    assert _reads(t["alice"], url, y) != "edit"


def test_a_move_leaves_behind_what_has_no_version_left(server, tmp_path):  # noqa: F811
    """y, under Fin's key inside Ops, is at the last version. The admin moves
    its folder into HR: sealed again for HR, no server ever took y, and every
    push named a change of the admin's that never lands."""
    url, db = server
    t = _team(url, tmp_path)
    _with_hr(t, url)
    h, lap = _hers(db, t, url), t["laptop"]
    client = _client(lap, url)
    _bad(db, t, h["y"], "last_version", h["hers"])
    client.pull()
    _forge_folder(db, t, h["hers"])
    _signed_by_a_new_device(db, t, url, tmp_path, h["hers"])
    client.pull()
    lap.move_node(h["hers"], t["hr"])
    assert client.push()["conflicts"] == []
    row = lap.db.fetchone("SELECT version, encrypted_meta FROM entries WHERE id = ?", (h["y"],))
    assert (row["version"], misplaced.header_key(row["encrypted_meta"])) == (MAX_OBJECT_VERSION, _key_of(lap, t["fin"]))
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, h["y2"]) == "y2"


def test_a_change_in_place_gives_no_new_readers_and_a_move_does(server, tmp_path):  # noqa: F811
    """y and the folder Deep, under Fin's key inside Ops: an edit and a new name
    there stay under Fin's key and do not go out. The admin says who reads
    them: y into the folder it is in (Ops's readers), Deep with y2 into HR."""
    url, db = server
    t = _team(url, tmp_path)
    _with_hr(t, url)
    h, lap = _hers(db, t, url), t["laptop"]
    client = _client(lap, url)
    client.pull()
    _forge_folder(db, t, h["hers"])
    _signed_by_a_new_device(db, t, url, tmp_path, h["hers"])
    client.pull()
    lap.update_entry(h["y"], fields=_pw("edit"))
    lap.rename_node(h["deep"], "New")
    client.push()
    fin = _key_of(lap, t["fin"])
    for table, item in (("entries", h["y"]), ("nodes", h["deep"])):
        row = lap.db.fetchone(f"SELECT encrypted_meta FROM {table} WHERE id = ?", (item,))
        assert misplaced.header_key(row["encrypted_meta"]) == fin
    assert _reads(t["bob"], url, h["y"]).startswith("<")
    lap.move_node(h["hers"], lap.create_node("Inner", parent_id=t["ops"]))  # still in Ops: no new readers
    client.push()
    assert _reads(t["bob"], url, h["y"]).startswith("<")
    lap.move_entry(h["y"], h["hers"])
    lap.move_node(h["deep"], t["hr"])
    assert client.push()["conflicts"] == []
    assert lap.db.fetchone("SELECT 1 FROM outbox WHERE object_id = ?", (h["deep"],)) is None
    assert [_reads(t["bob"], url, h[i]) for i in ("y", "y2")] == ["edit", "y2"]
    assert lap.read_node(h["deep"])["name"] == "New"
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, h["y2"]) == "y2"


@pytest.mark.parametrize("device", ["web", "new_desktop", "new_desktop, its closing pulls fail"])
def test_a_new_device_takes_nothing_out_of_the_admins_own_folder(server, tmp_path, monkeypatch, device):  # noqa: F811
    """The admin's second device moves Hers into his own folder while Alice's
    edit of y lands. A new device refuses y there (Fin's key); its removal of
    Carol leaves it in the folder the admin put it in."""
    url, db = server
    t = _team(url, tmp_path)
    alice, client = t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("alice"))
    client.push()
    second, other = _new_desktop(url, tmp_path, "second")
    alice.update_entry(y, fields=_pw("alice2"))
    client.push()
    second.move_node(hers, t["mine"])
    _push_and_no_pull(other)  # else her edit goes along with it (package 3.2)
    if device == "web":
        _remove(t, url, tmp_path, "web")
    else:
        vault, new = _new_desktop(url, tmp_path)
        if device != "new_desktop":  # else that pull takes y in and seals it for the folder it is in
            monkeypatch.setattr(SyncClient, "_closing_pull", lambda *_: False)
        revocation.revoke_member(vault, new, t["carol_id"])
        assert new.push()["conflicts"] == []
    assert _server_object(db, y)["parent_ref"] == hers


@pytest.mark.parametrize("device", ["web", "new_desktop"])
def test_what_a_reader_signed_below_a_folder_that_goes_back_stays_out(server, tmp_path, device):  # noqa: F811
    """B3 (D9). Alice's Deep in the forged Hers goes back into Fin; the item
    Carol, who only reads Fin, signed in it does not get the admin's signature."""
    url, db = server
    t = _team(url, tmp_path)
    alice, client = t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    deep = alice.create_node("Deep", parent_id=hers)
    y, planted = (alice.create_entry(deep, name, _pw(name)) for name in ("y", "planted"))
    client.push()
    fin = _key_of(t["laptop"], t["fin"])
    _serve(db, t, planted, "carol", deep, 2, _sealed(
        t, planted, fin, 2, json.dumps({"name": "planted"}).encode(), json.dumps({"fields": []}).encode()))
    _forge_folder(db, t, hers)
    if device == "web":
        _remove(t, url, tmp_path, "web")
    else:
        vault, new = _new_desktop(url, tmp_path)
        revocation.revoke_member(vault, new, t["carol_id"])
        assert new.push()["conflicts"] == []
        for meta in ("writes_under_another_folders_key", "writes_below_a_refused_folder"):
            assert not {deep, y} & set(vault.db.get_meta_json(meta) or {})
    assert _server_object(db, deep)["parent_ref"] == t["fin"]
    row = _server_object(db, y)
    assert (row["parent_ref"], _sealed_with(row)) == (deep, teamlog.current_key(_state(db), t["fin"]))
    assert _reads(alice, url, y) == "y"
    row = _server_object(db, planted)
    assert (row["signature_user_id"], row["version"]) == (t["carol_id"], 2)


def test_a_name_under_fins_key_before_foreign_fields_opens_nothing(server, tmp_path):  # noqa: F811
    """B3 (D15). Alice, a Fin writer, and the server: the fields of the admin's
    own item s behind a name under Fin's key, in Ops. The page's re-key of Fin
    would take it into Fin and seal the admin's password for her."""
    url, db = server
    t = _team(url, tmp_path)
    s = t["s"]
    row, fin = _server_object(db, s), _key_of(t["laptop"], t["fin"])
    payload = bytes(row["payload"])
    fields = payload[4 + int.from_bytes(payload[:4], "big"):]
    name = _sealed(t, s, fin, row["version"], json.dumps({"name": "gift"}).encode(), b"{}")
    name = name[:4 + int.from_bytes(name[:4], "big")]
    _serve(db, t, s, "alice", t["ops"], row["version"], name + fields)
    _remove(t, url, tmp_path, "web")
    assert _server_object(db, s)["signature_user_id"] == t["alice_id"]
    assert _reads(t["alice"], url, s).startswith("<")


def test_an_item_sealed_with_two_keys_names_none():
    """B3 (D15, D16): both readers of the header on the page. An organisation
    without a team log has no other rule that keeps such an item out of the
    page's re-seal under the folder's next key."""
    def envelope(key):
        return b"\x01\x01\x02" + key.encode() + b"\0" * 60

    def item(name, fields):
        name = envelope(name)
        return (len(name).to_bytes(4, "big") + name + envelope(fields)).hex()

    a, b = "0" * 25 + "A", "0" * 25 + "B"
    answer = _run(
        ["payloadDekId", "encryptedPayloadDekId", "webOneKeyPayload", "base64ToBytes", "isEncryptedEnvelope"],
        "const obj = p => ({ object_type: 'entry', payload: Buffer.from(p, 'hex').toString('base64') });"
        "var ENVELOPE_ALG = 1, SCHEMA_VERSION = 1; "
        f"[{item(a, b)!r}, {item(a, a)!r}].flatMap(p => [payloadDekId(obj(p)), encryptedPayloadDekId(obj(p))])",
    )
    assert answer == [None, None, a, a]


@pytest.mark.parametrize("landed", [False, True])
def test_an_item_on_an_earlier_key_of_fin_goes_home_too(server, tmp_path, monkeypatch, landed):  # noqa: F811
    """B3 (D1, D2). The laptop wrote n (offline, or just sent) before a new
    device re-keyed Fin; its pull of the new key was cut off before n was sealed again. The
    next pull brings the signed forged move: n, under the key before, goes
    into Fin on its key of now, as x does. Not yet sent it waits, named, for
    the user, who puts it there (package 3.2)."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    dave_id = _logged_member(url, tmp_path, lap, "dave")
    _share_with_logged_member(url, lap, dave_id, t["fin"], "read")
    n = lap.create_entry(t["sub"], "n", _pw("n"))
    vault, new = _new_desktop(url, tmp_path)
    if landed:  # while the new device makes its re-key: that does not seal n
        assert revocation.revoke_member(vault, None, dave_id) == 1
        assert n in {done["id"] for done in client.push()["accepted"]}
    else:
        assert revocation.revoke_member(vault, new, dave_id) == 1
    new.push()
    assert not landed or _sealed_with(_server_object(db, n)) != _key_of(vault, t["fin"])

    def cut_off():
        raise OSError("cut off")

    with monkeypatch.context() as patch:
        patch.setattr(client, "_reseal_under_successors", cut_off)
        with pytest.raises(OSError, match="cut off"):
            client.pull()
    _forge_folder(db, {**t, "laptop": vault}, t["sub"])
    _signed_by_a_new_device(db, t, url, tmp_path, t["sub"])
    client.pull()
    if not landed:
        assert client.push()["reseal_waits"] == {n: misplaced.SEALED_FOR_OTHERS}
        assert n not in {o["id"] for o in db._storage["vault_objects"]}
        lap.move_entry(n, t["fin"])
    for _ in range(2):
        assert client.push()["conflicts"] == []
        client.pull()
    row = _server_object(db, n)
    assert (row["parent_ref"], _sealed_with(row)) == (t["fin"], _key_of(vault, t["fin"]))
    assert _reads(t["alice"], url, n) == "n"
    assert _reads(t["bob"], url, n).startswith("<")


@pytest.mark.parametrize("damaged", [None, "fields", "no_item"])
@pytest.mark.parametrize("device", ["open_page", "laptop", "move"])
def test_the_last_edit_of_a_member_comes_along(server, tmp_path, device, damaged):  # noqa: F811
    """Alice edits y while the admin's second device moves her folder to Ops:
    the laptop and an open page refuse her edit there and hold y as it was.
    The re-key, and the admin's own move on, seal her edit, not the copy
    before it. Damaged, or no item once opened, nobody can read that edit:
    the copy held goes."""
    url, db = server
    t = _team(url, tmp_path)
    _with_hr(t, url)
    lap, client, alice, hers_client = t["laptop"], _client(t["laptop"], url), t["alice"], _client(t["alice"], url)
    hers = alice.create_node("Hers", parent_id=t["fin"])
    y = alice.create_entry(hers, "y", _pw("before"))
    hers_client.push()
    client.pull()
    tab = _page(url, tmp_path) if device == "open_page" else None
    try:
        second, other = _new_desktop(url, tmp_path, "second")
        alice.update_entry(y, fields=_pw("last"))
        hers_client.push()
        second.move_node(hers, t["ops"])
        _push_and_no_pull(other)  # else her edit goes along to Ops with it (package 3.2)
        if damaged:
            row = _server_object(db, y)
            payload = _damage(bytes(row["payload"])) if damaged == "fields" else _sealed(
                t, y, _key_of(lap, t["fin"]), row["version"], json.dumps({"name": "y"}).encode(), b"[1]")
            _serve(db, t, y, "alice", hers, row["version"], payload)
        for _ in range(2):
            client.pull()
            client.push()
        if tab:
            tab.do("refresh")
            assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        elif device == "laptop":
            _remove(t, url, tmp_path, "laptop")
        else:
            lap.move_node(hers, t["hr"])
            assert client.push()["conflicts"] == []
    finally:
        if tab:
            tab.kill()
    value = "before" if damaged else "last"
    row = _server_object(db, y)
    assert row["parent_ref"] == (hers if device == "move" else t["fin"])
    assert _reads(t["bob"] if device == "move" else t["alice"], url, y) == value
    for _ in range(2):
        client.pull()
        assert client.push()["conflicts"] == []
    assert lap.get_field_value(y, "password") == value


def test_whose_move_is_undone_and_where_home_is(server, tmp_path):  # noqa: F811
    """Weaker survivors D4, D5, D27. A folder of Alice's own that Carol's copy
    put into Fin goes back where it was; moved there by Alice's own other
    device it stays. Two moves in one pull: back to the first folder it was
    in, judged by who signed the last. And nothing goes home into a folder on
    a key that is none of that folder's (its re-key was not sent yet)."""
    url, _db = server
    t = _team(url, tmp_path)
    alice, lap = t["alice"], t["laptop"]
    team, root = local_team_state(alice.db), alice.db.get_meta("root_node_id")
    own = alice.create_node("Own", parent_id=root)
    with alice.db.transaction():
        for held_in, signer in ((root, "alice"), (t["fin"], "carol")):
            misplaced.note_pulled_move(alice.db, own, held_in, t[f"{signer}_id"])
        assert alice.db.get_meta_json(misplaced.PULLED_MOVES_META)[own] == [root, t["carol_id"]]
        alice.db.set_meta_json(misplaced.PULLED_MOVES_META, {})
        alice.db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (t["fin"], own))
        for signer, undone in (("alice", False), ("carol", True)):
            assert misplaced.undo_foreign_move(
                alice.db, alice.dek_mgr, team, own, t["fin"], root, t[f"{signer}_id"]) is undone
    assert alice.read_node(own)["parent_id"] == root
    team, fin, ops = local_team_state(lap.db), _key_of(lap, t["fin"]), _key_of(lap, t["ops"])
    assert misplaced.home(lap.db, lap.dek_mgr, team, fin, None)[:2] == (t["fin"], fin)
    with lap.db.transaction():
        lap.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (ops, t["fin"]))
        assert misplaced.home(lap.db, lap.dek_mgr, team, fin, None) is None


def test_what_came_back_is_found_at_once(server, tmp_path):  # noqa: F811
    """Weaker survivors D11, D23: x, back home after a new desktop's re-key, is
    held there and in no note of a refused copy before any other pull."""
    url, db = server
    t = _team(url, tmp_path)
    _forge_folder(db, t, t["sub"])
    vault, client = _new_desktop(url, tmp_path)
    assert t["x"] in vault.db.get_meta_json("writes_under_another_folders_key")
    revocation.revoke_member(vault, client, t["carol_id"])
    assert not vault.db.get_meta_json("writes_under_another_folders_key")
    assert vault.get_field_value(t["x"], "password") == "v1"
    vault._rebuild_search_index()  # as the app does with what a pull brought
    assert [found["entry_id"] for found in vault.search("x")] == [t["x"]]


@pytest.mark.parametrize("held", ["in_fin", "deleted"])
@pytest.mark.parametrize("device", ["open_page", "laptop"])
def test_a_newer_copy_put_elsewhere_does_not_replace_what_fin_holds(server, tmp_path, device, held):  # noqa: F811
    """Alice, a Fin writer, and the server put a newer copy of y into Ops. The
    device held y in Fin/Hers, or the admin deleted it once a forged move of
    Hers, which his new device signed, showed it in Ops: it stays there, with
    her contents (r2-home review 1 B1), or deleted."""
    url, db = server
    t = _team(url, tmp_path)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", _pw("before"))
    _client(t["alice"], url).push()
    client = _client(t["laptop"], url)
    client.pull()
    if held == "deleted":
        _forge_folder(db, t, hers)
        _signed_by_a_new_device(db, t, url, tmp_path, hers)
        client.pull()
        t["laptop"].delete_entry(y)
        assert y in {done["id"] for done in client.push()["accepted"]}
    tab = _page(url, tmp_path) if device == "open_page" else None
    t["alice"].create_entry(t["fin"], "other", _pw("other"))  # the pull below takes something
    _client(t["alice"], url).push()
    version = _server_object(db, y)["version"] + 1
    _serve(db, t, y, "alice", hers if held == "deleted" else t["ops"], version, _sealed(
        t, y, _key_of(t["laptop"], t["fin"]), version, json.dumps({"name": "y"}).encode(),
        json.dumps({"fields": _pw("elsewhere")}).encode()))
    try:
        if tab:
            tab.do("refresh")
            assert tab.do("revoke", user_id=t["carol_id"])["error"] is None
        else:
            client.pull()
            _remove(t, url, tmp_path, "laptop")
    finally:
        if tab:
            tab.kill()
    if held == "deleted":
        assert _server_object(db, y)["parent_ref"] == hers  # not taken into Fin
    new, _client_of_new = _new_desktop(url, tmp_path)
    row = new.db.fetchone("SELECT node_id, is_deleted FROM entries WHERE id = ?", (y,))
    if held == "deleted":
        assert row is None or row["is_deleted"]
    else:
        assert (row["node_id"], row["is_deleted"]) == (hers, 0)
        assert _reads(new, url, y) == "elsewhere"


@pytest.mark.parametrize("device", ["web", "laptop", "new_desktop"])
def test_a_folder_at_the_last_version_with_an_item_in_it_stops_no_removal(server, tmp_path, device):  # noqa: F811
    """B1, a folder this time: with no version left it stays, and what is in it
    does not go under Fin's next key in there (the server refuses the batch)."""
    url, db = server
    t = _team(url, tmp_path)
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    t["alice"].create_entry(hers, "y", _pw("y"))
    _client(t["alice"], url).push()
    _serve(db, t, hers, "alice", t["ops"], MAX_OBJECT_VERSION, _sealed(
        t, hers, _key_of(t["laptop"], t["fin"]), MAX_OBJECT_VERSION, json.dumps({"name": "Hers"}).encode()))
    old = _key_of(t["laptop"], t["fin"])
    if device == "new_desktop":
        vault, client = _new_desktop(url, tmp_path)
        revocation.revoke_member(vault, client, t["carol_id"])
        assert client.push()["conflicts"] == []
    else:
        _client(t["laptop"], url).pull()
        _remove(t, url, tmp_path, device)
    _removed(t, url, "carol", old)


def test_carols_copy_under_opss_key_does_not_replace_the_one_held(server, tmp_path):  # noqa: F811
    """Carol, a Fin reader, seals x in Sub again under Ops's key. The laptop
    refuses that copy; it is no newer edit of x, which stays under Fin's key.
    (The page: tests/test_r13_int9_rekey_over_a_refused_copy.py.)"""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    _forge_x(db, t)
    client.pull()
    assert t["x"] in lap.db.get_meta_json("writes_under_another_folders_key")
    client.push()  # seals again what has to be
    row = lap.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (t["x"],))
    assert misplaced.header_key(row["encrypted_meta"]) == _key_of(lap, t["fin"])


def test_an_edit_of_what_hangs_in_the_root_while_the_log_is_withheld_takes_it_from_nobody(server, tmp_path):  # noqa: F811
    """The admin's new device re-keys Fin and renames Deep; the server withholds
    those log records from the laptop, whose full resync hangs x in the root
    (Deep is on a key its log does not name). An edit there stays under Fin's
    key and waits: sealed for the root, Alice lost x to it. The pull that ends
    the push brings the log and x in Deep: a question from then on (package 3.2)."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    vault, new = _new_desktop(url, tmp_path)
    deep = vault.create_node("Deep", parent_id=t["fin"])
    new.push()
    client.pull()
    x = lap.create_entry(deep, "x", _pw("v1"))
    client.push()
    new.pull()
    before = list(db._storage["team_log"])
    revocation.revoke_member(vault, new, t["carol_id"])
    vault.rename_node(deep, "Renamed")
    new.push()
    whole, db._storage["team_log"] = list(db._storage["team_log"]), before
    client.full_resync(confirmed=True)
    row = lap.db.fetchone("SELECT node_id, encrypted_meta FROM entries WHERE id = ?", (x,))
    assert row["node_id"] == lap.db.get_meta("root_node_id")
    key = misplaced.header_key(row["encrypted_meta"])
    lap.update_entry(x, fields=_pw("edit"))
    sent = client.push()
    assert [c["id"] for c in sent["conflicts"]] == [x] and "reseal_waits" not in sent
    db._storage["team_log"] = whole
    client.pull()
    client.push()
    row = lap.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (x,))
    assert misplaced.header_key(row["encrypted_meta"]) == key
    assert lap.get_field_value(x, "password") == "edit"
    assert _server_object(db, x)["parent_ref"] == deep
    assert _reads(t["alice"], url, x) == "v1"
