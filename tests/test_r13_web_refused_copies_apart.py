"""web-p7 (web-rebase review 9 N1, P7): the page keeps the folder and item
copies the team log refused apart from the copies it took (real server).

The admin shares Fin with Alice (write) and Carol (read), and Ops with Carol
(write) and Bob (read). Fin/Sub (a folder with no key of its own) holds item
x. Carol, who only reads Fin but writes in Ops and holds Ops's key, works with
the server: it serves Sub one version up with parent Ops (and, but for the
`only_sub` case, x one version up with its exact plaintext), sealed under
Ops's key and signed by Carol.

Before, the page's pull refused those copies (the team log: Carol may not
write in Fin) but stored them: its write key followed the stored Sub into Ops,
and the next pull, a full pull (Use the server's version, a reload) or a
second delta pull judged the stored copies against themselves and took the
move. The admin's next ordinary edit of x went out signed by the admin under
Ops's key: Bob (an Ops reader never in Fin) read it, and Alice (a Fin writer)
lost x (TeamKeyRefused) for good - x1 and a leak, on a32f7f5 and f9e3773.

Now the copies the log refuses stay apart (state.refusedCopies); what a write
takes (its folder's tree, its key, who may write it) is read from the copies
taken, and every pull judges against them. The server, which judges in its
own (forged) tree, refuses the edit under Fin's key; Keep my changes, the
user's choice, puts Sub back where the page took it (one version above the
refused copy, signed by the admin) and sends the edit under Fin's key: Alice
reads it, Bob never does.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from sezam import cli, key_vouchers
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from sezam.vault.sealed import open_sealed
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_web_rebase_over_a_forged_move import OFFLINE, _forge, _key_of, _reads
from tests.test_r13_web_rebase_over_a_move import _kept_and_moved
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _team(url, tmp_path, carol_writes_fin=False):
    laptop = _vault(tmp_path / "laptop", "admin")
    ops = laptop.create_node("Ops")
    fin = laptop.create_node("Fin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    carol_id, carol = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    _share_with_logged_member(url, laptop, alice_id, fin, "write")
    _share_with_logged_member(url, laptop, carol_id, fin, "write" if carol_writes_fin else "read")
    _share_with_logged_member(url, laptop, carol_id, ops, "write")
    _share_with_logged_member(url, laptop, bob_id, ops, "read")
    sub = laptop.create_node("Sub", parent_id=fin)
    x = laptop.create_entry(sub, "x", [{"key": "password", "value": "v1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    for member in (alice, bob, carol):  # their devices are in step before the attack
        _client(member, url).pull()
    return {"laptop": laptop, "alice": alice, "bob": bob, "carol": carol, "carol_id": carol_id,
            "ops": ops, "fin": fin, "sub": sub, "x": x}


def _forge_move(db, t, only_sub=False):
    """Carol's copies of Sub (moved into Ops) and of x, under Ops's key."""
    laptop = t["laptop"]
    fin_dek, ops_dek = _key_of(laptop, t["fin"]), _key_of(laptop, t["ops"])
    fin_key, ops_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek)), bytes(laptop.dek_mgr.unlock_dek(ops_dek))
    sub_row, x_row = copy.deepcopy(_server_object(db, t["sub"])), copy.deepcopy(_server_object(db, t["x"]))
    _forge(db, t["carol"], t["carol_id"], sub_row, fin_key, ops_key, ops_dek, t["ops"])
    if not only_sub:
        _forge(db, t["carol"], t["carol_id"], x_row, fin_key, ops_key, ops_dek, t["sub"])


def _parent_shown(tab_view, node):
    return next((n["parent_ref"] for n in tab_view["nodes"] if n["id"] == node), None)


def _assert_saved_in_fin(db, t, url, admin_id):
    """x and Sub as the admin's page put them back: Fin's audience only."""
    laptop = t["laptop"]
    x_row, sub_row = _server_object(db, t["x"]), _server_object(db, t["sub"])
    assert x_row["signature_user_id"] == admin_id, x_row
    assert _server_entry_dek(db, t["x"]) == _key_of(laptop, t["fin"]), "the edit went out under another key"
    assert sub_row["parent_ref"] == t["fin"] and sub_row["signature_user_id"] == admin_id, sub_row
    assert _reads(t["alice"], url, t["x"]) == "web-edit"
    assert _reads(t["bob"], url, t["x"]) != "web-edit"


def _never_under_ops(db, t):
    if _server_object(db, t["x"])["signature_user_id"] != t["carol_id"]:
        assert _server_entry_dek(db, t["x"]) != _key_of(t["laptop"], t["ops"]), \
            "the admin's edit went out under Ops's key (Ops's readers read it)"


@pytest.mark.parametrize("pull", ["delta", "twice", "use_server", "reload"])
def test_an_edit_after_a_forged_move_stays_in_its_folder(server, tmp_path, pull):  # noqa: F811
    """Red on f9e3773: the edit went out under Ops's key (Bob read it); after
    a full pull (Use the server's version, a reload) the page even showed Sub
    in Ops."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_move(db, t)
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        if pull == "twice":
            assert tab.do("refresh")["error"] is None
        elif pull == "use_server":  # the banner's full pull (nothing queued)
            assert tab.do("use_server")["error"] is None
        elif pull == "reload":
            idb = tab.close()
            tab = WebTab(url, tmp_path / "tab2.log", idb=idb)
            assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        view = tab.do("view")["view"]
        assert _parent_shown(view, t["sub"]) == t["fin"], view["nodes"]
        assert next(e for e in view["entries"] if e["id"] == t["x"])["password"] == "v1"
        saved = tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        _never_under_ops(db, t)
        # The server judges in its own tree: refused, a conflict with its ways out.
        assert saved["view"]["dirty"] == [t["x"]] and saved["view"]["conflicts"] == [t["x"]], saved
        retried = tab.do("retry")
        _never_under_ops(db, t)
        assert retried["keep_offered"] and retried["view"]["conflicts"] == [t["x"]], retried
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None, kept
        assert not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
        assert _parent_shown(kept["view"], t["sub"]) == t["fin"]
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def test_an_edit_after_a_forged_folder_move_alone(server, tmp_path):  # noqa: F811
    """Only Sub is forged; x is the admin's own copy under Fin's key. Red on
    f9e3773: the edit followed the stored Sub into Ops's key."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_move(db, t, only_sub=True)
        assert tab.do("refresh")["error"] is None
        tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        _never_under_ops(db, t)
        tab.do("retry")
        _never_under_ops(db, t)
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def test_a_queued_edit_kept_over_a_forged_move(server, tmp_path):  # noqa: F811
    """Review 9's P9: the admin's offline edit, Carol's forged move, Keep.
    Red on f9e3773: Keep sent x v3 under Ops's key; Bob read 'web-edit'."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [t["x"]], saved
        _forge_move(db, t)
        refreshed = tab.do("refresh")
        assert refreshed["view"]["conflicts"] == [t["x"]] and refreshed["keep_offered"], refreshed
        kept = tab.do("keep_mine", confirm=True)
        _never_under_ops(db, t)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def test_use_the_servers_version_over_a_forged_move_takes_no_move(server, tmp_path):  # noqa: F811
    """The other way out of P9: the queued edit is dropped, the page keeps Sub
    and x where it took them, and the next edit stays in Fin. Red on f9e3773:
    the full pull took the move, the next edit went under Ops's key."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "lost"}], fail=OFFLINE)
        _forge_move(db, t)
        tab.do("refresh")
        used = tab.do("use_server")
        assert used["error"] is None and not used["view"]["dirty"] and not used["view"]["conflicts"], used
        assert _parent_shown(used["view"], t["sub"]) == t["fin"], used["view"]["nodes"]
        tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        _never_under_ops(db, t)
        tab.do("retry")
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def test_an_edit_over_a_forged_copy_in_place_replaces_it(server, tmp_path):  # noqa: F811
    """Carol forges x in place (Fin's key, still in Sub) with new content: the
    log refuses it and the page keeps v1. The admin's edit is made on the
    server's copy and replaces it at once (the desktop's R18-H3 does the same
    on its push); no conflict, Alice reads the edit."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    laptop = t["laptop"]
    fin_dek = _key_of(laptop, t["fin"])
    fin_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek))
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["x"])),
               fin_key, fin_key, fin_dek, t["sub"])
        refreshed = tab.do("refresh")
        assert next(e for e in refreshed["view"]["entries"] if e["id"] == t["x"])["password"] == "v1"
        saved = tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        assert saved["error"] is None and not saved["view"]["dirty"] and not saved["view"]["conflicts"], saved
    finally:
        tab.kill()
    assert _server_object(db, t["x"])["signature_user_id"] == admin_id
    assert _reads(t["alice"], url, t["x"]) == "web-edit"


def test_an_honest_edit_below_a_forged_move_is_shown(server, tmp_path):  # noqa: F811
    """The admin's desktop edits x (Fin's key) before Carol forges Sub's move;
    the page pulls both at once. Each copy is judged in the tree the page took:
    Sub refused, x taken. Red on f9e3773: x was judged in the forged tree
    ('sealed with another folder's team key') and the page kept showing v1."""
    url, db = server
    t = _team(url, tmp_path)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        t["laptop"].update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
        assert _client(t["laptop"], url).push()["conflicts"] == []
        _forge_move(db, t, only_sub=True)
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        assert _parent_shown(refreshed["view"], t["sub"]) == t["fin"]
        assert next(e for e in refreshed["view"]["entries"] if e["id"] == t["x"])["password"] == "desk-edit"
    finally:
        tab.kill()


def test_a_real_move_by_a_writer_of_both_folders_is_followed(server, tmp_path):  # noqa: F811
    """Not over-broad: Carol writes in Fin and in Ops, so her move of Sub into
    Ops is one the log takes; the page follows it and the next edit goes out
    under Ops's key (Bob, an Ops reader, reads it: x is in Ops now)."""
    url, db = server
    t = _team(url, tmp_path, carol_writes_fin=True)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_move(db, t)
        refreshed = tab.do("refresh")
        assert _parent_shown(refreshed["view"], t["sub"]) == t["ops"], refreshed["view"]["nodes"]
        saved = tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        assert saved["error"] is None and not saved["view"]["dirty"], saved
    finally:
        tab.kill()
    assert _server_entry_dek(db, t["x"]) == _key_of(t["laptop"], t["ops"])
    assert _reads(t["bob"], url, t["x"]) == "web-edit"


def _rollback(db, rows):
    top = max(obj.get("commit_seq") or 0 for obj in db._storage["vault_objects"])
    for i, saved in enumerate(rows):
        row = _server_object(db, saved["id"])
        row.clear()
        row.update(copy.deepcopy(saved), commit_seq=top + 1 + i)
    counter = db._storage["commit_counter"][0]  # and the next commit comes after it
    counter["next_seq"] = max(counter["next_seq"], top + 1 + len(rows))


@pytest.mark.parametrize("way_out", ["keep", "use_server"])
def test_a_queued_edit_below_a_folder_moved_elsewhere_gets_a_way_out(server, tmp_path, way_out):  # noqa: F811
    """Web-rebase P5. The page queues an offline edit of x (Fin's key). The
    admin's desktop moves Sub into Ops (signed, the log takes it); the server
    keeps x at v1 (the move's re-seal of x held back). The write rule then
    refused the queued edit ("sealed with another folder's team key") with no
    conflict on every Retry: no Keep, no "Use the server's version" (red on
    f9e3773). Now it is a conflict: "Use the server's version" drops
    it. Keep gives it to no new reader (package 3.2: it was typed for Fin's):
    it stays, readable and named, until the user puts it into a folder himself;
    either ends with nothing queued."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", id=t["x"],
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [t["x"]], saved
        x_v1 = copy.deepcopy(_server_object(db, t["x"]))
        desk = _client(laptop, url)
        desk.pull()
        laptop.move_node(t["sub"], t["ops"])
        assert desk.push()["conflicts"] == []
        _rollback(db, [x_v1])
        assert tab.do("refresh")["error"] is None
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [t["x"]] and retried["keep_offered"], retried
        assert _server_object(db, t["x"])["version"] == x_v1["version"]
        if way_out == "keep":
            _kept_and_moved(tab, db, t["x"], t["ops"])
        else:
            done = tab.do("use_server")
            assert done["error"] is None and not done["view"]["dirty"] and not done["view"]["conflicts"], done
        again = tab.do("retry")
        assert again["error"] is None and not again["view"]["dirty"], again
    finally:
        tab.kill()
    row = _server_object(db, t["x"])
    if way_out == "keep":
        assert row["signature_user_id"] == admin_id and row["version"] > x_v1["version"], row
        assert _server_entry_dek(db, t["x"]) == _key_of(laptop, t["ops"])
        assert _reads(t["bob"], url, t["x"]) == "web-edit"
    else:
        assert row["payload_hash"] == x_v1["payload_hash"], row


def test_a_queued_edit_below_a_forged_folder_move_follows_no_move(server, tmp_path):  # noqa: F811
    """P5 with a lying server: Carol forges Sub's move alone (x stays the
    admin's v1 under Fin's key). The page keeps Sub in Fin and its queued edit
    under Fin's key; the server, judging in its forged tree, refuses it. Keep
    puts Sub back and sends the edit under Fin's key: no forged move followed."""
    url, db = server
    t = _team(url, tmp_path)
    admin_id = t["laptop"].db.get_meta("user_id")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        _forge_move(db, t, only_sub=True)
        assert tab.do("refresh")["error"] is None
        retried = tab.do("retry")
        _never_under_ops(db, t)
        assert retried["view"]["conflicts"] == [t["x"]] and retried["keep_offered"], retried
        kept = tab.do("keep_mine", confirm=True)
        assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    finally:
        tab.kill()
    _assert_saved_in_fin(db, t, url, admin_id)


def _forge_edit(db, signer, signer_id, row, key, dek_id, value):
    """`row`'s server copy one version up with the password `value`, under
    `key`, signed by `signer` (an edit in place)."""
    payload = bytes(row["payload"])
    oid, version = row["id"], row["version"] + 1
    n = int.from_bytes(payload[:4], "big")
    parts = [(payload[4:4 + n], BlobKind.ENTRY_META), (payload[4 + n:], BlobKind.ENTRY_DATA)]
    sealed = []
    for blob, kind in parts:
        plain = bytes(open_sealed(blob, key, oid, row["version"], kind, deleted=False)[0])
        if kind == BlobKind.ENTRY_DATA:
            plain = plain.replace(b'"v1"', json.dumps(value).encode())
        sealed.append(encrypt(plaintext=plain, dek=key, dek_id=ulid_to_bytes(dek_id),
                              object_id=ulid_to_bytes(oid), version=version, blob_kind=kind))
    forged = len(sealed[0]).to_bytes(4, "big") + sealed[0] + sealed[1]
    digest = hashlib.sha256(forged).hexdigest()
    message = key_vouchers.signed_message(oid, "entry", row["parent_ref"], None, 0, version, digest)
    signature = signer.keypair.to_nacl_signing_key().sign(message).signature
    counter = db._storage["commit_counter"][0]
    seq = counter["next_seq"]
    counter["next_seq"] += 1
    cur = _server_object(db, oid)
    cur.update(payload=forged, payload_hash=digest, version=version, signature_user_id=signer_id, commit_seq=seq,
               client_signature=(signature if isinstance(cur["client_signature"], (bytes, bytearray))
                                 else signature.hex()))


def test_a_copy_the_log_lets_in_later_is_shown(server, tmp_path):  # noqa: F811
    """Carol, a read member of Fin, edits x in place (refused: the page keeps
    showing v1); then the admin gives her write in Fin. The next pull takes
    the copy it refused before (nothing sends it again) and shows it, not the
    copy shown before (state machine seed SecondAdminMachine@40: an item kept
    shown, undecryptable, under a key the page no longer held)."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    fin_dek = _key_of(laptop, t["fin"])
    fin_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek))
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_edit(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["x"])), fin_key, fin_dek,
                    "carol")
        refreshed = tab.do("refresh")
        assert next(e for e in refreshed["view"]["entries"] if e["id"] == t["x"])["password"] == "v1"
        _share_with_logged_member(url, laptop, t["carol_id"], t["fin"], "write")
        refreshed = tab.do("refresh")
        assert refreshed["error"] is None, refreshed
        shown = next(e for e in refreshed["view"]["entries"] if e["id"] == t["x"])
        assert shown["password"] == "carol", shown
    finally:
        tab.kill()
