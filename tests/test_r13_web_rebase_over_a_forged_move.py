"""N4 review 8 B1: a forged folder move under a queued web edit (real server).

The admin shares Fin with Alice (write) and Carol (read), and Ops with Carol
(write) and Bob (read). Fin/Sub (a folder with no key of its own) holds item
x. The admin's page queues an offline edit of x.

Carol, who only reads Fin but writes in Ops and holds Ops's key, works with
the server: it serves Sub one version up with parent Ops and x one version up
with its exact plaintext, both sealed under Ops's key and signed by Carol.
The page's pull refuses both copies (the team log: Carol may not write in
Fin), and its view keeps Sub in Fin, but it stores them. The automatic
rebase's key choice followed the stored Sub into Ops and its authority check
judged the stored copies against themselves: the page took the forged move
for a re-key that changed nothing and sent the admin's new secret as x v3,
signed by the admin, under Ops's key. Bob (an Ops reader who never was in
Fin) read it, and Alice (a Fin writer) lost x (TeamKeyRefused) for good,
also after the server turned honest: x1-class. On a32f7f5 the same steps
leave a conflict and nothing is sent.

Now the automatic rebase seals only under the core's successor of the
change's own key (a re-key), never under another key tree: the conflict
stays, nothing is sent, Bob never reads the edit, and "Use the server's
version" empties the queue.
"""

from __future__ import annotations

import copy
import hashlib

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
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

OFFLINE = {"method": "POST", "path": "/api/sync", "mode": "before"}


def _key_of(vault, node):
    return vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node,))[0]


def _forge(db, signer, signer_id, row, old_key, new_key, new_dek_id, parent):
    """The server's copy of `row` one version up, the same plaintext sealed
    under `new_key` with `parent`, signed by `signer` (a commit of its own)."""
    payload = bytes(row["payload"])
    oid, version = row["id"], row["version"] + 1
    if row["object_type"] == "entry":
        n = int.from_bytes(payload[:4], "big")
        parts = [(payload[4:4 + n], BlobKind.ENTRY_META), (payload[4 + n:], BlobKind.ENTRY_DATA)]
    else:
        parts = [(payload, BlobKind.NODE_META)]
    sealed = []
    for blob, kind in parts:
        plain = open_sealed(blob, old_key, oid, row["version"], kind, deleted=False)[0]
        sealed.append(encrypt(plaintext=bytes(plain), dek=new_key, dek_id=ulid_to_bytes(new_dek_id),
                              object_id=ulid_to_bytes(oid), version=version, blob_kind=kind))
    forged = (len(sealed[0]).to_bytes(4, "big") + sealed[0] + sealed[1]) if len(sealed) == 2 else sealed[0]
    digest = hashlib.sha256(forged).hexdigest()
    message = key_vouchers.signed_message(oid, row["object_type"], parent, None, 0, version, digest)
    signature = signer.keypair.to_nacl_signing_key().sign(message).signature
    counter = db._storage["commit_counter"][0]
    seq = counter["next_seq"]
    counter["next_seq"] += 1
    cur = _server_object(db, oid)
    cur.update(payload=forged, payload_hash=digest, version=version, is_deleted=0, parent_ref=parent,
               signature_user_id=signer_id, commit_seq=seq,
               client_signature=(signature if isinstance(cur["client_signature"], (bytes, bytearray))
                                 else signature.hex()))
    return digest


def _reads(member, url, x):
    _client(member, url).pull()
    try:
        return member.get_field_value(x, "password")
    except Exception as err:  # noqa: BLE001  (no key of the member's opens x)
        return f"<{type(err).__name__}>"


def test_a_forged_move_by_a_read_member_gets_no_rebase(server, tmp_path):  # noqa: F811
    """Red on d43642d: refresh rebased the queued edit with no conflict, and
    Retry sent x v3 under Ops's key: Bob read 'web-edit'."""
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    ops = laptop.create_node("Ops")
    fin = laptop.create_node("Fin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    bob_id, bob = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    carol_id, carol = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    _share_with_logged_member(url, laptop, alice_id, fin, "write")
    _share_with_logged_member(url, laptop, carol_id, fin, "read")
    _share_with_logged_member(url, laptop, carol_id, ops, "write")
    _share_with_logged_member(url, laptop, bob_id, ops, "read")
    sub = laptop.create_node("Sub", parent_id=fin)
    x = laptop.create_entry(sub, "x", [{"key": "password", "value": "v1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    fin_dek, ops_dek = _key_of(laptop, fin), _key_of(laptop, ops)
    assert _server_entry_dek(db, x) == fin_dek
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="entry", id=x,
                       fields=[{"key": "password", "value": "web-edit"}], fail=OFFLINE)
        assert saved["view"]["dirty"] == [x], saved
        fin_key, ops_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek)), bytes(laptop.dek_mgr.unlock_dek(ops_dek))
        sub_row, x_row = copy.deepcopy(_server_object(db, sub)), copy.deepcopy(_server_object(db, x))
        _forge(db, carol, carol_id, sub_row, fin_key, ops_key, ops_dek, ops)
        forged_x = _forge(db, carol, carol_id, x_row, fin_key, ops_key, ops_dek, sub)
        refreshed = tab.do("refresh")
        # No rebase onto the forged copy: the conflict stays, with its way out.
        assert refreshed["view"]["conflicts"] == [x] and refreshed["view"]["dirty"] == [x], refreshed
        retried = tab.do("retry")
        assert retried["view"]["conflicts"] == [x], retried
        # Nothing went out: x is still Carol's forged copy.
        row = _server_object(db, x)
        assert row["payload_hash"] == forged_x and row["version"] == x_row["version"] + 1, row
        assert row["signature_user_id"] == carol_id, row
        used = tab.do("use_server")
        assert used["error"] is None and not used["view"]["dirty"] and not used["view"]["conflicts"], used
        assert _server_object(db, x)["payload_hash"] == forged_x
    finally:
        tab.kill()
    # Bob, an Ops reader never in Fin, never reads the admin's edit.
    assert _reads(bob, url, x) != "web-edit"
    assert _server_object(db, x)["signature_user_id"] == carol_id
    for vault in (laptop, alice, bob, carol):
        vault.lock()
