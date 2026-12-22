"""web-p7 review 5 (OPERATOR RULE, real server): the desktop's write audit
never deletes a row because of a server copy this device never applied.

The team of tests/test_r13_desktop_forged_deep_chain.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read);
Fin/Sub holds the admin's x v1. Carol, with the server, re-signs x in place
(v2, Carol's signature). The team log refuses that copy: Carol only reads Fin.

The audit (_audit_applied_writes) judges the server's whole state from 0 and
deletes the held rows it refuses: it exists for the copies an older client
applied (the held row is that very server copy). Before, it also judged a
copy this device never applied: one that lands between the delta pull's fetch
and the audit's own snapshot (a concurrent commit; a lying server can serve
it in the snapshot only). It refused Carol's x and DELETEd the admin's own x
v1 and its history; the next pull recorded the refusal, so x never came back
('Entry not found'). The audit runs once, after a database an older client
synced or after any move taken that goes too deep: an honest one is enough.
Now a copy whose held row is another one (the row's own copy, or its base if
a write of it is queued) is set apart: the next delta pull judges it.

What an older client applied is still removed: there the held row is the
server's copy, or with an edit queued on it, the copy the edit stands on.

Review 5 B2: a move held back (below a folder this device does not know)
does not land either, so it does not count as a move that goes too deep.
"""

from __future__ import annotations

import copy
import hashlib

import pytest

from sezam import key_vouchers
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault import outbox
from sezam.vault.sealed import open_sealed
from sezam.vault.sync_writers import DEFERRED_WRITES_META, REFUSED_COPIES_META, WRITES_AUDITED_META
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_forged_deep_chain import _chain_team, _held, _intact, _saved_in_fin
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review7_forged_root_folder_desktop_h4 import (  # noqa: F401  (fixture)
    _applied_by_an_old_client, _only_the_honest_writes_left, forged,
)


def _keys(t, tree):
    dek = _key_of(t["laptop"], t[tree])
    return bytes(t["laptop"].dek_mgr.unlock_dek(dek)), dek


def _forge_x_in_place(db, t):
    """Carol's copy of x one version up, its plaintext and key unchanged."""
    fin_key, fin_dek = _keys(t, "fin")
    return _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, t["x"])),
                  fin_key, fin_key, fin_dek, t["sub"])


def _forge_x_at_its_version(db, t):
    """Review 6 B1: Carol's copy of x at x's own version (v1), the same
    plaintext sealed again under Fin's key: a new payload, signed by Carol,
    a commit of its own. Only its payload hash tells it from the row held."""
    fin_key, fin_dek = _keys(t, "fin")
    row = _server_object(db, t["x"])
    payload, oid, version = bytes(row["payload"]), row["id"], row["version"]
    n = int.from_bytes(payload[:4], "big")
    sealed = [encrypt(plaintext=bytes(open_sealed(blob, fin_key, oid, version, kind, deleted=False)[0]),
                      dek=fin_key, dek_id=ulid_to_bytes(fin_dek), object_id=ulid_to_bytes(oid),
                      version=version, blob_kind=kind)
              for blob, kind in ((payload[4:4 + n], BlobKind.ENTRY_META), (payload[4 + n:], BlobKind.ENTRY_DATA))]
    forged = len(sealed[0]).to_bytes(4, "big") + sealed[0] + sealed[1]
    assert forged != payload
    digest = hashlib.sha256(forged).hexdigest()
    signature = t["carol"].keypair.to_nacl_signing_key().sign(
        key_vouchers.signed_message(oid, "entry", t["sub"], None, 0, version, digest)).signature
    counter = db._storage["commit_counter"][0]
    seq = counter["next_seq"]
    counter["next_seq"] += 1
    row.update(payload=forged, payload_hash=digest, is_deleted=0, parent_ref=t["sub"],
               signature_user_id=t["carol_id"], commit_seq=seq,
               client_signature=(signature if isinstance(row["client_signature"], (bytes, bytearray))
                                 else signature.hex()))
    return digest


def _when_the_audit_fetches(desk, action):
    """`action` commits on the server after the delta pull's fetch, just
    before the audit fetches the server's whole state."""
    audit = desk._audit_applied_writes

    def audited():
        action()
        return audit()
    desk._audit_applied_writes = audited


def _refused_next_pull(member, url, t, digest, held, version=2):
    """The next pull judges Carol's copy as any delta pull does: refused,
    and the row held for x stays."""
    again = _client(member, url).pull()
    assert again.get("skipped", 0) >= 1 and "removed_unauthorized" not in again, again
    assert (member.db.get_meta_json(REFUSED_COPIES_META) or {}).get(t["x"]) == [version, digest]
    assert _held(member, t) == held


@pytest.mark.parametrize("forgery", ["one-version-up", "same-version"])
@pytest.mark.parametrize("victim", ["laptop", "alice", "laptop-queued"])
def test_the_audit_keeps_a_row_whose_server_copy_it_never_applied(server, tmp_path, victim, forgery):  # noqa: F811
    """The audit runs as for a database an older client synced (its mark
    cleared). Red on 8b196c8: removed_unauthorized=1, x deleted on the
    admin's laptop and on Alice's desktop, and still gone after the next
    pull ('Entry not found'). Review 6 B1: Carol's copy also at x's own
    version (v1, a new payload): only the payload hash tells it from the
    row held. Mutant DS40 (the version alone compared) deletes x there."""
    url, db = server
    t = _chain_team(url, tmp_path, 2)
    member = t[victim.split("-")[0]]
    desk = _client(member, url)
    desk.pull()
    if victim == "laptop-queued":
        member.update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    member.db.execute("DELETE FROM vault_meta WHERE key = ?", (WRITES_AUDITED_META,))
    forged = []
    same = forgery == "same-version"
    forge = _forge_x_at_its_version if same else _forge_x_in_place
    _when_the_audit_fetches(desk, lambda: forged.append(forge(db, t)))
    audited = desk.pull()
    assert forged and audited.get("removed_unauthorized") == 0, audited
    assert member.db.get_meta(WRITES_AUDITED_META) == "1"
    queued = victim == "laptop-queued"
    held = {**_intact(t), "x": (2 if queued else 1, t["sub"])}
    assert _held(member, t) == held and outbox.has_write(member.db, t["x"]) == queued
    expected = "desk-edit" if queued else "v1"
    assert member.get_field_value(t["x"], "password") == expected
    _refused_next_pull(member, url, t, forged[0], held, 1 if same else 2)
    assert member.get_field_value(t["x"], "password") == expected
    if member is t["alice"]:
        return

    # The admin's edit of x ends saved under Fin's key over Carol's refused
    # copy: Alice reads it, Bob does not.
    if not queued:
        member.update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    for _ in range(3):
        for conflict in desk.push()["conflicts"]:
            assert conflict["id"] == t["x"], conflict
            desk.resolve_conflict(t["x"], "local")
        desk.pull()
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(member.db, t["x"])
    _saved_in_fin(db, t, url, t["x"], "desk-edit")


def test_the_audit_after_a_taken_deep_move_removes_only_what_is_too_deep(server, tmp_path):  # noqa: F811
    """No meta changed: Carol, an Ops writer, moves the admin's Ops/F (with
    item y) below the admin's chain Ops/C1..C61. The move is taken and puts
    y too deep, so the pull runs the audit, and Carol's x lands in between.
    Red on 8b196c8: removed_unauthorized=2, the admin's own x deleted with y
    and gone after the next pull. Now only y (too deep) goes."""
    url, db = server
    t = _chain_team(url, tmp_path, 2)
    laptop = t["laptop"]
    prev = t["ops"]
    for i in range(1, 62):
        prev = laptop.create_node(f"C{i}", parent_id=prev)
    f = laptop.create_node("F", parent_id=t["ops"])
    y = laptop.create_entry(f, "y", [{"key": "password", "value": "y1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    _client(t["carol"], url).pull()
    desk = _client(laptop, url)
    desk.pull()
    assert laptop.db.get_meta(WRITES_AUDITED_META) == "1"
    ops_key, ops_dek = _keys(t, "ops")
    _forge(db, t["carol"], t["carol_id"], copy.deepcopy(_server_object(db, f)), ops_key, ops_key, ops_dek, prev)
    forged = []
    _when_the_audit_fetches(desk, lambda: forged.append(_forge_x_in_place(db, t)))
    audited = desk.pull()
    assert forged and audited.get("removed_unauthorized") == 1, audited
    assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (f,))["parent_id"] == prev
    assert laptop.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (y,)) is None
    assert _held(laptop, t) == _intact(t)
    assert laptop.get_field_value(t["x"], "password") == "v1"
    _refused_next_pull(laptop, url, t, forged[0], _intact(t))
    assert laptop.get_field_value(t["x"], "password") == "v1"


def test_the_audit_removes_a_forgery_an_older_client_applied_under_a_queued_edit(forged, monkeypatch):
    """The forged folder and item of tests/test_review7_forged_root_folder_desktop_h4.py
    as a desktop from before the check applied them, and the user's edit of
    the forged item queued on it: the copy that edit stands on is the
    server's (its base), so the audit judges it and removes the forgery.
    Mutant DS39 (the held copy of a queued row taken from the row itself)
    keeps the phishing item."""
    url, laptop, root, folder, (entry, own_item, shared_key_item), personal, _alice = forged
    _applied_by_an_old_client(laptop, url, folder, monkeypatch)
    laptop.update_entry(entry, fields=[{"key": "password", "value": "typed-in"}])
    assert outbox.has_write(laptop.db, entry)
    audited = _client(laptop, url).pull()
    assert audited.get("removed_unauthorized", 0) >= 2, audited
    _only_the_honest_writes_left(laptop, root, folder, entry, own_item, shared_key_item, personal)
    assert not outbox.has_write(laptop.db, entry)


def _forge_new_folder(db, t, signer, template, parent):
    """A folder of `signer`'s the server never had before, below `parent`:
    `template`'s name sealed under Fin's key (a commit of its own)."""
    fin_key, fin_dek = _keys(t, "fin")
    oid = new_ulid()
    plain = open_sealed(bytes(template["payload"]), fin_key, template["id"], template["version"],
                        BlobKind.NODE_META, deleted=False)[0]
    payload = encrypt(plaintext=bytes(plain), dek=fin_key, dek_id=ulid_to_bytes(fin_dek),
                      object_id=ulid_to_bytes(oid), version=1, blob_kind=BlobKind.NODE_META)
    digest = hashlib.sha256(payload).hexdigest()
    signature = t[signer].keypair.to_nacl_signing_key().sign(
        key_vouchers.signed_message(oid, "node", parent, None, 0, 1, digest)).signature
    counter = db._storage["commit_counter"][0]
    seq = counter["next_seq"]
    counter["next_seq"] += 1
    row = copy.deepcopy(template)
    row.update(id=oid, payload=payload, payload_hash=digest, version=1, is_deleted=0, parent_ref=parent,
               signature_user_id=t[signer].db.get_meta("user_id"), commit_seq=seq,
               client_signature=(signature if isinstance(template["client_signature"], (bytes, bytearray))
                                 else signature.hex()))
    db._storage["vault_objects"].append(row)
    return oid


@pytest.mark.parametrize("signer", ["laptop", "carol"])
def test_a_held_back_move_of_a_deep_subtree_does_not_audit(server, tmp_path, signer):  # noqa: F811
    """Review 5 B2. Alice holds Fin/G with 61 folders of content below it.
    The server serves two new folders U1 (below a folder Alice does not
    know) and U2 below U1, and G moved below U2: 3 folders above G and 61
    below would be too deep, but all three copies are held back, nothing of
    it lands, and the pull does not judge the server's whole state again.
    Mutant DS38 (held-back moves counted) has the pull run the audit."""
    url, db = server
    t = _chain_team(url, tmp_path, 2)
    laptop, alice = t["laptop"], t["alice"]
    g = laptop.create_node("G", parent_id=t["fin"])
    prev = g
    for i in range(60):
        prev = laptop.create_node(f"D{i}", parent_id=prev)
    deep = laptop.create_entry(prev, "deep", [{"key": "password", "value": "d", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    desk = _client(alice, url)
    desk.pull()
    assert alice.db.get_meta(WRITES_AUDITED_META) == "1"
    template = _server_object(db, t["chain"][0])
    u1 = _forge_new_folder(db, t, signer, template, new_ulid())
    u2 = _forge_new_folder(db, t, signer, template, u1)
    fin_key, fin_dek = _keys(t, "fin")
    sid = t[signer].db.get_meta("user_id")
    _forge(db, t[signer], sid, copy.deepcopy(_server_object(db, g)), fin_key, fin_key, fin_dek, u2)
    for _ in range(2):
        pulled = desk.pull()
        assert "removed_unauthorized" not in pulled, pulled
        assert alice.db.get_meta(WRITES_AUDITED_META) == "1"
        assert set(alice.db.get_meta_json(DEFERRED_WRITES_META) or {}) == {u1, u2, g}
        assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (g,))["parent_id"] == t["fin"]
        assert alice.get_field_value(deep, "password") == "d"
