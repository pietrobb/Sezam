"""web-p7 review 4 B2 (OPERATOR RULE, real server): a forged chain deep
enough steers the desktop's write audit.

The team of tests/test_r13_web_refused_copies_apart.py: the admin shares Fin
with Alice (write) and Carol (read), Ops with Carol (write) and Bob (read);
Fin/Sub holds x. The victim also holds the folders O1..On: O1..O(n-1) in Fin
(any n folders it holds will do), On in Ops. Carol, with the server, re-signs
them as a chain: O1 moved into Ops, O_i below O_(i-1), On below O(n-1), and
Sub below On under Ops's key. The team log refuses every one of these copies
(Carol reads Fin only), and Alice's desktop refuses them.

Before, the depth check of a pull counted the refused moves too: with n = 63
the chain made Sub's subtree "too deep", the pull cleared the audit mark and
the audit judged the server's whole (forged) state from 0. It deleted Alice's
own Sub and x and all 63 folders (removed_unauthorized = 65), and with no
record of the refusals left the next pull took 61 forged folders back at
their forged parents. Now only the moves taken are counted, and the audit
judges every copy a pull here refused in the tree this device holds.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli
from sezam.vault import outbox
from sezam.vault.sync_writers import WRITES_AUDITED_META
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault, server,
)
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object


def _chain_team(url, tmp_path, n):
    """The team, and the n folders the forged chain is made of."""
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
    chain = [laptop.create_node(f"O{i}", parent_id=fin) for i in range(1, n)]
    chain.append(laptop.create_node(f"O{n}", parent_id=ops))
    assert _client(laptop, url).push()["conflicts"] == []
    for member in (alice, bob, carol):
        _client(member, url).pull()
    return dict(laptop=laptop, alice=alice, alice_id=alice_id, bob=bob, carol=carol, carol_id=carol_id,
                ops=ops, fin=fin, sub=sub, x=x, chain=chain)


def _forge_chain(db, t):
    """Carol's re-signed chain (each copy a commit of its own); returns the
    keys of Fin and Ops."""
    laptop, carol, carol_id = t["laptop"], t["carol"], t["carol_id"]
    fin_dek, ops_dek = _key_of(laptop, t["fin"]), _key_of(laptop, t["ops"])
    fin_key, ops_key = bytes(laptop.dek_mgr.unlock_dek(fin_dek)), bytes(laptop.dek_mgr.unlock_dek(ops_dek))
    chain = t["chain"]
    for i, node in enumerate(chain):
        row = copy.deepcopy(_server_object(db, node))
        parent = t["ops"] if i == 0 else chain[i - 1]
        _forge(db, carol, carol_id, row, ops_key if i == len(chain) - 1 else fin_key, ops_key, ops_dek, parent)
    _forge(db, carol, carol_id, copy.deepcopy(_server_object(db, t["sub"])), fin_key, ops_key, ops_dek, chain[-1])
    return fin_dek, ops_dek


def _ops_reader_opens(db, t, oid, ops_dek):
    """What Bob's own Ops key opens of the server's copy of item `oid`
    (what an Ops reader reads), or None."""
    from sezam.crypto.aead import BlobKind
    from sezam.vault.sealed import open_sealed
    row = _server_object(db, oid)
    payload = bytes(row["payload"])
    n = int.from_bytes(payload[:4], "big")
    try:
        key = bytes(t["bob"].dek_mgr.unlock_dek(ops_dek))
        return bytes(open_sealed(payload[4 + n:], key, oid, row["version"], BlobKind.ENTRY_DATA,
                                 deleted=False)[0])
    except Exception:  # noqa: BLE001  (not sealed under Ops's key)
        return None


def _saved_in_fin(db, t, url, oid, value):
    """`oid` as the admin saved it: Fin's key, Sub in Fin, Fin's audience only."""
    laptop = t["laptop"]
    admin_id = laptop.db.get_meta("user_id")
    row, sub = _server_object(db, oid), _server_object(db, t["sub"])
    assert row["signature_user_id"] == admin_id and row["parent_ref"] == t["sub"], row
    assert _server_entry_dek(db, oid) == _key_of(laptop, t["fin"]), "sealed under another key than Fin's"
    assert _ops_reader_opens(db, t, oid, _key_of(laptop, t["ops"])) is None
    assert sub["parent_ref"] == t["fin"] and sub["signature_user_id"] == admin_id, sub
    assert _reads(t["alice"], url, oid) == value
    assert _reads(t["bob"], url, oid) != value


def _held(member, t):
    """Where the member's device holds Sub, x and the chain."""
    db = member.db
    sub = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t["sub"],))
    x = db.fetchone("SELECT version, node_id FROM entries WHERE id = ?", (t["x"],))
    chain = [db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (c,)) for c in t["chain"]]
    return {
        "sub": None if sub is None else sub["parent_id"],
        "x": None if x is None else (x["version"], x["node_id"]),
        "chain_gone": sum(1 for c in chain if c is None),
        "chain_moved": sum(1 for c in chain if c is not None and c["parent_id"] not in (t["fin"], t["ops"])),
    }


def _intact(t):
    return {"sub": t["fin"], "x": (1, t["sub"]), "chain_gone": 0, "chain_moved": 0}


def test_a_forged_chain_of_63_refused_moves_deletes_nothing(server, tmp_path):  # noqa: F811
    """Red on 8ccb9f3 (and on f9e3773): the first pull removed 65 rows
    (Sub, x and the 63 folders), the next took 61 forged folders back at
    their forged parents. A refused move takes nothing deep, so the pull does
    not judge the server's whole state again."""
    url, db = server
    t = _chain_team(url, tmp_path, 63)
    alice = t["alice"]
    _forge_chain(db, t)
    first = _client(alice, url).pull()
    assert "removed_unauthorized" not in first, first
    assert _held(alice, t) == _intact(t)
    _client(alice, url).pull()
    assert _held(alice, t) == _intact(t)


def test_the_audit_judges_the_refused_copies_in_the_tree_held(server, tmp_path):  # noqa: F811
    """The audit runs (as for a database an older client synced; also after
    a move that goes too deep) while the forged chain is refused here: it
    judges each refused copy in the tree this device holds and keeps the
    record of the refusal. The admin's desktop keeps Sub and x, takes no
    forged move, and its edit of x ends saved under Fin's key by the usual
    way out (the change below a refused folder is a conflict it keeps).
    Red on 8ccb9f3: the audit deleted Sub and x."""
    url, db = server
    t = _chain_team(url, tmp_path, 63)
    laptop = t["laptop"]
    _forge_chain(db, t)
    desk = _client(laptop, url)
    desk.pull()
    laptop.db.execute("DELETE FROM vault_meta WHERE key = ?", (WRITES_AUDITED_META,))
    audited = desk.pull()
    assert audited.get("removed_unauthorized") == 0, audited
    assert laptop.db.get_meta(WRITES_AUDITED_META) == "1"
    assert _held(laptop, t) == _intact(t)
    desk.pull()
    assert _held(laptop, t) == _intact(t)

    laptop.update_entry(t["x"], fields=[{"key": "password", "value": "desk-edit", "sensitive": True}])
    assert [c["id"] for c in desk.push()["conflicts"]] == [t["x"]]
    named = [(c["id"], c.get("below_refused_folder")) for c in desk.get_pull_conflicts()]
    assert named == [(t["x"], t["sub"])], named
    desk.resolve_conflict(t["x"], "local")
    for _ in range(3):
        assert desk.push()["conflicts"] == []
        desk.pull()
    assert desk.get_pull_conflicts() == [] and not outbox.has_write(laptop.db, t["x"])
    _saved_in_fin(db, t, url, t["x"], "desk-edit")
    assert _held(laptop, t)["chain_moved"] == 0 and _held(t["alice"], t)["chain_moved"] == 0


@pytest.mark.parametrize("n", [3])
def test_a_short_forged_chain_stays_refused(server, tmp_path, n):  # noqa: F811
    """Control: a chain too short to look deep was never the problem."""
    url, db = server
    t = _chain_team(url, tmp_path, n)
    _forge_chain(db, t)
    assert "removed_unauthorized" not in _client(t["alice"], url).pull()
    assert _held(t["alice"], t) == _intact(t)
