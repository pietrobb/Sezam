"""Review 13 (06c2adf) recommendation 7: the depth limit on the whole subtree.

Every client refuses a folder or item with 64 folders or more above it. A move
of a folder was judged only at the moved folder: a device that held the
subtree took the move and kept a tree deeper than the limit, while a device
pulling from 0 refused its deep part. The two devices of one account showed
different trees.

Now the server refuses such a move (or a folder or item written that deep).
A desktop pulling it from an older server keeps the move, as a pull from 0
does, and audits from 0 to drop what it held past the limit (capability run
1100: refusing the move there gave yet another tree).
"""

from __future__ import annotations

from sezam import cli
from sezam.vault.crud import Vault
from sezam.vault.sync_writers import IGNORED_WRITES_META
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_r12_own_folders_past_the_depth_limit import _chain, _entry
from tests.test_rollback_commit_token_sm7 import PASSWORD, _folder, _two_devices, _vault


def _parent(vault, node_id: str):
    return vault.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (node_id,))["parent_id"]


def _laptop_moves_too_deep(laptop, phone, url, monkeypatch) -> tuple[str, str]:
    """Both devices hold a chain of 40 and a branch of 30 with an item at the
    bottom; the laptop (its own check switched off, as an older client) moves
    the branch below the chain: 71 folders above the item."""
    low = _chain(laptop, _folder(laptop), 40)
    branch = _chain(laptop, laptop.create_node("B"), 30)
    _entry(laptop, branch[-1], "at the bottom")
    _client(laptop, url).push()
    _client(phone, url).pull()
    assert branch[-1] in {r["id"] for r in phone.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0")}
    monkeypatch.setattr(Vault, "_require_within_depth", lambda self, folder_id, below=0: None)
    was = _parent(laptop, branch[0])
    laptop.move_node(branch[0], low[-1])
    return branch[0], was


def test_the_server_refuses_a_move_that_takes_a_subtree_past_the_limit(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    moved, was = _laptop_moves_too_deep(laptop, phone, url, monkeypatch)
    result = _client(laptop, url).push()
    assert any(c.get("code") == "too_deep" and c.get("id") == moved for c in result["conflicts"]), result
    _client(phone, url).pull()
    assert _parent(phone, moved) == was, "the move past the limit reached the other device"


def test_the_server_refuses_a_folder_created_past_the_limit(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, _phone = _two_devices(url, tmp_path)
    monkeypatch.setattr(Vault, "_require_within_depth", lambda self, folder_id, below=0: None)
    chain = _chain(laptop, _folder(laptop), 66)
    result = _client(laptop, url).push()
    refused = {c["id"] for c in result["conflicts"] if c.get("code") == "too_deep"}
    # F has one folder above it (the root): chain[63] is the first with 64.
    assert refused == {chain[63]}, result
    assert not {a["id"] for a in result["accepted"]} & set(chain[63:]), "a folder past the limit was taken"


def _live(vault) -> tuple[dict, dict]:
    return (
        {r["id"]: r["parent_id"] for r in vault.db.fetchall("SELECT id, parent_id FROM nodes WHERE is_deleted = 0")},
        {r["id"]: r["node_id"] for r in vault.db.fetchall("SELECT id, node_id FROM entries WHERE is_deleted = 0")},
    )


def test_a_desktop_that_held_the_subtree_shows_what_a_pull_from_0_shows(server, tmp_path, monkeypatch):  # noqa: F811
    """Capability run 1100: the phone held the branch and pulls the move as a
    delta; the tablet pulls from 0. Both keep the move and cut the branch where
    64 folders are above it."""
    from server.app.routers import sync as server_sync

    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    moved, was = _laptop_moves_too_deep(laptop, phone, url, monkeypatch)

    async def older_server(*_args, **_kwargs):
        return False

    monkeypatch.setattr(server_sync, "_too_deep", older_server)
    assert not _client(laptop, url).push()["conflicts"]
    result = _client(phone, url).pull()
    assert "removed_unauthorized" in result, result
    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    _client(tablet, url).pull()

    nodes, entries = _live(phone)
    assert (nodes, entries) == _live(tablet), "the phone and a device pulling from 0 show different trees"
    assert nodes[moved] != was, "the move did not land"
    assert not entries, "the item past the limit stayed"
    assert set(phone.db.get_meta_json(IGNORED_WRITES_META) or {}) == set(
        tablet.db.get_meta_json(IGNORED_WRITES_META) or {}
    )
