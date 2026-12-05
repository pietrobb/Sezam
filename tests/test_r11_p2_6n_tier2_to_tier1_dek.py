"""Review 11 part 5.6 (R11-P2-6n, desktop E5): an entry leaving tier 2 is
sealed under its folder's key again.

A tier-2 entry has a DEK of its own (spec 2.3). update_entry(tier=1) kept
it: _tier2_entry_dek returned any DEK marked tier2 whatever the new tier, so
the tier-1 entry stayed under a key nobody the folder is shared with holds,
and a later move into a team folder was refused as tier 2."""

from __future__ import annotations

from sezam.crypto.kdf import Argon2Params
from sezam.vault.crud import Vault

FAST = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def _sealed_under(vault: Vault, entry_id: str) -> str:
    row = vault._db.fetchone("SELECT encrypted_meta, encrypted_data FROM entries WHERE id = ?", (entry_id,))
    meta, data = (bytes(row[k])[3:29].decode() for k in ("encrypted_meta", "encrypted_data"))
    assert meta == data
    return meta


def test_tier_one_again_takes_the_folders_key(tmp_path):
    vault = Vault.create(str(tmp_path / "vault"), "correct-horse-battery-staple!", FAST)
    folder = vault.create_node("Ops")
    folder_dek = vault.dek_mgr.get_dek_for_node(folder)[0]
    entry = vault.create_entry(folder, "root", [{"key": "password", "value": "x", "sensitive": True}], tier=2)
    own = _sealed_under(vault, entry)
    assert own != folder_dek

    vault.update_entry(entry, tier=1)

    assert _sealed_under(vault, entry) == folder_dek
    assert vault._db.fetchone("SELECT dek_id FROM entries WHERE id = ?", (entry,))["dek_id"] in (None, folder_dek)
    assert vault.read_entry(entry)["tier"] == 1
    assert vault.read_entry(entry)["fields"][0]["value"] == "x"

    vault.update_entry(entry, tier=2)
    assert _sealed_under(vault, entry) != folder_dek
    vault.lock()
