"""How the tests change an account's password, own keys or printed shares: as the apps do it."""

from __future__ import annotations

from sezam.crypto.aead import decrypt_keypair_wrap
from sezam.crypto.keys import KeyPair
from sezam.models import ulid_to_bytes
from sezam.vault.crud import Vault
from sezam.vault.org_recovery_server import setup_and_register
from sezam.vault.sync_client import SyncClient


def change_keys(vault: Vault, password: str, new_password: str, **options):
    """On the server and here in one step, or (a vault without a server) here
    alone. ``options``: new_params, rotate_identity. The vault stays unlocked."""
    url = vault.db.get_meta("server_url")
    if not url:
        return vault.change_password(password, new_password, **options)
    client = SyncClient(vault.db, url, vault.keypair, vault.db.get_meta("user_id"))
    client.set_dek_manager(vault.dek_mgr)
    return client.change_password(vault, password, new_password, **options)


def print_shares(vault: Vault, password: str, **options) -> list[tuple[int, bytes]]:
    """2 of 3 new recovery shares, known to the server if the vault has one."""
    return setup_and_register(vault, password, 2, 3, **options).shares


def page_stores_recovery(client: SyncClient, blob: dict, current_auth_proof: bytes) -> None:
    """The web page's setup of recovery shares: the blob alone, in its own request."""
    client._request("POST", "/api/org-recovery/store", {
        **blob, "current_auth_proof": bytes(current_auth_proof).hex()}, auth=True)


def server_has_the_keys_of(db, vault: Vault) -> bool:
    """The server (the in-memory one, ``db``) holds the login record ``vault``
    has: its salt, and the same private keys sealed under its KEK."""
    user = next(u for u in db._storage["users"] if u["id"] == vault.db.get_meta("user_id"))
    if bytes(user["argon2_salt"]).hex() != vault.db.get_meta("argon2_salt"):
        return False
    raw = bytes(decrypt_keypair_wrap(
        bytes(user["encrypted_keypair"]), vault.current_kek, ulid_to_bytes(user["id"])))
    held = KeyPair.from_private_bytes(raw, bytes(user["signing_pk"]), bytes(user["encryption_pk"]))
    return (held.signing_pk, held.encryption_pk) == (vault.keypair.signing_pk, vault.keypair.encryption_pk)
