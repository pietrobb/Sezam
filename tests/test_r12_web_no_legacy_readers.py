"""Review 12 of d70aba5, part 3 (legacy): "legacy čítačky na webe".

The page still read two formats no client writes any more: a folder or item
whose payload is plaintext base64 JSON ("transition support") and an item in
one ENTRY_DATA envelope (the web's format before C6). Whoever signs such a
copy (any account with write access, through a server that stores it) had the
page show content no key sealed: a name, fields and a password nobody
encrypted, as if it were the item. There is no older version to read, so the
page shows such a copy as one it cannot open.
"""

from __future__ import annotations

import json

from sezam import cli
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _replace(db, client, object_id: str, payload: bytes) -> None:
    stored = next(o for o in db._storage["vault_objects"] if o["id"] == object_id)
    signed = client._make_sync_object(object_id, stored["object_type"], payload,
                                      parent_ref=stored["parent_ref"], version=stored["version"])
    stored["payload"] = payload
    stored["payload_hash"] = signed["payload_hash"]
    stored["client_signature"] = bytes.fromhex(signed["signature"])


def test_a_plaintext_or_single_envelope_copy_is_not_shown(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    plain = laptop.create_entry(folder, "db01", [{"key": "password", "value": "sealed"}])
    single = laptop.create_entry(folder, "db02", [{"key": "password", "value": "sealed"}])
    dek_id, dek = laptop.dek_mgr.get_dek_for_node(folder)
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)

    injected = {"name": "plaintext item", "tags": [],
                "fields": [{"key": "password", "value": "nobody-sealed-this", "sensitive": True}]}
    _replace(db, client, plain, json.dumps(injected).encode())
    old_web = dict(injected, name="single envelope item")
    old_web["fields"] = [{"key": "password", "value": "one-envelope", "sensitive": True}]
    _replace(db, client, single, encrypt(json.dumps(old_web).encode(), dek, ulid_to_bytes(dek_id),
                                         ulid_to_bytes(single), 1, BlobKind.ENTRY_DATA))
    _replace(db, client, folder, json.dumps({"name": "plaintext folder"}).encode())

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        view = tab.do("login", username="admin", password=PASSWORD)
        assert view["error"] is None, view
        shown = json.dumps(view["view"], ensure_ascii=False)
        assert "nobody-sealed-this" not in shown and "plaintext item" not in shown, shown
        assert "plaintext folder" not in shown, shown
        assert "one-envelope" not in shown and "single envelope item" not in shown, shown
    finally:
        tab.kill()
    laptop.lock()
