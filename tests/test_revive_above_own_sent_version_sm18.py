"""Deep stateful run on 6d4aa8a, finding R16-Z SM18: a revived folder reused a version sent.

The laptop renamed a folder and queued an entry in it; the phone deleted the
folder. The laptop sent its rename, which was refused, and the pull made a
question of it. Settled with the server's copy, the folder was deleted here
too, and the queued entry brought it back one version above that delete: the
version the laptop had sent already, with another content. (In the run of then
the server had taken the version sent before, while the question was open; no
edit with an open question is sent since package 3.2.) Where the server holds
one of the two under that number, the laptop's own write no longer reads as its
own; the folder was refused on every push, and no conflict was left to settle it.

A sent version is never reused: the folder comes back above every version
this device sent (as _rebase_local does, SM22).
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)


def test_revived_folder_goes_above_every_version_sent(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F1")
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)

    laptop.rename_node(folder, "name")
    laptop.rename_node(folder, "laptop-name")  # two numbers above the server's copy
    entry = laptop.create_entry(folder, "vpn", [{"key": "password", "value": "pw", "sensitive": False}])
    phone.delete_node(folder)
    assert not phone_client.push()["conflicts"]
    assert folder in {c["id"] for c in laptop_client.push()["conflicts"]}
    assert folder in {c["id"] for c in laptop_client.get_pull_conflicts()}
    sent = {r["version"]: r["payload_hash"] for r in laptop.db.fetchall(
        "SELECT version, payload_hash FROM object_sent_version WHERE object_id = ?", (folder,))}
    deleted = next(o for o in db._storage["vault_objects"] if o["id"] == folder)
    assert deleted["is_deleted"] and max(sent) == deleted["version"] + 1, (sent, deleted["version"])

    laptop_client.resolve_conflict(folder, "server")
    for _ in range(3):
        laptop_client.push()
        laptop_client.pull()
    queued = laptop.db.fetchone("SELECT COUNT(*) AS n FROM outbox WHERE kind = 'write'")["n"]
    assert queued == 0 and not laptop_client.get_pull_conflicts(), (
        queued, laptop_client.get_pull_conflicts()
    )
    server_folder = next(o for o in db._storage["vault_objects"] if o["id"] == folder)
    assert not server_folder["is_deleted"]
    assert server_folder["version"] > max(sent), "a number sent before was used again with another content"
    assert any(o["id"] == entry and not o["is_deleted"] for o in db._storage["vault_objects"])
    laptop.lock()
    phone.lock()
