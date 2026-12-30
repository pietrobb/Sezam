"""Stateful test finding SM21: two deletes of one folder under one version.

The laptop renamed a folder and deleted it (version 3) and pushed. The phone,
offline, renamed it differently and deleted it too, also version 3. A server
that took the phone's delete as well showed the laptop its own version 3 with
another payload, which the laptop reported as equivocation. The server keeps
the first (version, hash): the phone's delete is a conflict naming it, kept it
goes above it, and the folder stays deleted on both.
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)


def _sent_hash(vault, node_id: str) -> str:
    """Of the newest copy sent."""
    return vault.db.fetchone(
        "SELECT payload_hash FROM object_sent_version WHERE object_id = ? ORDER BY version DESC", (node_id,))[0]


def test_a_second_delete_of_the_folder_never_takes_the_number_of_the_first(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F1")
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)

    laptop.rename_node(folder, "laptop-name")
    laptop.delete_node(folder)
    laptop_client = _client(laptop, url)
    assert not laptop_client.push()["conflicts"]
    # Twice, so that its delete has a number of its own: from package 3.2 on a
    # delete carries the name the server had, and with one number the two are one.
    phone.rename_node(folder, "phone-name")
    phone.rename_node(folder, "phone-name-2")
    phone.delete_node(folder)

    # docs/SYNC_SINGLE_SOURCE.md point 1: the phone's delete was made on
    # version 1; (id, 3) keeps naming the laptop's copy. Both deleted it, so
    # nobody is asked (package 3.2).
    laptop_version = laptop.db.fetchone(
        "SELECT version FROM nodes WHERE id = ?", (folder,)
    )["version"]
    phone_client = _client(phone, url)
    for client in (phone_client, laptop_client):
        assert client.push()["conflicts"] == []
        result = client.pull()
        assert not result.get("equivocations") and not client.get_pull_conflicts(), result
        assert client.dirty_object_count() == 0
    after = next(o for o in db._storage["vault_objects"] if o["id"] == folder)
    assert after["is_deleted"] and (after["version"], after["payload_hash"]) == (
        laptop_version, _sent_hash(laptop, folder)
    )
    assert not laptop.list_nodes() and not phone.list_nodes()
    laptop.lock()
    phone.lock()
