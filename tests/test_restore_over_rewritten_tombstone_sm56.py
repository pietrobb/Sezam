"""Stateful test finding SM56: a restore from the trash meets a rename made elsewhere.

The laptop deleted folder F and pushed; the phone renamed F before it pulled
the delete, and the laptop restored F from the trash, a write on top of the
tombstone (version 2). When the phone's rename also became F version 2, the
server refused the laptop's restore against it, and the laptop's pull skipped
that copy as one its edit already builds on (same version), so the restore
stayed unsent on every round without a conflict. Now the restore goes out and
the phone is asked.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import trash
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401


def _dirty(vault) -> list[str]:
    return [r["id"] for t in ("nodes", "entries")
            for r in vault.db.fetchall(f"SELECT id FROM {t} WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write')")]


def test_a_restore_from_the_trash_goes_out_and_the_other_rename_is_a_conflict(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("F")
    cli._server_connect_flow(url, laptop, PASSWORD)
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)

    laptop.delete_node(folder)
    laptop_client.push()
    laptop_client.pull()
    phone.rename_node(folder, "Renamed")
    trash.restore_node(laptop, folder)
    phone_client.push()

    for _ in range(3):
        laptop_client.push()
        laptop_client.pull()
    conflicts = [c["id"] for c in laptop_client.get_pull_conflicts()]
    assert folder in conflicts or not _dirty(laptop), (
        "the laptop's restore stays unsent without a conflict"
    )
    phone_client.pull()
    assert [c["id"] for c in phone_client.get_pull_conflicts()] == [folder]
    phone_client.resolve_conflict(folder, "local")
    assert phone_client.push()["conflicts"] == []
    laptop_client.pull()
    assert [n["name"] for v in (laptop, phone) for n in v.list_nodes()] == ["Renamed"] * 2
    laptop.lock()
    phone.lock()
