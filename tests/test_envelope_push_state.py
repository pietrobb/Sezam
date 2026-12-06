"""Capability review of #284 (K1/K2): a grant could stay on this device for good.

An access envelope had no pushed state of its own: it went out only while
its folder node was dirty. Since the push is split (K1) the folder could be
marked clean when its chunk landed, before the chunk with its envelope; a
failure of that later chunk left the envelope out of every later push. A
grant made while its folder was being sent (K2 checks only the version,
and a grant does not raise it) was marked pushed with the folder. Either
way the member never got the folder and nothing showed it as pending.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import outbox, sync_push
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _vault,
    server,
)


def _server_ids(db, object_type: str) -> set[str]:
    return {
        o["id"] for o in db._storage.get("vault_objects", [])
        if o["object_type"] == object_type and not o.get("is_deleted")
    }


def _member(url, tmp_path, laptop) -> tuple[str, bytes]:
    """A member the log names (review 12 of d70aba5, part 3: the server takes
    another account's envelope only by the log's access.set)."""
    member_id = _logged_member(url, tmp_path, laptop)
    return member_id, _client(laptop, url).verified_encryption_pk(member_id)


def _grant(laptop, folder: str, member: tuple[str, bytes]) -> str:
    """A team grant as grant_member makes it, left for the push: the envelope
    with its folder.key and access.set waiting in the outbox."""
    member_id, encryption_pk = member
    envelope_id = laptop.grant_folder_access(folder, member_id, encryption_pk)
    dek_id = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    records = [
        ["folder.key", {"folder": folder, "dek_id": dek_id, "prev_dek_id": None}],
        ["access.set", {"folder": folder, "user_id": member_id, "level": "read"}],
    ]
    with laptop.db.transaction():
        outbox.put(laptop.db, outbox.TEAM_GRANT, records, envelope_id)
    return envelope_id


def _connected_laptop(url, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    return laptop


def test_a_grant_is_sent_after_the_chunk_with_it_failed(server, tmp_path, monkeypatch):
    url, db = server
    laptop = _connected_laptop(url, tmp_path)
    folder = laptop.create_node("Ops")
    laptop.create_entry(folder, "vpn", [{"key": "password", "value": "v1"}])
    envelope_id = _grant(laptop, folder, _member(url, tmp_path, laptop))

    # Folder and entry go in the first chunk, the folder's DEK and the
    # envelope in the second, which fails.
    monkeypatch.setattr(sync_push, "split_for_push", lambda objs: [objs[i:i + 2] for i in range(0, len(objs), 2)])
    client = _client(laptop, url)
    real_request = client._request
    posts = []

    def failing_second_post(method, path, *args, **kwargs):
        if method == "POST" and path == "/api/sync":
            posts.append(path)
            if len(posts) == 2:
                raise RuntimeError("connection reset")
        return real_request(method, path, *args, **kwargs)

    monkeypatch.setattr(client, "_request", failing_second_post)
    try:
        client.push()
    except RuntimeError:
        pass
    monkeypatch.undo()
    assert envelope_id not in _server_ids(db, "envelope")

    _client(laptop, url).push()
    assert envelope_id in _server_ids(db, "envelope")
    assert not [
        o for o in _client(laptop, url)._collect_dirty_objects()
        if o["object_type"] == "envelope"
    ]
    laptop.lock()


def test_a_grant_made_while_its_folder_is_being_sent_is_sent(server, tmp_path, monkeypatch):
    url, db = server
    laptop = _connected_laptop(url, tmp_path)
    folder = laptop.create_node("Ops")
    member = _member(url, tmp_path, laptop)
    client = _client(laptop, url)
    real_request = client._request
    granted = []

    def grant_during_post(method, path, *args, **kwargs):
        if method == "POST" and path == "/api/sync" and not granted:
            granted.append(_grant(laptop, folder, member))
        return real_request(method, path, *args, **kwargs)

    monkeypatch.setattr(client, "_request", grant_during_post)
    client.push()
    monkeypatch.undo()

    _client(laptop, url).push()
    assert granted[0] in _server_ids(db, "envelope")
    laptop.lock()


def test_envelopes_from_the_server_are_not_sent_back(server, tmp_path):
    url, db = server
    laptop = _connected_laptop(url, tmp_path)
    folder = laptop.create_node("Ops")
    envelope_id = _grant(laptop, folder, _member(url, tmp_path, laptop))
    assert _client(laptop, url).push()["conflicts"] == []
    assert envelope_id in _server_ids(db, "envelope")

    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    assert phone.db.fetchone("SELECT 1 FROM access_envelopes WHERE id = ?", (envelope_id,))
    assert not [
        o for o in _client(phone, url)._collect_dirty_objects()
        if o["object_type"] == "envelope"
    ]
    laptop.lock()
    phone.lock()
