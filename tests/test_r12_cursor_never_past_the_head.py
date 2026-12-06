"""Review 12 of d70aba5, recommendation 5 (capability run 866): the desktop
asked the core's next_cursor without the server's head, and so took a GC floor
past it as its cursor. The web and the phone pass the head (the core never
lets the floor pass it). A server naming such a floor made the desktop skip
every commit up to it: what another device sent next never arrived.
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _vault,
    server,
)


def test_a_floor_past_the_head_does_not_skip_the_next_commit(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    db01 = laptop.create_entry(folder, "db01", [{"key": "password", "value": "first", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    client.pull()
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone_client = _client(phone, url)

    real = client._fetch_pull_pages

    def floor_past_the_head(since, *args, **kwargs):
        resp = real(since, *args, **kwargs)
        if isinstance(resp.get("head_commit_seq"), int):
            resp["gc_floor_seq"] = resp["head_commit_seq"] + 5
        return resp

    client._fetch_pull_pages = floor_past_the_head
    client.full_resync(confirmed=True)
    client._fetch_pull_pages = real

    phone.update_entry(db01, fields=[{"key": "password", "value": "phone", "sensitive": True}])
    assert phone_client.push()["conflicts"] == []
    client.pull()
    assert _entry_value(laptop, "Servers", "db01", "password") == "phone"
    laptop.lock()
    phone.lock()
