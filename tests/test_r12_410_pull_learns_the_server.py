"""R12 #553 (CI stateful-deep 47567058851 on d70aba5, SecondAdminMachine@70):
what the state machine's oracle now relies on after a 410.

The oracle counts the pull from 0 that follows a 410 as a pull: an object the
device holds clean afterwards is what the server holds, so the device's next
edit carries the other device's change. If the pull from 0 left a clean
object on its older version, the next edit would drop the other device's
change without a conflict, and the oracle would no longer see it.
"""

from __future__ import annotations

from sezam import cli
from tests.cleared_marks_until_l1_6 import clear_marks
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _vault,
    server,
)


def test_the_pull_from_zero_after_a_410_brings_the_other_devices_edit(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    db01 = laptop.create_entry(folder, "db01", [{"key": "password", "value": "first", "sensitive": True}])
    gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    client.pull()
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone_client = _client(phone, url)
    phone.update_entry(db01, fields=[{"key": "password", "value": "phone", "sensitive": True}])
    phone.delete_entry(gone)
    assert phone_client.push()["conflicts"] == []
    clear_marks(db)
    floor = db._storage["commit_counter"][0]["gc_floor_seq"]
    assert 0 < int(laptop.db.get_meta("last_known_commit_seq") or "0") < floor  # the next pull gets a 410

    pulled = client.pull()

    assert not pulled.get("rollback_warning"), pulled
    assert _entry_value(laptop, "Servers", "db01", "password") == "phone"
    laptop.update_entry(db01, fields=[
        {"key": "password", "value": "phone", "sensitive": True},
        {"key": "note", "value": "laptop"},
    ])
    assert client.push()["conflicts"] == []
    phone_client.pull()
    assert _entry_value(phone, "Servers", "db01", "password") == "phone"
    laptop.lock()
    phone.lock()
