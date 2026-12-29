"""R11-P0-4 (review 11 of de4a8891), phone: a 410 from tombstone GC is no rollback.

A phone away longer than the server keeps tombstones got a 410, and the only
way on was a full resync that set its unsent work aside, though the server
never went back. The pull now takes the server's state from 0, keeps the
queue and sends it; what was deleted meanwhile goes
(mobile/test/r11_phone_gc_410_test.dart).
"""

from __future__ import annotations

from sezam import cli
from tests.cleared_marks_until_l1_6 import clear_marks
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)

PHONE_TEST = "test/r11_phone_gc_410_test.dart"


def _names(vault) -> set:
    return {e["name"] for n in vault.list_nodes() for e in vault.list_entries(n["id"])}


def test_the_phone_sends_its_unsent_work_after_a_410_from_gc(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)

    def collected():
        laptop.delete_entry(gone)
        laptop.create_entry(folder, "later", [{"key": "k", "value": "v"}])
        assert client.push()["accepted"]
        clear_marks(db)

    out = _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {
        "collected": collected,
    }, PHONE_TEST)
    assert "All tests passed!" in out, out

    names = set((tmp_path / "phone" / "names.txt").read_text(encoding="utf-8").splitlines())
    assert {"db01", "later", "offline"} <= names and "gone" not in names, names
    client.pull()
    assert "offline" in _names(laptop)
    laptop.lock()
