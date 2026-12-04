"""R11-P0-4 (review 11 of de4a8891), phone: one reply is not a rollback.

One unsigned pull reply with a lower head or another check_token set a
lasting flag; the next sync asked for a full resync, one tap took the
server's state, and a push went out regardless of the flag. The phone
(mobile/test/r11_phone_rollback_one_reply_test.dart) now lives through two
lying replies with nothing set and its unsent items sent, a flag a matching
reply clears, and a real restore that blocks the push and needs the account
password for the full resync.
"""

from __future__ import annotations

import copy

from sezam import cli
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_rollback_commit_token_sm7 import _restore

PHONE_TEST = "test/r11_phone_rollback_one_reply_test.dart"


def test_the_phone_takes_one_lying_reply_for_nothing(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    backup: dict = {}

    def restored():
        # Restored, then pushed past the phone's checkpoint by a new device.
        _restore(db, backup)
        tablet = _vault(tmp_path / "tablet", "admin")
        cli._server_connect_flow(url, tablet, PASSWORD)
        tablet_folder = next(n["id"] for n in tablet.list_nodes() if n["name"] == "Servers")
        client = _client(tablet, url)
        for i in range(6):
            tablet.create_entry(tablet_folder, f"a{i}", [{"key": "password", "value": f"v{i}", "sensitive": True}])
            client.push()
        tablet.lock()

    out = _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {
        "backup": lambda: backup.update(copy.deepcopy(db._storage)),
        "restored": restored,
    }, PHONE_TEST)
    assert "All tests passed!" in out, out

    names = set((tmp_path / "phone" / "names.txt").read_text(encoding="utf-8").splitlines())
    assert "never sent" not in names and "p1" in names, names
    assert "a0" in names, names
    laptop.lock()
