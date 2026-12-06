"""Review 12 of d70aba5, N7 (mobile): the full resync file was not crash-safe.

The phone's full resync wrote its queue to the export file, pulled the
restored server's state, and only then wrote the copies it had signed that the
server lost. Between the pull and that second write they were only in memory:
an app killed there lost them for good. The file now holds them from before
the pull, and the next sync names the lost ones from it.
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

PHONE_TEST = "test/phone_full_resync_crash_test.dart"


def test_a_phone_killed_after_the_full_resync_pull_keeps_what_the_server_lost(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    backup: dict = {}

    def restored():
        _restore(db, backup)
        for i in range(6):  # one push each: past the phone's checkpoint
            laptop.create_entry(folder, f"a{i}", [{"key": "password", "value": f"v{i}", "sensitive": True}])
            _client(laptop, url).push()

    _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {
        "backup": lambda: backup.update(copy.deepcopy(db._storage)),
        "restored": restored,
    }, PHONE_TEST)

    _client(laptop, url).pull()
    names = {e["name"] for n in laptop.list_nodes() for e in laptop.list_entries(n["id"])}
    # The phone's entry came back from its file and was sent again.
    assert names == {"db01", "phone"} | {f"a{i}" for i in range(6)}
    laptop.lock()
