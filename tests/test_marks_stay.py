"""What the server keeps of a deleted item (its mark) stays for ever (step 4.1).

It went after 90 days, by a clock of its own. A device that was away for longer
then had to start over, and what it did with the items the server no longer
knew was a source of errors for years. A mark is 1 to 1.5 KB; a team of 100
that deletes 50 items a year each adds about 6 MB a year.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from sezam import cli
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)

DAY_MS = 86_400_000


def _clean_up_once(db, monkeypatch) -> None:
    """One round of what the server does every few minutes."""
    from server.app import main
    from server.app.config import ServerConfig

    async def leader():
        return True

    async def stop(_seconds):
        raise asyncio.CancelledError

    monkeypatch.setattr(db, "hold_maintenance_lock", leader, raising=False)
    with monkeypatch.context() as once:
        once.setattr(main.asyncio, "sleep", stop)
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(main._periodic_cleanup(db, ServerConfig(hmac_server_secret="x" * 32)))


def test_a_device_that_was_away_for_200_days_learns_of_a_delete(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    pw = [{"key": "password", "value": "x", "sensitive": True}]
    old, kept = laptop.create_entry(folder, "old", pw), laptop.create_entry(folder, "kept", pw)
    gone = laptop.create_node("Gone")
    cli._server_connect_flow(url, laptop, PASSWORD)
    away = _vault(tmp_path / "away", "admin")
    cli._server_connect_flow(url, away, PASSWORD)
    assert {e["name"] for e in away.list_entries(folder)} == {"old", "kept"}

    laptop.delete_entry(old)
    laptop.delete_node(gone)
    assert {old, gone} <= {row["id"] for row in _client(laptop, url).push()["accepted"]}
    for row in db._storage["vault_objects"]:
        row["modified_at"] = int(time.time() * 1000) - 200 * DAY_MS
    _clean_up_once(db, monkeypatch)
    assert "Periodic cleanup failed" not in caplog.text

    marks = {row["id"] for row in db._storage["vault_objects"] if row["is_deleted"]}
    assert marks == {old, gone}
    # The next pull is an ordinary one: no 410, no question, no start over.
    assert not _client(away, url).pull().get("full_resync")
    assert [e["id"] for e in away.list_entries(folder)] == [kept]
    assert gone not in {n["id"] for n in away.list_nodes()}
    laptop.lock()
    away.lock()


@pytest.mark.parametrize("days", ["0", "90", "no number"])
def test_an_old_setting_for_the_clean_up_stops_no_server(monkeypatch, days):
    """It is in the settings of servers that run today; one that refused to
    start over it would take the whole team's database away."""
    from server.app.config import ServerConfig

    monkeypatch.setenv("SEZAM_HMAC_SECRET", "x" * 32)
    monkeypatch.setenv("SEZAM_TOMBSTONE_GC_DAYS", days)
    assert ServerConfig.from_env().hmac_server_secret == "x" * 32
