"""Review c02cc47 (R17, T2 from review 9): after forget-pin the device went
back to the rules from before any log.

forget-pin drops the local copy; until the server's next log is followed
the device holds no log, and every team operation read that as "this team
never had one": a grant went out the pre-log way (the server's member list,
an envelope outside any log) and the push sent it. A device that left a log
waits for the team's new one, as its pull already did (review 8bc70f7 M2);
its personal tree keeps working.
"""

from __future__ import annotations

import pytest

from sezam.vault import team_migration
from sezam.vault.revocation import grant_member
from sezam.vault.team_log_forget import forget_team_log_pin
from sezam.vault.team_log_local import TeamLogMismatch
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_team_log_desktop import (  # noqa: F401
    _confirm_founder,
    _forget_server_cache,
    _found_with_bob,
    team,
)


def _envelopes(db) -> list[str]:
    return [r["id"] for r in db._storage.get("vault_objects", []) if r.get("object_type") == "envelope"]


def test_a_device_that_left_a_log_grants_nothing_the_pre_log_way(team, monkeypatch):  # noqa: F811
    from server.app import team_log as server_log

    async def refuse(cur, records, user_id, **_):
        raise server_log.ApiError(400, server_log.TEAM_LOG_REFUSED, {"message": "no"})

    db, admin, client, bob, bob_client = team
    folder = admin.create_node("Side")
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    mine = admin.create_personal_folder("mine")
    assert client.push()["conflicts"] == []
    old = client.team_state().genesis_hash
    db._storage["team_log"] = []  # lost for good, nothing founded yet
    _forget_server_cache()
    monkeypatch.setattr(server_log, "restore", refuse)
    with pytest.raises(TeamLogMismatch, match="forget-pin"):
        client.pull()
    forget_team_log_pin(admin, old, client)

    with pytest.raises(TeamLogMismatch, match="left an earlier team log"):
        client.team_state()
    before = _envelopes(db)
    with pytest.raises(TeamLogMismatch, match="left an earlier team log"):
        grant_member(admin, client, bob.db.get_meta("user_id"), folder, confirm_fingerprint=lambda _fp: True)
    assert _envelopes(db) == before
    # The personal tree still goes out; the push names the wait (INV-7).
    entry = admin.create_entry(mine, "written", [{"key": "password", "value": "x"}])
    with pytest.raises(TeamLogMismatch, match="personal change.s. went out.*left an earlier team log"):
        client.push()
    assert any(r["id"] == entry for r in db._storage["vault_objects"])

    # The admin founds the new log: followed, the old rules never came back.
    team_migration.found_team_log(admin, client, confirm_fingerprint=lambda _u, _fp: True)
    assert client.team_state().genesis_hash != old
