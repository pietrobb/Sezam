"""R13 restore-fix, H3 (D4 (1)): a re-key does not wait for a member who has
not come back to a server that lost its database.

The admin removes Carol; the server's database is lost before the removal or
its re-key lands (or the admin removes her right after the reseed). Dave has
not run 'sezam server rejoin' yet, so the server has no account for him and
refuses his envelope of the new key ('unknown target user') and the whole
batch with it. On 298a1b4 the reseed ended in 'Atomic re-key batch conflict',
or every later push did: nothing written into F went out, and when Dave never
came back it stayed so for good.

The batch goes without the envelopes of the account the server does not know.
Dave's stays queued and goes with the first push after his rejoin.
"""

from __future__ import annotations

import pytest

from sezam import cli, teamlog
from sezam.vault import oplock, outbox, pending_states, revocation
from sezam.vault.reseed import ReseedError, rejoin_server, reseed_server
from sezam.vault.sync_client import SyncClient
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_requeued_rekey import _grant, _key, _on_server, _pw, _reads, _resync, _revoke, _team
from tests.test_review9_team_identity import _rotate


def _revoke_fails(team, monkeypatch, path, name="carol") -> None:
    """Carol's removal while requests to ``path`` do not reach the server."""
    request = SyncClient._request

    def down(self, method, url, *args, **kwargs):
        if method == "POST" and url.startswith(path):
            raise OSError("server lost")
        return request(self, method, url, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(SyncClient, "_request", down)
        with pytest.raises(revocation.RekeyPending):
            _revoke(team, team.laptop, name)


def _envelopes_for(team, name) -> list[str]:
    return [o["parent_ref"] for o in team.db._storage["vault_objects"]
            if o["object_type"] == "envelope" and o["target_user_id"] == team.ids[name] and not o["is_deleted"]]


@pytest.mark.parametrize("dave", ["rejoins later", "never comes back", "is removed too"])
@pytest.mark.parametrize("lost", ["the removal", "its re-key", "nothing, removed after the reseed"])
def test_a_removal_completes_while_a_member_has_not_rejoined(server, tmp_path, monkeypatch, lost, dave):  # noqa: F811
    team = _team(server, tmp_path, monkeypatch)
    old_key = _key(team)
    if lost == "the removal":
        _revoke_fails(team, monkeypatch, "/api/team-log")
    elif lost == "its re-key":
        _revoke_fails(team, monkeypatch, "/api/sync")
        assert pending_states.rekey_batch(team.laptop.db)

    _wipe(team.db)
    assert reseed_server(team.laptop, team.url, PASSWORD)["conflicts"] == []
    assert pending_states.reseed_state(team.laptop.db) is None
    if lost.startswith("nothing"):
        _revoke(team, team.laptop, "carol")
    later = team.laptop.create_entry(team.folder, "later", _pw("later"))
    _sync(team.laptop, team.url)

    # F is on a new key and takes writes before anybody rejoined.
    assert not pending_states.rekey_batch(team.laptop.db)
    state = _state(team.db)
    assert not state.members[team.ids["carol"]].active
    assert teamlog.may_seal(state, team.folder) and _key(team) != old_key
    assert _on_server(team, later)
    assert set(pending_states.envelopes_waiting_for_rejoin(team.laptop.db).values()) == {team.ids["dave"]}

    if dave == "rejoins later":
        assert rejoin_server(team.vaults["dave"], team.url, PASSWORD)["conflicts"] == []
    elif dave == "is removed too":
        _revoke(team, team.laptop, "dave")
    with pytest.raises(ReseedError):
        rejoin_server(team.vaults["carol"], team.url, PASSWORD)
    _resync(team, team.second)
    for _ in range(2):
        _sync(team.laptop, team.url)
        _sync(team.second, team.url)
    new = _vault(tmp_path / "new", "admin")
    cli._server_connect_flow(team.url, new, PASSWORD)
    readers = [team.laptop, team.second, new]
    if dave == "rejoins later":
        _sync(team.vaults["dave"], team.url)
        readers.append(team.vaults["dave"])
        assert _envelopes_for(team, "dave") == [_key(team)]
    else:
        assert not _envelopes_for(team, "dave")
    for vault in readers:
        assert (_reads(vault, team.x), _reads(vault, later)) == ("v1", "later")
    assert not _envelopes_for(team, "carol")
    if dave != "never comes back":
        assert not outbox.items(team.laptop.db, outbox.ENVELOPE)


def test_an_identity_rotation_after_the_reseed_does_not_wait_either(server, tmp_path, monkeypatch):  # noqa: F811
    """The rotation re-seals every envelope in one atomic batch: the same refusal."""
    team = _team(server, tmp_path, monkeypatch)
    _wipe(team.db)
    reseed_server(team.laptop, team.url, PASSWORD)
    _rotate(team.laptop, _client(team.laptop, team.url), team.url).push()
    assert not pending_states.rekey_batch(team.laptop.db)
    assert not pending_states.key_change_journal(team.laptop.db)

    for name in ("dave", "carol"):
        assert rejoin_server(team.vaults[name], team.url, PASSWORD)["conflicts"] == []
    _sync(team.laptop, team.url)
    for name in ("dave", "carol"):
        _sync(team.vaults[name], team.url)
        assert _reads(team.vaults[name], team.x) == "v1"


def test_only_the_accounts_the_server_named_leave_the_batch(server, tmp_path, monkeypatch):  # noqa: F811
    """A batch with envelopes of the new key for Dave and Eve, and with the
    withdrawals of Carol's and Dave's envelopes of the old one."""
    from sezam.vault.rekey_absent_accounts import leave_out_absent_accounts

    team = _team(server, tmp_path, monkeypatch)
    _grant(team, team.laptop, "eve", team.folder, "read")
    db = team.laptop.db
    held = {r["user_id"]: r["id"] for r in db.fetchall(
        "SELECT id, user_id FROM access_envelopes WHERE dek_id = ?", (_key(team),))}
    rows = {"dave": held[team.ids["dave"]], "eve": held[team.ids["eve"]],
            "carol": "01JR00000000000000000000C1", "dave's old": "01JR00000000000000000000D1"}
    batch = {"object_ids": ["item", *rows.values()],
             "envelope_tombstones": [{"id": rows["carol"], "user_id": team.ids["carol"]},
                                     {"id": rows["dave's old"], "user_id": team.ids["dave"]}]}
    absent = "unknown target user"
    for refused, left in (
        ({"dave": absent}, {"dave", "dave's old"}),
        ({"carol": absent}, {"carol"}),
        ({"dave": "folder waits for a re-key"}, set()),
        ({"dave": absent, "eve": "conflict"}, set()),
        ({"item": absent}, set()),
        ({}, set()),
    ):
        with oplock.exclusive(db.path):
            outbox.queue(db, outbox.ENVELOPE, rows["carol"])
            pending_states.set_rekey_batch(db, batch)
            conflicts = [{"id": rows.get(name, name), "error": error} for name, error in refused.items()]
            assert leave_out_absent_accounts(db, batch, conflicts) == {rows[name] for name in left}, refused
        now = pending_states.rekey_batch(db)
        assert now["object_ids"] == ["item"] + [rows[n] for n in rows if n not in left]
        assert [t["id"] for t in now["envelope_tombstones"]] == [
            rows[n] for n in ("carol", "dave's old") if n not in left]
        assert outbox.is_pending(db, outbox.ENVELOPE, rows["carol"]) == ("carol" not in left)

    # A password change's batch refused without a named object makes no re-key pending.
    with oplock.exclusive(db.path):
        pending_states.clear_rekey_batch(db)
        assert leave_out_absent_accounts(db, {}, []) == set()
    assert not pending_states.rekey_batch(db)
