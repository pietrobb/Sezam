"""A team whose server is put back to a backup, and what its people do.

``_team``: the admin's two desktops, Carol and Dave who write in folder F, and
Eve who has nothing yet. The rest is what a person or the server does there and
what a test asks afterwards. Moved here from files that go with the old
recovery after a loss (package X), so that none of them is needed by another.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.crud import Vault
from sezam.vault.snapshots import install_staged, stage_file
from sezam.vault.sync_client import SyncClient
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_rollback_commit_token_sm7 import _folder, _restore, _two_devices
from tests.test_team_log_desktop import _forget_server_cache


def _join(url, admin_client, tmp_path, monkeypatch, name: str):
    """A member registers with an invitation and the admin approves them."""
    invitation = admin_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    vault = _vault(tmp_path / name, name)
    cli._server_register_and_upload(
        url, vault, PASSWORD, is_bootstrap=False,
        invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
    )
    user_id = vault.db.get_meta("user_id")
    admin_client.approve_user(user_id)
    return user_id, vault


def _state(db):
    return teamlog.replay([{"body": r["body"], "sig": r["sig"]}
                           for r in sorted(db._storage["team_log"], key=lambda r: r["seq"])])


def _sync(vault, url) -> dict:
    client = _client(vault, url)
    client.pull()
    return revocation.push_with_queued_revocations(vault, client)


def _wipe(db) -> None:
    """The server lost its database: same URL, empty tables."""
    db._storage.clear()
    asyncio.run(db.create_schema())


def _yes(_fingerprint) -> bool:
    return True


def _pw(value: str) -> list[dict]:
    return [{"key": "password", "value": value, "sensitive": True}]


def _team(server, tmp_path, monkeypatch) -> SimpleNamespace:
    """The admin's two desktops; Carol and Dave write F, Eve has nothing."""
    url, db = server
    laptop, second = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    team = SimpleNamespace(url=url, db=db, laptop=laptop, second=second, folder=folder, ids={}, vaults={},
                           tmp_path=tmp_path)
    for name in ("carol", "dave", "eve"):
        team.ids[name], team.vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
        if name != "eve":
            _grant(team, laptop, name, folder)
    team.x = laptop.create_entry(folder, "x", _pw("v1"))
    client.push()
    for vault in (second, *team.vaults.values()):
        _sync(vault, url)
    return team


def _grant(team, vault, name, folder, level="write") -> None:
    revocation.grant_member(vault, _client(vault, team.url), team.ids[name], folder, level, confirm_fingerprint=_yes)


def _revoke(team, vault, name) -> None:
    revocation.revoke_member(vault, _client(vault, team.url), team.ids[name])


def _key(team, folder=None) -> str:
    return teamlog.current_key(_state(team.db), folder or team.folder)


def _resync(team, vault) -> None:
    _client(vault, team.url).full_resync(confirmed=True)


def _restored(team, backup) -> None:
    _restore(team.db, backup)
    _forget_server_cache()


def _second_changes_the_team(team) -> None:
    """The second desktop's full resync, then another folder shared with Dave."""
    _resync(team, team.second)
    other = team.second.create_node("G2")
    _client(team.second, team.url).push()
    _grant(team, team.second, "dave", other)


def _reads(vault, entry_id) -> str:
    return vault.get_field_value(entry_id, "password")


def _on_server(team, object_id) -> bool:
    return any(o["id"] == object_id and not o["is_deleted"] for o in team.db._storage["vault_objects"])


def _everybody_ends_synced(team, *, members=("dave",), removed=("carol",)) -> None:
    """x and a new item in F are read by everybody who should, a new device
    of the admin included; a removed member has no envelope of F's key."""
    for _ in range(2):
        for vault in (team.laptop, team.second, *(team.vaults[name] for name in members)):
            _sync(vault, team.url)
    state = _state(team.db)
    assert teamlog.may_seal(state, team.folder)
    key = teamlog.current_key(state, team.folder)
    assert _on_server(team, key), "the log names a key the server does not hold"
    later = team.second.create_entry(team.folder, "later", _pw("later"))
    _sync(team.second, team.url)
    assert _on_server(team, later)
    new = _vault(team.tmp_path / f"new{len(list(team.tmp_path.glob('new*')))}", "admin")
    cli._server_connect_flow(team.url, new, PASSWORD)
    for vault in (team.laptop, team.second, new, *(team.vaults[name] for name in members)):
        _sync(vault, team.url)
        assert (_reads(vault, team.x), _reads(vault, later)) == ("v1", "later")
    for name in removed:
        assert not state.members[team.ids[name]].active
        assert not [o for o in team.db._storage["vault_objects"] if o["object_type"] == "envelope"
                    and o["target_user_id"] == team.ids[name] and o["parent_ref"] == key and not o["is_deleted"]]
    for vault in (team.laptop, team.second):
        assert not pending_states.rekey_batch(vault.db)
        assert not _client(vault, team.url).pending_team_changes()


def _levels(team, name) -> list[str]:
    """Of the live envelopes on F's current key the server holds for ``name``."""
    key = _key(team)
    return sorted(o["access_level"] for o in team.db._storage["vault_objects"]
                  if o["object_type"] == "envelope" and o["target_user_id"] == team.ids[name]
                  and o["parent_ref"] == key and not o["is_deleted"])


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


def _restore_the_saved_copy(vault, client, url, tmp_path) -> Vault:
    """The device sees the server went back, takes its state (rule (b)) and
    saves its copy; the user restores that copy."""
    assert client.pull().get("rollback_warning")
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()
    client.full_resync(confirmed=True, dirty_export_path=export)
    vault_dir = vault.db.path.parent
    vault.lock()
    install_staged(vault_dir, stage_file(vault_dir, export, "copy"))
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    return restored
