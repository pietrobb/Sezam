"""Review 526419e V5: a lone admin whose org recovery the server never learned.

A recovery set up before f7f43cc (or whose registration failed) was noticed
only after the password was forgotten: after 'sezam org-recovery' the server
refused the new password (403) and there was no other admin to allow a reset.
Unlock and push now check the server while the password is known, and
'org-recovery-setup --replace' neither sends the proof of a password the
server lacks nor voids the working shares when the server refuses.
"""

from __future__ import annotations

from click.testing import CliRunner

from sezam import cli
from sezam.vault.crud import Vault
from sezam.vault.org_recovery_server import REGISTERED_NOTICE, register_while_password_known
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import ServerError
from sezam.vault.team_log_state import SERVER_WRAP_META
from tests.key_changes import change_keys, print_shares
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _vault,
    server,
)

NEW = "a-new-password-1!"


def _connected(url, path) -> Vault:
    """With printed shares the server knows."""
    vault = _vault(path, "admin")
    cli._server_connect_flow(url, vault, PASSWORD)
    print_shares(vault, PASSWORD)
    return vault


def _meta(path, password, keys):
    vault = Vault(path)
    vault.unlock(password)
    try:
        return {k: vault.db.get_meta(k) for k in keys}
    finally:
        vault.lock()


def _cli(path, monkeypatch, args, password=PASSWORD):
    _cli_env(path, monkeypatch)
    return CliRunner().invoke(cli.main, args, input=f"{password}\n")


def test_push_warns_about_a_recovery_set_up_before_the_server_knew_keys(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    vault = _connected(url, tmp_path / "laptop")
    # What a setup before f7f43cc left: no wrap for the server, nothing on it.
    db._storage["org_recovery_blobs"].clear()
    vault.db.set_meta_json(SERVER_WRAP_META, None)
    vault.lock()

    result = _cli(tmp_path / "laptop", monkeypatch, ["push"])
    assert result.exit_code == 0, result.output
    assert "does not know this vault's org recovery" in result.output
    assert "--replace" in result.output


def test_unlock_registers_a_recovery_the_server_lost(server, tmp_path):  # noqa: F811
    url, db = server
    vault = _connected(url, tmp_path / "laptop")
    user_id = vault.db.get_meta("user_id")
    try:
        db._storage["org_recovery_blobs"].clear()
        assert register_while_password_known(vault, PASSWORD) == REGISTERED_NOTICE
        assert db._storage["org_recovery_blobs"][0]["created_by"] == user_id
        # Known now: no further notice.
        assert register_while_password_known(vault, PASSWORD) is None
    finally:
        vault.lock()


def test_push_without_a_terminal_says_the_registration_waits(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, db = server
    _connected(url, tmp_path / "laptop").lock()
    db._storage["org_recovery_blobs"].clear()

    result = _cli(tmp_path / "laptop", monkeypatch, ["push"])
    assert result.exit_code == 0, result.output
    assert "not registered on the server yet" in result.output


def test_replace_is_refused_while_the_server_has_another_password(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """The proof of a password the server lacks is not sent (it counts tries)."""
    url, db = server
    vault = _connected(url, tmp_path / "laptop")
    user_id = vault.db.get_meta("user_id")
    old_pk = vault.db.get_meta("org_recovery_pk")
    vault.lock()
    other = _vault(tmp_path / "other", "admin")
    cli._server_connect_flow(url, other, PASSWORD)
    change_keys(other, PASSWORD, NEW)
    other.lock()

    result = _cli(
        tmp_path / "laptop", monkeypatch, ["org-recovery-setup", "-t", "2", "-n", "3", "--replace"],
    )
    assert result.exit_code == 1, result.output
    assert "Share 1:" not in result.output and "Nothing was changed" in result.output
    user = next(u for u in db._storage["users"] if u["id"] == user_id)
    assert not user.get("recovery_attempts")
    assert _meta(tmp_path / "laptop", PASSWORD, ["org_recovery_pk"]) == {"org_recovery_pk": old_pk}


def test_a_replacement_the_server_refuses_keeps_the_old_shares(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, _db = server
    vault = _connected(url, tmp_path / "laptop")
    keys = ("org_recovery_pk", "org_recovery_wrapped_kek", SERVER_WRAP_META)
    before = {k: vault.db.get_meta(k) for k in keys}
    vault.lock()

    real = SyncClient._request

    def refuse(self, method, path, body=None, **kw):
        if (body or {}).get("org_recovery"):
            raise ServerError(409, '{"detail": "another admin\'s recovery key"}')
        return real(self, method, path, body, **kw)

    monkeypatch.setattr(SyncClient, "_request", refuse)
    result = _cli(
        tmp_path / "laptop", monkeypatch, ["org-recovery-setup", "-t", "2", "-n", "3", "--replace"]
    )
    assert result.exit_code == 1, result.output
    assert "Share 1:" not in result.output
    assert "another admin's recovery key. Nothing was changed." in result.output
    assert _meta(tmp_path / "laptop", PASSWORD, keys) == before
