"""Capability review of R3-V1 (run 91): org recovery set up before 'connect'.

f7f43cc registered the recovery key on the server during
'sezam org-recovery-setup'. On a vault not yet connected (the natural order
init -> org-recovery-setup -> connect) the registration was skipped silently,
its body lived only in memory, and connect never made up for it: after a
forgotten password and 'sezam org-recovery' a lone admin was back at the
permanent 403. The vault keeps the wrap made with the shares and connect sends it.
"""

from __future__ import annotations

import re
from pathlib import Path

from click.testing import CliRunner

from sezam.vault import org_recovery_server
from sezam import cli
from sezam.vault.crud import Vault
from sezam.vault.sync_client import SyncClient
from tests.key_changes import change_keys, print_shares
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)

RECOVERED = "recovered-password!"


def _setup(path: Path, monkeypatch) -> tuple[str, list[tuple[int, bytes]]]:
    _cli_env(path, monkeypatch)
    result = CliRunner().invoke(
        cli.main, ["org-recovery-setup", "-t", "2", "-n", "3"], input=f"{PASSWORD}\n"
    )
    assert result.exit_code == 0, result.output
    shares = [
        (int(i), bytes.fromhex(h))
        for i, h in re.findall(r"Share (\d+): ([0-9a-f]+)", result.output)
    ]
    return result.output, shares


def test_setup_before_connect_registers_at_connect(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.lock()

    output, shares = _setup(tmp_path / "laptop", monkeypatch)
    assert len(shares) == 3
    # Not connected yet: the user is told when the server learns the key.
    assert "sezam connect" in output
    assert not db._storage.get("org_recovery_blobs")

    vault = Vault(tmp_path / "laptop")
    vault.unlock(PASSWORD)
    try:
        cli._server_connect_flow(url, vault, PASSWORD)
        user_id = vault.db.get_meta("user_id")
    finally:
        vault.lock()
    blobs = db._storage.get("org_recovery_blobs") or []
    assert blobs and blobs[0]["created_by"] == user_id

    # The forgotten password: the shares alone get the lone admin syncing.
    recovered = Vault(tmp_path / "laptop")
    recovered.org_recovery(shares[:2], RECOVERED)
    recovered.lock()
    recovered.unlock(RECOVERED)
    try:
        assert _client(recovered, url).push()["conflicts"] == []
    finally:
        recovered.lock()


def test_connect_warns_when_the_server_cannot_learn_the_recovery(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    try:
        print_shares(laptop, PASSWORD)
        # The wrap made with the shares is of the key of the setup; a new
        # password makes it a lie, and only the shares could make another.
        change_keys(laptop, PASSWORD, RECOVERED)
        assert org_recovery_server.held_wrap(laptop) is None
        cli._server_connect_flow(url, laptop, RECOVERED)
        message = SyncClient.org_recovery_after_connect(laptop, RECOVERED)
    finally:
        laptop.lock()
    assert not db._storage.get("org_recovery_blobs")
    assert "org-recovery-setup --replace" in message
