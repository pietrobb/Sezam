"""R18-L3 (review f474fc4): 'sezam team-log status' with the server down.

The other commands say the server could not be reached; this one ended in a
raw traceback (review: "no tracebacks with an unreachable server, except
team-log status").
"""

from __future__ import annotations

import socket

from click.testing import CliRunner

from sezam import cli
from tests.test_integration_client_server import PASSWORD, _vault


def _dead_url() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def test_team_log_status_without_the_server_says_so(tmp_path, monkeypatch):
    vault = _vault(tmp_path / "v.db", "admin")
    vault.unlock(PASSWORD)
    vault.db.set_meta("server_url", _dead_url())
    vault.lock()
    monkeypatch.setattr(cli, "_open_vault", lambda: vault)
    monkeypatch.setattr(cli, "_get_password", lambda *a, **k: PASSWORD)
    result = CliRunner().invoke(cli.main, ["team-log", "status"])
    assert result.exit_code == 1, (result.exit_code, result.output, result.exception)
    assert "could not be reached" in result.output, result.output
    assert "Traceback" not in result.output
