"""Review 10 (still open from review 9) A4: shells and ControlMaster outlived a plain 'ai off'.

A plain 'sezam ai off' with a CLI session open only listed the logins the
agent signed; they were ended only with '--terminate-remote', and the GUI
switch did not even list them. On a host set up by 'ai-host-setup' the
AI's ssh could keep a ControlMaster connection and open new shells through
it after the brake, with no new signature, until the reaper's TTL.

Now every 'off' with the vault unlocked (CLI session, '--terminate-remote',
the unlocked window) ends the plain-key logins, and the account's Match
block sets MaxSessions 1 (checked with 'sshd -T'), so every new shell needs
a new connection and so a new signature, which the agent no longer gives.
"""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.mcp import agent_sessions, control
from sezam.mcp.host_setup import host_setup_script
from sezam.vault import ai_access
from tests.test_ai_s3b_host_setup import _entry, ca_pem  # noqa: F401  (fixture)
from tests.test_r17_ai_host_setup_a2 import USER, _call
from tests.test_review6_ai_off_agent_logins import (  # noqa: F401  (fixtures)
    PASSWORD,
    _FakeSSH,
    _setup,
    cli_vault,
    vault,
)


def test_plain_ai_off_with_a_cli_session_ends_the_agent_logins(cli_vault, monkeypatch):  # noqa: F811
    owner, fake = cli_vault
    vault = owner  # noqa: F811
    vault.unlock(PASSWORD)
    kek = bytearray(vault.current_kek)
    vault.lock()
    monkeypatch.setattr(cli, "_load_session", lambda: kek)

    result = CliRunner().invoke(cli.main, ["ai", "off"])

    assert result.exit_code == 0, result.output
    assert f"ai@web.example:22: {agent_sessions.KILLED}" in result.output
    assert [name for name, _ in fake.commands] == ["web"]
    assert not ai_access.read_state(vault).enabled


def test_the_unlocked_window_ends_the_agent_logins(vault, monkeypatch):  # noqa: F811
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QWidget

    from sezam.gui.ai_switch import AIAccessSwitch

    _setup(vault)
    kek = bytearray(vault.current_kek)
    path = vault.path
    vault.lock()
    monkeypatch.setattr(control, "send_all", lambda *a, **k: [])
    fake = _FakeSSH()
    monkeypatch.setattr(agent_sessions, "SSHManager", lambda: fake)
    app = QApplication.instance() or QApplication([])
    parent = QWidget()
    switch = AIAccessSwitch(path, lambda: kek, parent)
    try:
        switch.turn_off()
        switch.brake_worker.join(10)
        app.processEvents()
    finally:
        parent.deleteLater()

    assert [name for name, _ in fake.commands] == ["web"]
    assert "ai@web.example:22" in switch.last_message
    assert not ai_access.read_state(vault).enabled


def test_one_session_per_connection_on_the_host(ca_pem):  # noqa: F811
    script = host_setup_script(_entry(ca_pem), "p")
    block = script[script.index(f"Match User {USER}"):]
    block = block[:block.index("SEZAM_EOF")]

    assert "    MaxSessions 1\n" in block
    assert "'maxsessions 1'" in _call(script, "sezam_sshd_effective")
