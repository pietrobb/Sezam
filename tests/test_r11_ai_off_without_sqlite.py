"""R11-P0-5 (review 11 of de4a8891): the AI kill switch does not depend on SQLite.

With another process holding SQLite's write transaction on sezam.db, 'sezam ai
off' failed with 'database is locked' (after a 60 s wait); the 'off' lived only
in the running brokers' memory, and a restarted 'mcp-serve' served the AI again.
With ``sezam.db.write`` held the CLI printed nothing for minutes, then failed,
and the agent's shell survived. test_r17_n3 hid it (DEFAULT_TIMEOUT=2, no agent
logins).

Now the 'off' is a marker file next to the vault, read by every broker at start
and at every call; the vault rows follow when they can. 'AI access is OFF' is
printed right after the brake, the agent's logins are ended without a write to
the vault (their audit is queued), and the rest waits seconds, not minutes.
Real timeouts here, and a real second process holding the lock.
"""

from __future__ import annotations

import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.mcp import agent_sessions, control
from sezam.vault import ai_access
from sezam.vault.crud import Vault
from tests.test_review6_ai_off_agent_logins import PASSWORD, _FakeSSH, _setup, vault  # noqa: F401

HOLDERS = {
    # Another program inside SQLite's write transaction (a pull applying).
    "sqlite": (
        "import sqlite3, sys\n"
        "c = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "c.execute('BEGIN IMMEDIATE')\n"
        "c.execute(\"UPDATE vault_meta SET value = value WHERE key = 'user_id'\")\n"
        "print('held', flush=True)\n"
        "sys.stdin.read()\n"
        "c.execute('ROLLBACK')\n"
    ),
    # Another Sezam program holding the vault's sync and write locks.
    "oplock": (
        "import sys\n"
        "from sezam.vault import oplock\n"
        "with oplock.exclusive(sys.argv[1]):\n"
        "    print('held', flush=True)\n"
        "    sys.stdin.read()\n"
    ),
}

RESTARTED_BROKER = (
    "import sys\n"
    "from sezam.vault import ai_access\n"
    "from sezam.vault.crud import Vault\n"
    "print('on' if ai_access.read_state(Vault(sys.argv[1])).enabled else 'off')\n"
)


@contextmanager
def _held(kind: str, db_path):
    holder = subprocess.Popen([sys.executable, "-c", HOLDERS[kind], str(db_path)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        yield
    finally:
        holder.stdin.close()
        holder.wait(30)


def _restarted_broker_sees(path) -> str:
    return subprocess.run([sys.executable, "-c", RESTARTED_BROKER, str(path)],
                          capture_output=True, text=True, timeout=60).stdout.strip()


class _TimedSSH(_FakeSSH):
    def __init__(self):
        super().__init__()
        self.at = []

    def execute(self, entry, command, timeout=60):
        self.at.append(time.monotonic())
        return super().execute(entry, command, timeout)


@pytest.mark.parametrize("held", sorted(HOLDERS))
def test_ai_off_holds_while_another_program_writes(vault, monkeypatch, held):  # noqa: F811
    _setup(vault)
    kek = bytearray(vault.current_kek)
    path, db_path = vault.path, vault.db.path
    vault.lock()
    monkeypatch.setattr(cli, "_has_local_vault", lambda: True)
    monkeypatch.setattr(cli, "_open_vault", lambda: Vault(path))
    monkeypatch.setattr(cli, "_load_session", lambda: bytearray(kek))
    monkeypatch.setattr(control, "send_all", lambda *a, **k: [])
    shell = _TimedSSH()
    monkeypatch.setattr(agent_sessions, "SSHManager", lambda: shell)

    with _held(held, db_path):
        started = time.monotonic()
        result = CliRunner().invoke(cli.main, ["ai", "off"])
        took = time.monotonic() - started
        # A broker started now, while the other program still writes.
        assert _restarted_broker_sees(path) == "off", result.output
    assert result.exit_code == 0, result.output
    assert result.output.startswith("AI access is OFF"), result.output
    assert took < 15, f"'ai off' took {took:.1f} s\n{result.output}"
    assert [name for name, _ in shell.commands] == ["web"], result.output
    assert shell.at[0] - started < 2, f"the agent's shell ended after {shell.at[0] - started:.1f} s"
    assert f"ai@web.example:22: {agent_sessions.KILLED}" in result.output
    # The lock is free again: the 'off' stays (and reaches the vault rows).
    assert _restarted_broker_sees(path) == "off"
    vault.unlock(PASSWORD)
    assert not ai_access.read_state(vault).enabled
    assert ai_access.verified_on_epoch(vault) is None


def test_the_gui_brake_runs_while_another_switch_job_waits(vault, monkeypatch):  # noqa: F811
    """The brake had no worker of its own: an anchor still waiting on a slow
    sync server left the button without an answer."""
    pytest.importorskip("PySide6")
    import threading

    from PySide6.QtCore import QCoreApplication
    from PySide6.QtWidgets import QApplication, QWidget

    from sezam.gui import ai_switch

    QApplication.instance() or QApplication(sys.argv)
    monkeypatch.setattr(control, "send_all", lambda *a, **k: [])
    path = vault.path
    vault.lock()
    parent = QWidget()
    switch = ai_switch.AIAccessSwitch(path, lambda: None, parent)
    release = threading.Event()
    try:
        switch._start("anchor", lambda: release.wait(30) and 0)  # a slow server
        switch.turn_off()
        deadline = time.monotonic() + 15
        while switch.brake_worker is not None and time.monotonic() < deadline:
            switch.brake_worker.join(0.05)
            QCoreApplication.processEvents()
        assert switch.brake_worker is None, "the brake did not run"
        assert not ai_access.read_state(Vault(path)).enabled
        assert switch.last_message.startswith("AI access is OFF"), switch.last_message
    finally:
        release.set()
        if switch.worker is not None:
            switch.worker.join(5)
        QCoreApplication.processEvents()
        switch._timer.stop()
        parent.deleteLater()


def test_only_ai_on_with_the_password_clears_the_marker(vault):  # noqa: F811
    ai_access.disable(vault, "cli")
    ai_access.enable(vault, "cli")
    assert ai_access.read_state(vault).enabled
    vault.lock()
    with _held("sqlite", vault.db.path):
        ai_access.mark_off(vault.db.path, "cli")
    assert _restarted_broker_sees(vault.path) == "off"
    vault.unlock(PASSWORD)
    assert not ai_access.read_state(vault).enabled
    state = ai_access.enable(vault, "cli")
    assert state.enabled and ai_access.read_state(vault).enabled
    assert ai_access.verified_on_epoch(vault) == state.epoch


def test_an_off_marked_while_ai_on_runs_wins(vault, monkeypatch):  # noqa: F811
    ai_access.disable(vault, "cli")
    real = ai_access.rehome_anchor

    def brake_meanwhile(*args, **kwargs):
        real(*args, **kwargs)
        ai_access.mark_off(vault.db.path, "gui")

    monkeypatch.setattr(ai_access, "rehome_anchor", brake_meanwhile)
    with pytest.raises(RuntimeError, match="switched off meanwhile"):
        ai_access.enable(vault, "cli")
    assert not ai_access.read_state(vault).enabled
