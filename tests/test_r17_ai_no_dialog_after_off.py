"""Review 10 A3 (R17-R9c, AI broker): no approval dialog after 'ai off'.

The dialog on screen stayed open after the kill switch and could still be
answered, and the requests queued behind it (one dialog at a time) were
shown one by one. Now turning AI access off, also from another process
(which the backstop tick sees in the saved state), withdraws every waiting
question: the dialog on screen closes as No and the queued ones never show.

Red on cd32be4: python -m pytest -q tests/test_r17_ai_no_dialog_after_off.py
"""

from __future__ import annotations

import sys
import threading
import time

import pytest

from sezam.mcp import approval as approval_mod
from sezam.mcp.approval import ApprovalManager
from sezam.mcp.broker import MCPBroker
from sezam.mcp.ssh_agent import SSHAgentService
from sezam.vault import ai_access
from tests.test_ai_s2a_ssh_agent import keys, vault  # noqa: F401  (fixtures)
from tests.test_ai_s2c_agent_approval import _login


def _dialog_until_closed(monkeypatch):
    """A dialog that stays open until it is closed (or 10 s, then Yes)."""
    shown: list[str] = []
    closed_at: list[float] = []

    def ask(message: str) -> bool:
        shown.append(message)
        closed = getattr(approval_mod, "_dialogs_closed", None)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if closed is not None and closed.is_set():
                closed_at.append(time.monotonic())
                return False
            time.sleep(0.02)
        return True  # the owner, not knowing AI access is off, said Yes

    monkeypatch.setattr(approval_mod, "_ask", ask)
    return shown, closed_at


def test_ai_off_elsewhere_closes_the_dialog_and_skips_the_queued_ones(vault, keys, monkeypatch):  # noqa: F811
    shown, closed_at = _dialog_until_closed(monkeypatch)
    approvals = ApprovalManager()
    approval_mod.install_desktop_approval_handler(approvals)
    broker = MCPBroker(vault, approvals)
    service = SSHAgentService(broker, grant_minutes=0)

    results: dict[str, bool] = {}
    first = threading.Thread(target=lambda: results.__setitem__("first", _login(service, keys)))
    first.start()
    while not shown:
        time.sleep(0.01)
    second = threading.Thread(target=lambda: results.__setitem__("second", _login(service, keys)))
    second.start()
    time.sleep(0.3)  # the second one waits for its turn

    # 'sezam ai off' in another process: only the saved switch says so, and
    # the broker's backstop tick finds it.
    ai_access.disable(vault, "test")
    off_at = time.monotonic()
    broker.enforce_kill_switch()
    first.join(5)
    second.join(5)

    assert closed_at and closed_at[0] - off_at < 2, "the dialog stayed open after ai off"
    assert len(shown) == 1, "a queued dialog was shown after ai off"
    assert results == {"first": False, "second": False}


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows message box")
def test_the_windows_dialog_closes_as_no():
    if not hasattr(approval_mod, "_dialogs_closed"):
        pytest.fail("the dialog cannot be closed")
    approval_mod._dialogs_closed.clear()
    answer: list[bool] = []
    asking = threading.Thread(target=lambda: answer.append(approval_mod._ask("Sezam test: closes by itself")))
    asking.start()
    time.sleep(0.5)
    approval_mod._dialogs_closed.set()
    asking.join(3)
    approval_mod._dialogs_closed.clear()

    assert answer == [False]
