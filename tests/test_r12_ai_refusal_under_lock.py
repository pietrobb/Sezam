"""Review 12 of d70aba5 (AI, low): "pod zámkom SQLite odmietnutie ~5 s (cieľ
≤2 s)".

While another program held SQLite's write transaction on sezam.db (a pull
applying), an agent's call that records an audit row (reading an entry,
searching, a refusal) waited the connection's whole busy timeout, 5 s, and
then failed as an opaque "operation_failed". With the vault's write lock held
by another Sezam program (a sync) it waited 120 s. A tool call now waits at
most AI_LOCK_WAIT for either lock and is refused as "vault_busy".
Real locks of a real second process.
"""

from __future__ import annotations

import time

import pytest

from sezam.mcp import server as mcp_server
from sezam.mcp.server import SezamMCPServer
from tests.test_r11_ai_off_without_sqlite import _held
from tests.test_review6_ai_off_agent_logins import _setup, vault  # noqa: F401


@pytest.mark.parametrize("held", ["sqlite", "oplock"])
@pytest.mark.parametrize("tool, arguments", [
    ("vault_read", {"path": "web"}),
    ("vault_search", {"query": "web"}),
])
def test_an_agent_call_under_another_program_s_lock_is_refused_within_two_seconds(
    vault, held, tool, arguments,  # noqa: F811
):
    _setup(vault)
    server = SezamMCPServer(vault)
    with _held(held, vault.db.path):
        started = time.monotonic()
        result = server.handle_tool_call(tool, arguments)
        took = time.monotonic() - started
    assert took < 2.5, f"{tool} under the {held} lock took {took:.1f} s: {result}"
    assert result["status"] == "error" and result["code"] == "vault_busy", result
    assert mcp_server.AI_LOCK_WAIT <= 2


def test_the_lock_wait_ends_with_the_call(vault):  # noqa: F811
    """Only the agent's call is impatient: the same thread's next statement
    outside a tool call waits the vault's usual time again."""
    from sezam.vault import db as vault_db
    from sezam.vault import oplock

    _setup(vault)
    server = SezamMCPServer(vault)
    assert server.handle_tool_call("vault_read", {"path": "web"})["status"] == "ok"
    assert oplock.capped(vault_db.BUSY_TIMEOUT_MS / 1000) == vault_db.BUSY_TIMEOUT_MS / 1000
    assert vault.db.fetchone("PRAGMA busy_timeout")[0] == vault_db.BUSY_TIMEOUT_MS
