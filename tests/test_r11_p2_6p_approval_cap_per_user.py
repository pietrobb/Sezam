"""Review 11 part 5.6 (R11-P2-6p, AI A3/A4): the questions one OS user's
agents have waiting for the owner are capped.

Every MCP connection asks as 'mcp-client', and nothing bounded the
questions: a peer on a group socket could keep 16 connections, each with a
dialog waiting, and reconnect to ask again. Questions are now counted per
OS user of the connection (per connection for the owner's own agents) and
at most MAX_WAITING_PER_USER wait at once; the next one is refused as
'busy' without a dialog."""

from __future__ import annotations

import socket
import threading

from sezam.mcp import approval, control
from sezam.mcp.approval import ApprovalManager


def _ask_on_connections(manager: ApprovalManager, peers: list) -> list[str]:
    """One question on each new connection from ``peers``; their answers
    are read once every question was asked."""
    admission = control.Admission(total=64, per_peer=16, evict=False)
    asked = threading.Barrier(len(peers) + 1)
    done = threading.Event()
    ids: list[str] = []
    sockets = []

    def handle(_conn) -> None:
        request = manager.request_approval(f"q{len(ids)}", "Servers/web", "read_secret:password")
        ids.append(request.request_id)
        asked.wait()
        done.wait(10)

    for peer in peers:
        ours, theirs = socket.socketpair()
        sockets.append(ours)
        asked_count = len(ids)
        control._start_connection(theirs, admission, handle, "test", peer)
        while len(ids) == asked_count:
            threading.Event().wait(0.01)
    asked.wait()
    try:
        return [manager.check_and_consume(i) for i in ids]
    finally:
        done.set()
        for s in sockets:
            s.close()


def test_one_peer_user_has_at_most_two_questions_waiting():
    manager = ApprovalManager()
    shown = []
    manager.set_on_request(shown.append)

    results = _ask_on_connections(manager, [1001, 1001, 1001, 1002])

    assert results == ["pending", "pending", "busy", "pending"]
    assert len(shown) == 3
    assert approval.MAX_WAITING_PER_USER == 2


def test_an_answered_question_frees_its_place():
    manager = ApprovalManager()
    first = _ask_on_connections(manager, [1001, 1001])
    assert first == ["pending", "pending"]
    manager.approve("q0")
    assert manager.check_and_consume("q0") == "approved"

    assert _ask_on_connections(manager, [1001]) == ["pending"]
