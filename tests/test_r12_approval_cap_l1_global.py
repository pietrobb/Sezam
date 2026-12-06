"""Review 12 of d70aba5 (AI, low): "limit otázok na schválenie na L1 len per
spojenie".

On L1 the broker runs as the agent's own OS user and the connection's peer
is not looked up, so R11-P2-6p counted those questions per connection: an
agent that opened N connections kept 2 x N dialogs waiting for the owner
(and reconnected to ask again). The owner's own agents now share one bound,
MAX_WAITING_PER_USER, like the agents of one peer user on L2."""

from __future__ import annotations

from sezam.mcp import approval
from sezam.mcp.approval import ApprovalManager
from tests.test_r11_p2_6p_approval_cap_per_user import _ask_on_connections


def test_the_owner_s_agents_on_many_connections_share_one_bound():
    manager = ApprovalManager()
    shown = []
    manager.set_on_request(shown.append)

    results = _ask_on_connections(manager, [None] * 6)

    assert results == ["pending", "pending"] + ["busy"] * 4
    assert len(shown) == approval.MAX_WAITING_PER_USER == 2


def test_a_peer_user_does_not_use_up_the_owner_s_bound():
    manager = ApprovalManager()
    assert _ask_on_connections(manager, [None, 1001, 1001, None, 1001, None]) == [
        "pending", "pending", "pending", "pending", "busy", "busy"]


def test_a_question_asked_without_a_connection_counts_with_the_owner_s():
    manager = ApprovalManager()
    approval.serve_as(None)
    assert manager.request_approval("q-local", "Servers/web", "read_secret:password").status == "pending"
    assert _ask_on_connections(manager, [None, None]) == ["pending", "busy"]
