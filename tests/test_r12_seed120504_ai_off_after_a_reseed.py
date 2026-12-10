"""R12 reviewer seed 120504 (TeamLogMachine @77): 'sezam ai off' after a reseed
by a device that missed this account's identity rotation.

The server held the retired key in the users row and the team log's current
key in the log. The rotated device's session proved the log's key
(key_rotation scope); PUT /api/ai-anchor took full sessions only and checked
the signature against the users row, so the brake was not anchored ("Scoped
JWT (key_rotation) not allowed on this endpoint") until a sync re-sent the
rotation. The log's key is the account's key (INV-1): that session anchors,
signed by it. The device holding only the retired key still anchors nothing.
"""

from __future__ import annotations

import pytest

from sezam.mcp import remote_policy
from sezam.vault.sync_common import IDENTITY_KEY_RETIRED, server_error
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review9_retired_key_after_restore import _steal_then_restore
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)


def test_the_rotated_device_anchors_its_off_before_the_rotation_is_sent_again(team, server, tmp_path):  # noqa: F811
    _, admin, _, _, _ = team
    _steal_then_restore(team, server, tmp_path, "admin")
    anchor = remote_policy.ServerAnchor(admin, {})
    assert anchor.anchor_off(7) is True
    home = remote_policy.ai_access.anchor_home(admin)
    client = remote_policy._anchor_client(admin, home, {})
    assert anchor._held(client, home.anchor) == 7


def test_the_retired_key_alone_anchors_nothing(team, server, tmp_path):  # noqa: F811
    _, _, thief, _, _, _ = _steal_then_restore(team, server, tmp_path, "admin")
    with pytest.raises(RuntimeError) as refused:
        remote_policy.ServerAnchor(thief, {}).anchor_off(7)
    assert server_error(refused.value, 403, IDENTITY_KEY_RETIRED), refused.value
