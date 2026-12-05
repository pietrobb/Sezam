"""Review c02cc47 R17-L (§7): a retired key's object counts as vouched by an
admin's list only when the admin comes from a team log this device trusts.

Before, the desktop, web and phone read the admins from any log they held: a
log whose founder this device never confirmed names whatever keys the server
chose, so a server holding a leaked retired key named its own key admin and
vouched for what it signed with the leaked one.

Review 11 R11-P2-1b: whose lists count is the core's key_voucher_posters
(tests/test_r11_p2_1a_trust_in_core.py runs all three clients on its
vectors); here the desktop's pull asks it with a real log's state.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault.sync_vouchers import VoucherMixin
from tests.team_log_trust_vectors import VECTORS_PATH

CASES = {c["name"]: c for c in json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["posters"]}


class _Client(VoucherMixin):
    def __init__(self, case: dict):
        self._case = case
        self._user_id = case["user_id"]
        self._keypair = SimpleNamespace(signing_pk=bytes.fromhex(case["signing_pk"]))
        self._voucher_keys = {}
        self._vouched_cache = {}
        self._held_cache = frozenset()
        self.asked: list[str] = []

    def team_state(self):
        return SimpleNamespace()

    def team_log_trusted(self, state) -> bool:
        return self._case["trusted"]

    def _lists_of(self, poster_id, key):
        self.asked.append(poster_id)
        return frozenset({("listed", poster_id)})

    def _held(self):
        return frozenset()


@pytest.mark.parametrize("trusted", [False, True])
def test_desktop_counts_an_admin_s_list_only_from_a_trusted_log(monkeypatch, trusted):
    case = CASES[f"member_added__a_stranger_signs__{'trusted' if trusted else 'untrusted'}"]
    admins = [uid for uid, m in case["team"]["members"].items()
              if m["role"] == "admin" and m["active"] and uid != case["user_id"]]
    assert admins
    monkeypatch.setattr(teamlog, "core_argument", lambda state: {"team": case["team"]})
    client = _Client(case)
    vouched = client._vouched(case["signer_id"])
    for admin in admins:
        assert (("listed", admin) in vouched) is trusted
        assert (admin in client.asked) is trusted
