"""R18-L6 (review f474fc4): the records a device withdrew are its own list.

team_log_withdrawn keeps, per device, the records of this account it sent
and withdrew (refused, left behind by a fork it followed, a dropped change),
and the core refuses a log that holds one (R16-H1, R18-H1). Another device
of the same account does not know that list: served the same log it may
follow what this device refuses, so for a while the account's devices see
different states.

Sharing the list needs an account-wide carrier every client reads (the
account bundle, SZACCT01, is written only with the password), so it waits
on the operator's decision. Until then this pins the limit;
docs/DESIGN_TEAM_LOG.md states it.
"""

from __future__ import annotations

import pytest

from sezam.vault import team_log_withdrawn
from tests.test_r18_h1_sibling_fork import _machine
from tests.test_sync_state_machine import loopback_server  # noqa: F401


@pytest.mark.xfail(strict=True, reason="R18-L6: the withdrawn list is per device; waits on the operator's decision")
def test_the_accounts_devices_judge_a_withdrawn_record_alike(loopback_server, monkeypatch):  # noqa: F811
    m, _member, _folder = _machine(loopback_server, monkeypatch)
    a, b = m.devices["A"], m.devices["B"]
    served = a.client._request("GET", "/api/team-log?since=-1", auth=True)["records"]
    added = [r for r in served if '"member.add"' in r["body"]][-1]
    team_log_withdrawn.withdraw(a.vault.db, [team_log_withdrawn.teamlog.record_hash(added)])
    assert a.client.team_log_refusal() is not None
    assert b.client.team_log_refusal() is not None
