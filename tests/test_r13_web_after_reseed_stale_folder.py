"""Review 13 (06c2adf): after a reseed the web refused writes ('folder waits for a re-key').

The admin removed a member; the removal reached the team log, its re-key did
not reach the server. After the reseed the admin's desktop had neither the
member's envelopes nor its revocation queue (full resync, abandon-rekey), and
queued re-keys only from those. The log kept the folder waiting for a re-key
nobody made, and every write there was refused. The admin's push now queues
every removed member the log names stale on a folder whose key it holds.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault import oplock, pending_states, revocation
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault.team_log_state import local_team_state
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


def test_a_removal_whose_rekey_the_device_lost_is_rekeyed_and_the_web_writes(
    server, tmp_path, monkeypatch  # noqa: F811
):
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)

    def no_push(*_a, **_k):
        raise RuntimeError("Network error: the push did not get through")

    with monkeypatch.context() as m:
        m.setattr(desk, "push", no_push)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(laptop, desk, member)  # removal logged, re-key not sent
    abandon_pending_rekey(desk)
    # What the reseed left on the desktop: no queue, no envelope of the member.
    with oplock.exclusive(laptop.db.path):
        pending_states.set_revocation_queue(laptop.db, [])
    laptop.db.execute("DELETE FROM access_envelopes WHERE user_id = ?", (member,))
    assert member in local_team_state(laptop.db).stale.get(folder, set())

    result = revocation.push_with_queued_revocations(laptop, desk)
    assert result["rekeyed"] == {member: 1}, result
    assert not local_team_state(laptop.db).stale.get(folder)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        saved = tab.do("save_object", mode="folder", name="Sub", parent=folder)
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"], saved
    finally:
        tab.kill()
    laptop.lock()
