"""R18-M2 (review f474fc4): the desktop GUI could not migrate an old organisation.

An organisation an older server made has members and no team log; only
'sezam team-log init' and 'sezam team-log confirm-founder' founded and trusted
it. The GUI's Team dialog offered 'Invite Colleague', which refuses such an
organisation, and nothing else. It now has Start Team Log (the admin: each
member's fingerprint and then the plan are confirmed before anything is
signed) and Confirm Founder (a member).
"""

from __future__ import annotations

import pytest

from tests.legacy_org import before_s6  # noqa: F401  (fixture)
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)


def test_the_gui_founds_the_log_of_an_old_organisation_and_a_member_trusts_it(
    before_s6, team, monkeypatch  # noqa: F811
):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QInputDialog, QMessageBox

    from sezam.gui import team_log_actions

    _db, admin, admin_client, bob, bob_client = team
    bob_id = bob.db.get_meta("user_id")
    monkeypatch.undo()  # the server is upgraded
    assert admin_client.team_state() is None

    asked = []
    monkeypatch.setattr(team_log_actions, "run_in_background", lambda owner, fn, ok, err=None: ok(fn()))
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a[2]) or QMessageBox.Yes)
    shown = []
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind, lambda *a, kind=kind: shown.append((kind, a[2])))

    team_log_actions.start_team_log(None, admin, lambda: admin_client)

    assert any(bob.keypair.fingerprint in text for text in asked), asked  # his key, compared first
    assert any(f"member: {bob_id}" in text for text in asked), asked  # then the plan
    assert shown and shown[-1][0] == "information", shown
    state = admin_client.team_state()
    assert state is not None and bob_id in state.members

    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: (admin.keypair.fingerprint, True))
    team_log_actions.confirm_founder_dialog(None, bob, lambda: bob_client)
    assert shown[-1][0] == "information", shown
    assert bob_client.team_log_trusted(bob_client.team_state())
