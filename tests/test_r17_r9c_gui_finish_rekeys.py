"""Review 9 E3 (desktop GUI): Finish Re-keys showed only part of what the push
did. The re-keys after an admin handover, a re-key waiting for a password
change or too large to send, the server rollback and the org recovery
warnings went to 'sezam push' only; the GUI said "No member re-key is
waiting." Both now show one report (revocation.push_report)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest


class _Meta:
    def get_meta(self, key):
        return {"user_id": "01THISADMIN000000000000000"}[key]

    def get_meta_json(self, _key):
        return None


RESULT = {
    "accepted": [], "conflicts": [], "rekeyed": {}, "blocked": {}, "too_large": {},
    "handover_rekeyed": {"01FORMERADMIN0000000000000": 2},
    "rekey_waits": {"message": "the re-key waits for the password change to land"},
    "org_recovery_rewrap_pending": True,
}


def test_finish_rekeys_shows_what_sezam_push_shows(monkeypatch):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QMessageBox

    from sezam.gui import team_dialog
    from sezam.vault import revocation

    shown = []
    vault = SimpleNamespace(db=_Meta())
    monkeypatch.setattr(revocation, "push_with_queued_revocations", lambda v, c: dict(RESULT))
    monkeypatch.setattr(team_dialog, "run_in_background", lambda owner, fn, ok, err=None: ok(fn()))
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind, lambda *a, kind=kind: shown.append((kind, a[2])))
    dialog = SimpleNamespace(
        _vault=vault, _get_server_client=lambda: None,
        _settle_conflicts=lambda ids: False, _refresh_users=lambda: None,
    )

    team_dialog.TeamDialog._finish_rekeys(dialog)

    assert len(shown) == 1, shown
    kind, text = shown[0]
    assert kind == "warning"
    for _warning, line in revocation.push_report(vault, RESULT):
        assert line in text, (line, text)
    assert "former admin 01FORMERADMIN0000000000000" in text
    assert "password change to land" in text
