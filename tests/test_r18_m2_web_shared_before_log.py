"""R18-M2 (review f474fc4, web): an organisation an older server made, before
its team log is founded.

The page keeps another account's folders out of view while it holds no log
(S6.4: their writes count only through it), so a member's shared folders
simply were not there. The admin, whom the server takes as the admin only
once the log exists, was not told either. The page now says it to both, with
the way out: the admin founds the log on the desktop, the member confirms the
founder here and syncs. The folder itself stays held back until then, as on
the desktop (dek.SHARED_BEFORE_TEAM_LOG).
"""

from __future__ import annotations

from tests.legacy_org import before_s6, legacy_grant  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_review_web import ROOT, pytestmark  # noqa: F401
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops
from tests.web_tab import WebTab


def _login(url, tmp_path, user):
    tab = WebTab(url, tmp_path / f"{user}.log")
    try:
        out = tab.do("login", username=user, password=PASSWORD)
        assert out["error"] is None, out
        return out["view"]
    finally:
        tab.kill()


def test_member_and_admin_are_told_their_folders_wait_for_the_team_log(
    before_s6, team, server, tmp_path, monkeypatch  # noqa: F811
):
    url, _db = server
    _db, admin, admin_client, bob, bob_client = team
    ops = _ops(admin)
    admin.create_entry(ops, "db", [{"key": "password", "value": "s3cret", "sensitive": True}])
    admin_client.push()
    legacy_grant(admin, admin_client, bob.db.get_meta("user_id"), ops, "read")
    monkeypatch.undo()  # the server is upgraded

    member = _login(url, tmp_path, "bob")
    assert ops not in {n["id"] for n in member["nodes"]}  # held back until the log, as on the desktop
    assert member["noTeamLog"] == ['team.no_log_held {"count":1}'], member["noTeamLog"]

    shown = _login(url, tmp_path, "admin")
    assert ops in {n["id"] for n in shown["nodes"]}
    assert shown["noTeamLog"] == ["team.no_log_admin"], shown["noTeamLog"]


def test_the_way_out_the_web_names_works(
    before_s6, team, server, tmp_path, monkeypatch  # noqa: F811
):
    """What the banner says, done: the admin starts the log on the desktop
    (Team → Start Team Log runs found_team_log), the member confirms the
    founder in this browser and syncs; the folder is there, no banner left."""
    from sezam.vault.team_migration import found_team_log

    url, _db = server
    _db, admin, admin_client, bob, bob_client = team
    ops = _ops(admin)
    admin.create_entry(ops, "db", [{"key": "password", "value": "s3cret", "sensitive": True}])
    admin_client.push()
    legacy_grant(admin, admin_client, bob.db.get_meta("user_id"), ops, "read")
    monkeypatch.undo()  # the server is upgraded

    bob_fp = bob.keypair.fingerprint
    found_team_log(admin, admin_client, lambda _user, fp: fp == bob_fp, confirm_plan=lambda _plan: True)
    assert _login(url, tmp_path, "admin")["noTeamLog"] == []

    tab = WebTab(url, tmp_path / "bob-after.log")
    try:
        assert tab.do("login", username="bob", password=PASSWORD)["error"] is None
        assert tab.do("founder", open=True, fingerprint=admin.keypair.fingerprint)["error"] is None
        out = tab.do("refresh")
        assert out["error"] is None, out
        assert ops in {n["id"] for n in out["view"]["nodes"]}
        assert [e["password"] for e in out["view"]["entries"] if e["parent_ref"] == ops] == ["s3cret"]
        assert out["view"]["noTeamLog"] == []
    finally:
        tab.kill()


def test_the_texts_name_the_way_out_and_not_the_invitation():
    i18n = (ROOT / "web" / "static" / "js" / "i18n.js").read_text(encoding="utf-8")
    for key in ("team.no_log_admin", "team.no_log_held", "team.log_required"):
        texts = [line for line in i18n.splitlines() if f"'{key}':" in line]
        assert len(texts) == 2, (key, texts)  # sk and en
        for text in texts:
            assert "Start Team Log" in text and "sezam team-log init" in text, text
            assert "Invite" not in text and "PozvaÄ‚â€žĂ„â€¦Ä‚â€žĂ˘â‚¬Ĺľ" not in text, text
    held = [line for line in i18n.splitlines() if "'team.no_log_held':" in line]
    assert all("{count}" in line for line in held)
