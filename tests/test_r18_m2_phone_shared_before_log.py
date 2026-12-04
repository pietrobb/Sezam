"""R18-M2 (review f474fc4, phone): an organisation an older server made, before
its team log is founded.

The phone kept another account's folders out of view while it holds no log
(S6.4) and said nothing, so a member's shared folders simply were not there;
the admin was not told that the server takes nobody as the admin until the
log exists. The phone now gives both a notice with the way out (Settings).
The folder itself stays held back until then, as on the desktop and the web.
Runs mobile/test/r18_m2_phone_shared_before_log_test.dart (flutter).
"""

from __future__ import annotations

from tests.legacy_org import before_s6, legacy_grant  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)
from tests.test_team_log_desktop_changes import _ops

PHONE_TEST = "test/r18_m2_phone_shared_before_log_test.dart"


def test_member_and_admin_phone_are_told_their_folders_wait_for_the_team_log(
    before_s6, team, server, tmp_path, monkeypatch  # noqa: F811
):
    from tests.test_cross_client_password_change import _phone

    url, _db = server
    _db, admin, admin_client, bob, _bob_client = team
    ops = _ops(admin)
    admin.create_entry(ops, "db", [{"key": "password", "value": "s3cret", "sensitive": True}])
    admin_client.push()
    legacy_grant(admin, admin_client, bob.db.get_meta("user_id"), ops, "read")
    monkeypatch.undo()  # the server is upgraded

    _phone(url, tmp_path / "bob", {
        "username": "bob", "password": PASSWORD, "ops": ops, "sees_ops": False,
        "notice": ["(1)"],
    }, {}, PHONE_TEST)
    _phone(url, tmp_path / "admin", {
        "username": "admin", "password": PASSWORD, "ops": ops, "sees_ops": True,
        "notice": ["admin"],
    }, {}, PHONE_TEST)


def test_the_way_out_the_phone_names_works(
    before_s6, team, server, tmp_path, monkeypatch  # noqa: F811
):
    """What the notice says, done: the admin starts the log on the desktop
    (found_team_log), the member confirms the founder on the phone
    (Settings → Dôvera tímu) and syncs; the folder is there, no notice left."""
    from sezam.vault.team_migration import found_team_log
    from tests.test_cross_client_password_change import _phone

    url, _db = server
    _db, admin, admin_client, bob, _bob_client = team
    ops = _ops(admin)
    admin.create_entry(ops, "db", [{"key": "password", "value": "s3cret", "sensitive": True}])
    admin_client.push()
    legacy_grant(admin, admin_client, bob.db.get_meta("user_id"), ops, "read")
    monkeypatch.undo()  # the server is upgraded

    bob_fp = bob.keypair.fingerprint
    found_team_log(admin, admin_client, lambda _user, fp: fp == bob_fp, confirm_plan=lambda _plan: True)

    _phone(url, tmp_path / "bob", {
        "username": "bob", "password": PASSWORD, "ops": ops,
        "fingerprint": admin.keypair.fingerprint,
    }, {}, PHONE_TEST)
