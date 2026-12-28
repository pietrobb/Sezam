"""docs/ROOT_CAUSE_PLAN.md INV-3, review e443cbc goal #428 (F1-S4).

/api/org-recovery/status is unsigned. When it named another recovery key of
this account (configured, created_by, recovery_signing_pk), the desktop took
its own setup for replaced and deleted it with its local recovery key, so the
shares handed out for it stopped opening this vault. A server lying in the
status could destroy a setup. The local key goes only when the team log,
signed by this admin, names a newer one.
"""

from __future__ import annotations

from sezam.vault.key_rotation import org_recovery_signing_key
from tests.key_changes import print_shares
from tests.test_integration_client_server import PASSWORD
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_review11_org_recovery_current import _store
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)


def test_an_unsigned_status_leaves_the_local_recovery_key(team, server):  # noqa: F811
    _, admin, admin_client, bob, _ = team
    _found_with_bob(admin_client, bob)
    admin_client.pull()
    print_shares(admin, PASSWORD)
    desktop_pk = admin.db.get_meta("org_recovery_signing_pk")
    wrap = admin.db.get_meta("org_recovery_wrapped_kek")
    # The status names another key of this account, and nothing signed does.
    web = _store(admin, admin_client, anchor=False, replace=True)
    web_pk = bytes(org_recovery_signing_key(web).verify_key).hex()

    for _ in range(2):
        admin_client.push()
        assert admin.org_recovery_configured()  # before: forgotten
        assert admin.db.get_meta("org_recovery_signing_pk") == desktop_pk
        assert admin.db.get_meta("org_recovery_wrapped_kek") == wrap

    # Once the log names the newer key (signed by this admin), it is taken.
    admin_client.append_team_log([("org.recovery", {"recovery_pk": web_pk})])
    admin_client.push()
    assert admin.db.get_meta("org_recovery_signing_pk") == web_pk
