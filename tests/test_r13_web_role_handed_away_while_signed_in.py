"""d14-tlb (TeamLogMachine, deep run on 8ae294a): the page of an account that
handed the admin role away while it was signed in.

The page asks the server for its admin user list (the members' keys to check
against their pins) when it signed in as the admin (state.isAdmin, the
server's answer at sign-in). Another device of the account handed the role
to a member; the server's list now answers 403 "Admin required", and every
sync of the page failed on it (the pulled state never rendered, nothing
queued went out) until the user signed in again: "W: retry failed: Admin
required" in the state machine's settle.

INV-1: the log the page holds says who the admin is. When it names another
account, the server's refusal of its admin list is no failure: this account
seals nothing to a member, so no pin is needed now; every key sealed to a
member is checked where it is fetched.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import revocation
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


def test_the_page_syncs_after_another_device_handed_the_role_away(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "read", confirm_fingerprint=lambda _fp: True)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        assert tab.do("refresh")["error"] is None
        hand_over_admin(laptop, desk, member, lambda _fp: True)
        back = tab.do("refresh")
        assert back["error"] is None, back
        # The sync went through: the page holds the log that names the member
        # the admin, and a write the log refuses is refused by the log, not
        # by the server's admin list.
        saved = tab.do("save_object", mode="entry", name="e1", parent=team,
                       fields=[{"key": "password", "value": "e1"}])
        assert "team log gives no write access here" in (saved["error"] or ""), saved
        assert tab.do("refresh")["error"] is None
        # Only the 403 is the admin's list refused: any other refusal of it
        # (a 404 here) still stops the sync.
        other = tab.do("refresh", fail={**ADMIN_LIST_REFUSED, "status": 404, "detail": "Not found"})
        assert other["failure"]["fired"] and "Not found" in (other["error"] or ""), other
    finally:
        tab.kill()
    laptop.lock()


ADMIN_LIST_REFUSED = {"method": "GET", "path": "/api/users", "mode": "status", "status": 403,
                      "detail": "Admin required"}


def test_the_admin_list_refused_while_the_log_names_this_account_still_fails(server, tmp_path):  # noqa: F811
    """INV-3: the server's 403 is no reason to skip the pin checks while the
    log this page holds names this account the admin."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "read", confirm_fingerprint=lambda _fp: True)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        refused = tab.do("refresh", fail=ADMIN_LIST_REFUSED)
        assert refused["failure"]["fired"] and "Admin required" in (refused["error"] or ""), refused
    finally:
        tab.kill()
    laptop.lock()


def test_the_admin_list_refused_without_a_log_still_fails(server, tmp_path):  # noqa: F811
    """The lone admin without a log: no log names another admin, so the
    server's 403 still stops the sync."""
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        refused = tab.do("refresh", fail=ADMIN_LIST_REFUSED)
        assert refused["failure"]["fired"] and "Admin required" in (refused["error"] or ""), refused
    finally:
        tab.kill()
    laptop.lock()
