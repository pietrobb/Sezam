"""R11-P1-4 (review 11 of de4a8891): voucher lists that do not come lock nothing.

After an identity rotation what the old key signed is applied only when a
voucher list names it. A 503 on /key-vouchers (alone, or with the team log
down too) failed the whole pull on the web (REJECT for this account's own
folders and items) and on the phone (the fetch threw out of the pull): the
vault did not open. The signer rule of the core holds for lists as for keys:
that signer's objects wait, the team is refused for the pull, and this
account's own objects are never a REJECT; the vault opens and the personal
tree the device holds reads.
"""

from __future__ import annotations

from sezam import cli
from tests.test_integration_client_server import PASSWORD, _vault, server  # noqa: F401
from tests.test_member_key_after_identity_takeover_sm83 import _rotate_identity
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _rotated(url, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    mine = laptop.create_node("Mine")
    laptop.create_entry(mine, "db", [{"key": "password", "value": "before-rotation"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    _rotate_identity(laptop, url)
    user_id = laptop.db.get_meta("user_id")
    laptop.lock()
    return user_id


def test_the_web_opens_with_the_voucher_lists_down(server, tmp_path):  # noqa: F811
    url, _db = server
    user_id = _rotated(url, tmp_path)
    vouchers = f"/api/users/{user_id}/key-vouchers"

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        clean = tab.do("login", username="admin", password=PASSWORD)
        assert clean["error"] is None, clean["error"]
        assert ("GET", vouchers) in {(c["method"], c["path"]) for c in clean["calls"]}, clean["calls"]
        assert any(e["password"] == "before-rotation" for e in clean["view"]["entries"]), clean["view"]
        profile = tab.close()
    finally:
        tab.kill()

    for paths in ([vouchers], [vouchers, "/api/team-log"]):
        tab = WebTab(url, tmp_path / f"down-{len(paths)}.log", idb=profile)
        try:
            login = tab.do("login", username="admin", password=PASSWORD, fail={
                "method": "GET", "paths": paths, "mode": "status", "status": 503, "always": True})
            assert login["failure"]["fired"], paths
            assert login["error"] is None and login["view"]["unlocked"], (paths, login["error"])
            assert login["view"]["teamLogCause"] == "unreachable", (paths, login["view"]["teamLogCause"])
            # What only the retired key signed waits for its list: a tab holds
            # no copies across a reload (the phone reads its own, below).
            assert not any(e["password"] == "before-rotation" for e in login["view"]["entries"]), paths
            again = tab.do("refresh")
            assert again["error"] is None and not again["view"]["teamLogRefused"], (paths, again["error"])
            assert any(e["password"] == "before-rotation" for e in again["view"]["entries"]), paths
            profile = tab.close()
        finally:
            tab.kill()
