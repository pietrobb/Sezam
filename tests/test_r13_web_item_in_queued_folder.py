"""R13 deep run 48956113530 (sa2): the web takes an item into a folder it made offline.

The page made a folder below a team folder while the server was unreachable
(queued). An item made in that folder was then refused on every try, online
too: 'sealed with another folder's team key'. The write rule walked up from
the item through the folders the server had sent, which the queued folder is
not among, so the item counted as in no team folder while its key is one's.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_r11_web_folder_key_atomic import OFFLINE, _node, _password
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


def test_an_item_goes_into_a_folder_queued_below_a_team_folder(server, tmp_path):  # noqa: F811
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
        offline = tab.do("save_object", mode="folder", name="Sub", parent=team, fail=OFFLINE)
        assert offline["failure"]["fired"] and offline["view"]["dirty"], offline
        shown = tab.do("refresh")["view"]
        sub = _node(shown, "Sub")
        assert sub in shown["dirty"], shown  # still queued: the server has not got it
        saved = tab.do("save_object", mode="entry", name="e1", parent=sub,
                       fields=[{"key": "password", "value": "e1"}])
        # The save sends the item alone; its folder is still queued, so the
        # server does not take it yet and it stays queued with the folder.
        assert "team key" not in (saved["error"] or ""), saved
        assert len(saved["view"]["dirty"]) > len(shown["dirty"]), saved
        assert tab.do("retry")["error"] is None
        back = tab.do("refresh")
        assert back["error"] is None and not back["view"]["dirty"], back
        assert _password(back["view"], "e1") == "e1"
    finally:
        tab.kill()
    desk.pull()
    assert [entry["name"] for entry in laptop.list_entries(sub)] == ["e1"]
    laptop.lock()
