"""Probe: the sa0 race with the web as the writer (not a committed test)."""
from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


def test_probe(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    sub = laptop.create_node("Sub", team)
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "write", confirm_fingerprint=lambda _fp: True)
    moved = laptop.create_node("Moved", team)
    desk.push()
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        laptop.move_node(moved, sub)  # not sent yet
        saved = tab.do("save_object", mode="entry", name="from the web", parent=moved,
                       fields=[{"key": "password", "value": "w"}])
        assert saved["error"] is None, saved
        desk.pull()
        desk.push()
        for _ in range(3):
            r = tab.do("refresh"); print("WEB refresh", r["error"], r["view"]["dirty"], [e["name"] for e in r["view"]["entries"]])
            r = tab.do("retry"); print("WEB retry", r["error"])
            desk.pull(); desk.push()
        print("LAPTOP sees", [e["name"] for e in laptop.list_entries(moved)])
        fresh = _vault(tmp_path / "fresh", "admin")
        cli._server_connect_flow(url, fresh, PASSWORD)
        _client(fresh, url).pull()
        print("FRESH sees", [e["name"] for e in fresh.list_entries(moved)])
        fresh.lock()
    finally:
        tab.kill()
    laptop.lock()
