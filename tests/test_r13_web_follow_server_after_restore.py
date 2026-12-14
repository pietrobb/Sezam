"""Review 2 of d14-tl: the page of a member of a third account that pulled
the admin's team records a server restore lost, after a hand-over for good.

The admin's laptop handed the role to Dave; Carol's page pulled those two
records; the server was then restored from a backup without them, and the
admin's other device, which never saw them, handed the role to Bob on the
restored log, for good. Carol's page refused the server's log: a lost change
of another account "follows once its author makes that change again", which
the author never does here. On 9bf5bc4 the page had no way out at all: the
refused pull dropped its copy of the log, every later pull (and every page
after a reload) refused "differs at record N", and the desktop's
'sezam team-log follow-server' had no counterpart on the page (x1).

Now the page keeps the copy the refused fork was held to (its encrypted team
ledger), names the way out with the admins at the server's head, and Team
trust's "Follow the server's team log" gives up those lost records of other
accounts once the user typed the fingerprint the head admin's own device
shows. The author's fingerprint gives nothing up.
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

WAY_OUT = "\"Follow the server's team log\" in Team trust"


def test_the_member_page_follows_once_its_user_gives_the_lost_records_up(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    bob, bob_vault = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    bob_fingerprint = bob_vault.keypair.fingerprint
    bob_vault.lock()
    _logged_member(url, tmp_path, laptop, "carol")
    dave = _logged_member(url, tmp_path, laptop, "dave")
    second = _vault(tmp_path / "second", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    backup = copy.deepcopy(db._storage)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="carol", password=PASSWORD)["error"] is None
        # The laptop hands the role to Dave; Carol's page pulls it.
        hand_over_admin(laptop, _client(laptop, url), dave, lambda _fp: True)
        assert tab.do("refresh")["error"] is None
        # The operator restores the server; the admin's other device hands
        # the role to Bob on the restored log, for good.
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        desk = _client(second, url)
        desk.pull()
        hand_over_admin(second, desk, bob, lambda _fp: True)

        refused = tab.do("refresh")
        assert refused["view"]["teamLogRefused"], refused
        message = "; ".join(refused["alerts"])
        assert "record 4 this device saw is not on the server's side" in message, message
        assert f"{bob} ({bob_fingerprint})" in message, message
        assert "the one that admin's own device shows" in message and WAY_OUT in message, message

        # The author's fingerprint (no admin at the head) gives nothing up.
        wrong = tab.do("follow_server", fingerprint=laptop.keypair.fingerprint)
        assert wrong["data"]["offered"] and bob_fingerprint in wrong["data"]["admins"], wrong
        assert "team.follow_server_mismatch" in (wrong["error"] or ""), wrong  # the tab shows i18n keys
        assert wrong["view"]["teamLogRefused"], wrong

        # A reload: the page holds no session copy, the way out stays.
        idb = tab.close()
        tab = WebTab(url, tmp_path / "tab2.log", idb=idb)
        again = tab.do("login", username="carol", password=PASSWORD)
        assert again["view"]["teamLogRefused"], again
        assert WAY_OUT in "; ".join(again["alerts"]), again["alerts"]

        followed = tab.do("follow_server", fingerprint=bob_fingerprint.upper())
        assert followed["error"] is None, followed["error"]
        assert not followed["view"]["teamLogRefused"], followed
        # Synced: the next pull follows the server's log as any other.
        after = tab.do("refresh")
        assert after["error"] is None and not after["view"]["teamLogRefused"], after
        assert not after["alerts"], after["alerts"]
    finally:
        tab.kill()
    laptop.lock()
    second.lock()
