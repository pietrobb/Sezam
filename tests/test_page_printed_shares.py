"""The page's printed shares: set up in one request, used in one request.

docs/ROOT_CAUSE_PLAN.md step 3.1: the blob the shares open and the team log's
word for it go together, and a new password set with the shares carries their
wrap of its KEK. Cut at every step, the account opens with the password the
server has, and the shares the user holds go on working.
"""

from __future__ import annotations

import json
import urllib.request

import pytest

from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_page_password_change import (  # noqa: F401  (fixture)
    CHANGE,
    DEAD,
    SECRETS,
    account,
    opened,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_team_log_desktop import _found_with_bob, team  # noqa: F401  (fixture)
from tests.web_tab import WebTab

NEW = "Set-With-The-Shares-2026!"
SETUP = {"threshold": 2, "total_shares": 3, "password": PASSWORD}


def _status(account) -> dict:
    with urllib.request.urlopen(account.url + "/api/org-recovery/status") as resp:
        return json.loads(resp.read())


def _set_up(account, tab, **step) -> list[str]:
    result = tab.do("org_recovery_setup", **SETUP, **step)
    assert result["error"] is None and len(result["shares"]) == 3, result
    return result["shares"]


def _recover(account, shares, password, *, fresh=True, **step) -> dict:
    """The shares on the sign-in screen, in a new browser or this one's next tab."""
    # The server takes five recoveries in an hour; a test makes more.
    account.db._storage["org_recovery_rate_limits"] = []
    tab = account.tab(None, fresh=fresh)
    result = tab.do("org_recovery", shares=shares[:2], total_shares=3, password=password, **step)
    if not fresh and not result.get("died"):
        account.idb = tab.close()
    return result


def test_the_blob_and_its_log_records_are_one_request(team, tmp_path):  # noqa: F811
    _db, admin, client, bob, _bob_client = team
    _found_with_bob(client, bob)
    tab = WebTab(client._server_url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        result = tab.do("org_recovery_setup", **SETUP)
        assert result["error"] is None and len(result["shares"]) == 3, result
        posted = [c["path"] for c in result["calls"] if c["method"] == "POST"]
        assert posted == ["/api/sync"], result["calls"]
        refused = tab.do("org_recovery_setup", **SETUP, confirm=True,
                         fail={**CHANGE, "mode": "status", "status": 400, "detail": "the log says no"})
        assert "the log says no" in refused["error"] and refused["shares"] == result["shares"], refused
    finally:
        tab.kill()
    client.pull()
    state, me = client.team_state(), admin.db.get_meta("user_id")
    with urllib.request.urlopen(client._server_url + "/api/org-recovery/blob") as resp:
        blob = json.loads(resp.read())
    assert state.org_recovery_wrap[me]["wrapped_kek"] == blob["wrapped_kek"]


def test_shares_show_only_when_the_server_has_them(account):
    tab = account.tab()
    first = _set_up(account, tab)
    for fail, error in [
        ({**CHANGE, "mode": "status", "status": 409, "detail": "no", "always": True}, "key_change.not_done"),
        ({**CHANGE, "mode": "before", "always": True}, "recovery.setup_not_confirmed"),
        ({"method": "GET", "path": "/api/sync", "mode": "before", "always": True}, "key_change.offline"),
    ]:
        result = tab.do("org_recovery_setup", **SETUP, confirm=True, fail=fail)
        assert error in result["error"] and result["shares"] == first, result
    # None of them landed: the ones handed out before still work.
    assert _recover(account, first, NEW)["error"] is None
    account.idb = None
    account.only(NEW, PASSWORD)


@pytest.mark.parametrize("always", [False, True])
def test_a_lost_reply_of_the_setup_is_found_out(account, always):
    """The page asks for the blob: it is its own, so the shares are shown and work."""
    tab = account.tab()
    shares = _set_up(account, tab, fail={**CHANGE, "mode": "after", "always": always})
    assert _recover(account, shares, NEW)["error"] is None


def test_the_same_shares_work_after_every_recovery(account):
    tab = account.tab()
    shares = _set_up(account, tab)
    account.idb = tab.close()
    result = _recover(account, shares, NEW, fresh=False)
    assert result["error"] is None and opened(result) == SECRETS, result
    assert not _status(account)["stale"] and account.epoch() == 1
    account.only(NEW, PASSWORD)
    again = _recover(account, shares, "Set-Once-More-2026!")
    assert again["error"] is None and opened(again) == SECRETS, again
    account.only("Set-Once-More-2026!", NEW)


@pytest.mark.parametrize("cut", ["reply", "all"])
def test_a_recovery_whose_answer_is_lost(account, cut):
    tab = account.tab()
    shares = _set_up(account, tab)
    account.idb = tab.close()
    result = _recover(account, shares, NEW, fresh=False,
                      fail={**CHANGE, "mode": "after", "then": DEAD if cut == "all" else None})
    assert account.epoch() == 1
    if cut == "reply":
        assert result["error"] is None and result["view"]["unlocked"], result
    else:
        assert result["error"] == "recovery.not_confirmed" and not result["view"]["unlocked"], result
    account.only(NEW, PASSWORD, confirm=True, old_password=PASSWORD)
    assert _recover(account, shares, "Set-Once-More-2026!")["error"] is None


def test_the_browser_killed_before_every_write_of_a_recovery(account):
    """At each cut the password the server has signs in, and the shares work again."""
    tab = account.tab()
    shares = _set_up(account, tab)
    account.idb = tab.close()
    current, landed, cuts = PASSWORD, set(), 0
    while True:
        new = f"Cut-Number-{cuts:02d}-2026!"
        result = _recover(account, shares, new, fresh=False, die_at=cuts)
        if not result.get("died"):
            break
        account.idb = result["idb"]
        taken = account.server_takes(new)
        landed.add(taken)
        account.only(*((new, current) if taken else (current, new)), confirm=True, old_password=current)
        current, cuts = (new if taken else current), cuts + 1
    assert result["error"] is None and landed == {False, True} and cuts >= 3, (result["error"], landed, cuts)
    account.only(new, current)


def test_unsent_work_of_this_browser_survives_a_forgotten_password(account):
    """A folder made offline (its own new key under the old KEK) and an entry
    in it: after the recovery they go out, though nobody knows the old password."""
    tab = account.tab()
    shares = _set_up(account, tab)
    down = {**CHANGE, "mode": "before", "always": True}
    tab.do("save_object", mode="folder", name="Offline", parent="ROOT", fail=down)
    held = tab.do("refresh")["view"]
    folder = next(n["id"] for n in held["nodes"] if n["name"] == "Offline")
    held = tab.do("save_object", mode="entry", name="inside", parent=folder, fail=down,
                  fields=[{"key": "password", "value": "written offline"}])["view"]
    assert len(held["dirty"]) == 3, held  # the folder, its key, the entry
    account.idb = tab.close()
    result = _recover(account, shares, NEW, fresh=False)
    assert result["error"] is None and result["view"]["set_aside"] == [], result
    tab = account.tab(NEW)
    assert tab.do("retry")["error"] is None
    assert tab.do("view")["view"]["dirty"] == []
    assert opened(account.tab(NEW, fresh=True).do("view")) == {**SECRETS, "inside": "written offline"}


def test_a_password_change_says_that_the_shares_are_old(account):
    """Until now the page refused it for an account with printed shares."""
    tab = account.tab()
    _set_up(account, tab)
    result = tab.do("change_password", password=PASSWORD, new_password=NEW)
    assert result["error"] is None and "key_change.print_shares" in result["alerts"], result
    assert _status(account)["stale"] is True
    fresh = tab.do("org_recovery_setup", threshold=2, total_shares=3, password=NEW, confirm=True)
    assert fresh["error"] is None and not _status(account)["stale"], fresh
    assert _recover(account, fresh["shares"], "Set-Once-More-2026!")["error"] is None


def test_who_is_no_admin_any_more_still_gets_in_with_the_shares(account):
    """The organisation's blob is not his to renew: his new password goes without it."""
    tab = account.tab()
    shares = _set_up(account, tab)
    account.idb = tab.close()
    account.row()["is_admin"] = 0
    result = _recover(account, shares, NEW, fresh=False)
    assert result["error"] is None and opened(result) == SECRETS, result
    account.only(NEW, PASSWORD)


@pytest.mark.parametrize("landed", [False, True])
def test_a_change_an_older_page_left_half_done(account, landed):
    """Its journal: the server's salt says whether it happened. Nothing waits
    for it, and a password that never became one is explained."""
    tab = account.tab()
    account.idb = tab.close()
    salt = bytes(account.row()["argon2_salt"]).hex() if landed else "ab" * 16
    account.idb["keys"].append({"id": "pending_kek_rotation:admin", "__json": json.dumps({
        "id": "pending_kek_rotation:admin", "journal": {"username": "admin", "argon2_salt": salt}})})
    tab = account.tab(None)
    wrong = tab.do("login", username="admin", password=NEW)
    assert wrong["error"] == ("error.wrong_password" if landed else "key_change.old_unfinished"), wrong
    right = tab.do("login", username="admin", password=PASSWORD)
    assert right["error"] is None and opened(right) == SECRETS, right
    account.idb = tab.close()
    assert not [r for r in account.idb["keys"] if r["id"].startswith("pending_kek_rotation:")]
