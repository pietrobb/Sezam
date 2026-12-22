"""web-p7 review 4 B1 (OPERATOR RULE, real server): the page's pull judges
every refused copy, however deep the forged chain.

The team and the forged chain of tests/test_r13_desktop_forged_deep_chain.py
(n = 64): Carol, with the server, re-signs 64 folders the admin holds as a
chain into Ops and Sub below its end. Each pass of the pull refuses only the
topmost fresh refusal; cut off after 64 passes, Sub was never judged and its
forged copy stayed in state.syncObjects: Sub's write key was Ops's, and the
admin's edit of x (Keep my changes after Retry; a lying server takes it with
no click) went out under Ops's key, read with Bob's own Ops key. Now the pull
judges until no fresh refusal is left: Sub stays in Fin, the edit and a new
item in Sub end saved under Fin's key, Alice reads them and Bob does not.
"""

from __future__ import annotations

from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_forged_deep_chain import _chain_team, _forge_chain, _saved_in_fin
from tests.test_r13_web_refused_copies_apart import _parent_shown
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

CHAIN = 64


def _kept_after_retry(tab, oid):
    retried = tab.do("retry")
    assert retried["view"]["conflicts"] == [oid] and retried["keep_offered"], retried
    kept = tab.do("keep_mine", confirm=True)
    assert kept["error"] is None and not kept["view"]["dirty"] and not kept["view"]["conflicts"], kept
    again = tab.do("retry")
    assert again["error"] is None and not again["view"]["dirty"], again
    return again


def test_the_online_edit_below_a_chain_of_64_refused_folders_ends_saved_in_fin(server, tmp_path):  # noqa: F811
    """Red on 8ccb9f3: after Keep, x v3 (the admin's) was sealed under Ops's
    key and Bob's own Ops key opened 'web-edit'."""
    url, db = server
    t = _chain_team(url, tmp_path, CHAIN)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_chain(db, t)
        for _ in range(2):  # and the next pull launders nothing
            pulled = tab.do("refresh")
            assert pulled["error"] is None and _parent_shown(pulled["view"], t["sub"]) == t["fin"], pulled
        saved = tab.do("save_object", mode="entry", id=t["x"], fields=[{"key": "password", "value": "web-edit"}])
        assert saved["view"]["dirty"] == [t["x"]], saved
        done = _kept_after_retry(tab, t["x"])
        assert _parent_shown(done["view"], t["sub"]) == t["fin"]
    finally:
        tab.kill()
    _saved_in_fin(db, t, url, t["x"], "web-edit")


def test_a_new_item_below_a_chain_of_64_refused_folders_ends_saved_in_fin(server, tmp_path):  # noqa: F811
    """Red on 8ccb9f3: the new item was sealed under Ops's key."""
    url, db = server
    t = _chain_team(url, tmp_path, CHAIN)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        _forge_chain(db, t)
        assert tab.do("refresh")["error"] is None
        made = tab.do("save_object", mode="entry", name="n", parent=t["sub"],
                      fields=[{"key": "password", "value": "new"}])
        [new] = made["view"]["dirty"]
        _kept_after_retry(tab, new)
    finally:
        tab.kill()
    _saved_in_fin(db, t, url, new, "new")
