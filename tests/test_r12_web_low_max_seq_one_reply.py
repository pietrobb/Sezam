"""R12 (review 12 of d70aba5), web: one reply with a low max_commit_seq.

R11-P0-4 made one unsigned reply with a lower head or another check_token
ask the server again before the user is asked to take its state. The same
reply with a correct head but max_commit_seq below the checkpoint went past
that gate to the state check, which named it a rollback and asked at once:
whoever controls the server could, with one forged field, get the page's
unsent work set aside the moment the user clicked through.

Now a rollback or mismatch the state check finds in one reply asks the server
again too; only a second reply showing it asks the user.
"""

from __future__ import annotations

import copy

from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_r11_web_rollback_one_reply import OFFLINE, _lie, _names, _save, _setup
from tests.test_review_web import pytestmark  # noqa: F401


def test_one_reply_with_a_low_max_commit_seq_asks_nothing(server, tmp_path):  # noqa: F811
    url, _db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        assert _save(tab, folder, "w1")["error"] is None
        assert _save(tab, folder, "w2", fail=OFFLINE)["view"]["dirty"]
        pulled = tab.do("refresh", confirm=True, fail=_lie(max_commit_seq=0))
        assert pulled["failure"]["fired"], pulled
        assert pulled["error"] is None, pulled
        assert not pulled["confirms"] and not pulled["downloads"], pulled
        assert {"db01", "w1", "w2"} <= _names(pulled["view"]) and pulled["view"]["dirty"]
        sent = tab.do("retry")
        assert sent["error"] is None and not sent["view"]["dirty"], sent
    finally:
        tab.kill()


def test_a_real_rollback_still_asks_after_the_second_reply(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        backup = copy.deepcopy(db._storage)
        assert _save(tab, folder, "lost")["error"] is None
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        taken = tab.do("refresh", confirm=True)
        assert taken["error"] is None, taken
        assert taken["confirms"] and len(taken["downloads"]) == 1, taken
        assert _names(taken["view"]) == {"db01"}, taken
    finally:
        tab.kill()
