"""Review c02cc47 R17-R9c (review 9), web: keys a pull lets go of are wiped.

A pull wiped only the team keys a refused log withdrew. Every other key it
dropped stayed in memory unwiped: a full pull (Use the server's version, a
410, the team log served again) opened every key again into new buffers and
left the old ones, and so did a pull that no longer held a key at all. The
page now wipes each buffer it held before the pull and does not hold after,
as the lock already does for all of them.
"""

from __future__ import annotations

from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_review14_web_queue_m7 import _ok, _setup
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def test_a_full_pull_wipes_the_keys_it_opened_again(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, _folder, _entry, _other = _setup(url, tmp_path)
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        _ok(tab.do("login", username="admin", password=PASSWORD))
        tab.do("keys_mark")
        _ok(tab.do("use_server"))  # a full pull with nothing in conflict
        assert tab.do("keys_left")["error"] is None
        tab.do("keys_mark")
        _ok(tab.do("refresh"))  # a delta pull keeps its buffers
        assert tab.do("keys_left")["error"] is None
    finally:
        tab.kill()
    laptop.lock()
