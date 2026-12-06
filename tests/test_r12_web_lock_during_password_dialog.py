"""Review 12 of d70aba5 (web): a lock while the password dialog is open.

The dialog that confirms taking a restored server's state (R11-P0-4) waits
for the user inside the sync lock. A lock (the button or the inactivity
timer) ended the session but never answered the dialog: the pull stayed
under the sync lock for good, and every later sync of the tab, after a new
sign-in too, waited behind it. The tab froze until a reload. The dialog of
the import after a password change (R12-N4) went on after the lock into
the next session's state.

Now a lock answers an open dialog as cancelled; the pull it belonged to
ends without taking anything and the next session syncs.
"""

from __future__ import annotations

import copy

from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r11_web_rollback_one_reply import _names, _save, _setup
from tests.test_r12_n4_web_import_after_password_change import (
    _change_password_on_the_desktop,
    _saved_file,
)
from tests.test_integration_client_server import NEW_PASSWORD, _client, _vault
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab

from sezam import cli


def test_a_lock_during_the_takeover_dialog_does_not_freeze_the_tab(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        backup = copy.deepcopy(db._storage)
        assert _save(tab, folder, "lost")["error"] is None
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))

        locked = tab.do("refresh", confirm=True, lock_in_dialog=True)
        assert "never settled" not in (locked["error"] or ""), locked
        assert not locked["view"]["unlocked"] and not locked["downloads"], locked

        # The next sign-in's pull is not stuck behind the dialog's: it asks again.
        taken = tab.do("login", username="admin", password=PASSWORD, confirm=True)
        assert taken["error"] is None, (taken["error"], locked["error"])
        assert taken["confirms"] and len(taken["downloads"]) == 1, taken
        assert _names(taken["view"]) == {"db01"}, taken
    finally:
        tab.kill()


def test_a_cancelled_password_dialog_takes_nothing(server, tmp_path):  # noqa: F811
    """Review 12 mutant M5: a cancelled dialog taken as confirmed survived."""
    url, db = server
    _laptop, folder, tab = _setup(url, tmp_path)
    try:
        backup = copy.deepcopy(db._storage)
        assert _save(tab, folder, "lost")["error"] is None
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))

        cancelled = tab.do("refresh", confirm=True, cancel_password=True)
        assert "sync.rollback_cancelled" in (cancelled["error"] or ""), cancelled
        assert cancelled["confirms"] and not cancelled["downloads"], cancelled
        assert "lost" in _names(cancelled["view"]), cancelled
    finally:
        tab.kill()


def test_a_lock_during_the_import_dialog_queues_nothing(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    _f, text = _saved_file(url, db, tmp_path)
    _change_password_on_the_desktop(laptop, url)

    tab = WebTab(url, tmp_path / "import.log")
    try:
        assert tab.do("login", username="admin", password=NEW_PASSWORD)["error"] is None
        imported = tab.do("import_unsent", text=text, confirm=True, lock_in_dialog=True)
        assert "never settled" not in (imported["error"] or ""), imported
        assert "threw" not in (imported["error"] or ""), imported
        assert not imported["view"]["unlocked"] and not imported["view"]["dirty"], imported
        back = tab.do("login", username="admin", password=NEW_PASSWORD)
        assert back["error"] is None and not back["view"]["dirty"], back
    finally:
        tab.kill()
    _client(laptop, url).pull()
    laptop.lock()
