"""Review 9 E3 (desktop GUI): Lock (button, Ctrl+L, tray) and Quit ignored a
running background server call (a member re-key) and zeroed the keys under
it, as the autolock did before review 526419e S7. They wait for it now."""

from __future__ import annotations

import threading

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QCoreApplication  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from tests.test_review_desktop_gui import qapp, vault, window  # noqa: E402,F401


def _settle(done):
    for _ in range(100):
        QCoreApplication.processEvents()
        if done:
            return
        QTest.qWait(20)


def test_lock_waits_for_a_background_call(window):  # noqa: F811
    from sezam.gui.background import run_in_background

    release, done = threading.Event(), []
    run_in_background(window, lambda: release.wait(5), done.append)
    try:
        window.lock_vault()
        assert window._vault is not None and window._vault.is_unlocked  # not locked under the call
    finally:
        release.set()
    _settle(done)
    assert done
    window.lock_vault()
    assert window._vault is None


def test_quit_waits_for_a_background_call(window, monkeypatch):  # noqa: F811
    from sezam.gui.background import run_in_background

    quits = []
    monkeypatch.setattr(QApplication, "quit", lambda: quits.append(True))
    release, done = threading.Event(), []
    run_in_background(window, lambda: release.wait(5), done.append)
    opened = window._vault
    try:
        window._quit()
        assert quits == [] and opened.is_unlocked
    finally:
        release.set()
    _settle(done)
    window._quit()
    assert quits == [True] and not opened.is_unlocked
