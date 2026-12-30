"""Review 13 (06c2adf) item 2: the desktop unlock dialog reported a vault of
an older Sezam as "Wrong master password". It names the version instead and
says how to go on; a wrong password stays a wrong password."""

import json
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from sezam.gui import unlock_dialog  # noqa: E402
from sezam.vault.crud import Vault  # noqa: E402
from tests.test_r11_part3_old_vault import FIXTURE  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication(sys.argv)


def _result(path: Path, password: str):
    try:
        vault = Vault(path)
        vault.unlock(password)
        return vault
    except Exception as exc:  # what UnlockWorker emits
        return exc


def test_a_vault_of_an_older_sezam_is_not_a_wrong_password(qapp, tmp_path, monkeypatch):
    path = tmp_path / "laptop"
    shutil.copytree(FIXTURE, path)
    password = json.loads((path / "expected.json").read_text(encoding="utf-8"))["password"]
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _p, title, text: shown.append(f"{title}\n{text}"))
    dialog = unlock_dialog.UnlockDialog(path)
    dialog._on_unlock_result(_result(path, password))
    assert dialog._error_label.text() != "Wrong master password"
    assert "Sezam version" in dialog._error_label.text()
    assert len(shown) == 1 and "older Sezam" in shown[0] and "Upgrading Sezam" in shown[0]
    assert dialog.vault is None


def test_a_wrong_password_is_still_a_wrong_password(qapp, tmp_path, monkeypatch):
    from tests.test_review_desktop_gui import FAST_PARAMS, PASSWORD

    Vault.create(tmp_path, PASSWORD, FAST_PARAMS).lock()
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda _p, title, text: shown.append(title))
    dialog = unlock_dialog.UnlockDialog(tmp_path)
    dialog._on_unlock_result(_result(tmp_path, PASSWORD + "x"))
    assert dialog._error_label.text() == "Wrong master password"
    assert shown == []
