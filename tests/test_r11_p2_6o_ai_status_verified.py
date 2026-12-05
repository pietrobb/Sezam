"""Review 11 part 5.6 (R11-P2-6o, AI A4): `sezam ai status` shows the kill
switch as checked, not as the vault file claims it.

The status line was printed from read_state() before the vault was
unlocked, so its 'on' was never checked against the state MAC: a vault file
whose MAC does not verify showed 'AI access: ON' while every tool call
treats it as off. With the vault unlocked the line now shows the verified
state; locked, an 'on' says it is not verified."""

from __future__ import annotations

import sys
import types

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.crypto.kdf import Argon2Params
from sezam.vault import ai_access
from sezam.vault.crud import Vault
from sezam.vault.db import VaultDB

FAST = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)
PASSWORD = "r11-6o-master-password"


@pytest.fixture
def env(tmp_path, monkeypatch):
    stored: dict = {}
    monkeypatch.setitem(
        sys.modules,
        "keyring",
        types.SimpleNamespace(
            set_password=lambda s, a, p: stored.update({(s, a): p}),
            get_password=lambda s, a: stored.get((s, a)),
            delete_password=lambda s, a: stored.pop((s, a), None),
        ),
    )
    monkeypatch.setenv("SEZAM_VAULT", str(tmp_path))
    monkeypatch.setattr(cli, "_attempt_tracker_path", lambda: tmp_path / "attempts.json")
    Vault.create(tmp_path, PASSWORD, FAST).lock()
    db = VaultDB(tmp_path / "sezam.db", hold_in_use=False)
    db.open()
    try:
        assert db.get_meta(ai_access.ENABLED_KEY) == "1"
        db.set_meta(ai_access.STATE_MAC_KEY, "00" * 32)
    finally:
        db.close()
    return tmp_path


def _status(*, input=None) -> str:
    result = CliRunner().invoke(cli.main, ["ai", "status"], input=input)
    assert result.exit_code == 0, result.output
    return result.output


def test_status_with_the_vault_unlocked_shows_the_checked_state(env):
    assert CliRunner().invoke(cli.main, ["unlock"], input=PASSWORD + "\n").exit_code == 0

    out = _status()

    assert "AI access: OFF (epoch 0)" in out
    assert "AI access: ON" not in out


def test_status_with_the_vault_locked_says_on_is_not_checked(env):
    out = _status(input="")

    assert "AI access: ON (epoch 0, not verified: vault locked)" in out
