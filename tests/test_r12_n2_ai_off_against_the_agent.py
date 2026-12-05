"""Review 12 of d70aba5, N2: an AI agent under the owner's OS user turned
'AI off' back on.

(a) The agent holds the vault lock. Anchoring the 'off' on the sync server
took the lock even only to read the sealed anchor home, so nothing was
anchored; the agent then deleted the marker, wrote back its saved 'on' and
the next broker served the AI without a password.

(b) The agent puts a FIFO, a directory or a symlink where the 'off' marker
goes. 'sezam ai off' wrote the marker first with a blocking open(..., "a"):
it hung or failed before the running brokers were told; a dangling symlink
counted as no marker at all.
"""

from __future__ import annotations

import os
import stat
import threading

import pytest

from sezam.mcp import control
from sezam.vault import ai_access, oplock
from sezam.vault.crud import Vault
from tests.test_integration_client_server import server  # noqa: F401  (fixture)
from tests.test_r17_n3_brake_under_held_lock import _another_program_writes
from tests.test_review14_ai_off_anchored import _anchored_on, _refused
from tests.test_review7_ai_switch_replay_h6 import _write_rows
from tests.test_review13_ai_switch_anchor import _broker, _stop, laptop  # noqa: F401


@pytest.fixture
def told(monkeypatch):
    """The running brokers' inbox: what pull_brake sent them."""
    sent: list[str] = []
    monkeypatch.setattr(control, "send_all", lambda command, *a, **k: sent.append(command) or [])
    monkeypatch.setattr(oplock, "DEFAULT_TIMEOUT", 2.0)
    return sent


def _marker(vault) -> str:
    return ai_access.off_marker(vault.db.path)


def test_ai_off_is_anchored_while_the_agent_holds_the_vault_lock(laptop, told):  # noqa: F811
    saved = _anchored_on(laptop)
    with _another_program_writes(laptop.path):
        result = control.pull_brake(laptop, "cli")
    assert told == ["ai_off"]
    assert result.unanchored is None, result.unanchored
    _write_rows(laptop, saved)  # the agent: marker gone, the sealed 'on' back
    second = _broker(laptop)
    try:
        assert _refused(second) == "ai_disabled"
    finally:
        _stop(second)


def _unblock(path: str) -> None:
    """Open a FIFO at ``path`` from both ends, so a thread stuck opening it
    goes on, and remove it: what runs after (teardown) cannot hang on it."""
    if not os.path.lexists(path) or not stat.S_ISFIFO(os.lstat(path).st_mode):
        return
    for flags in (os.O_RDONLY | os.O_NONBLOCK, os.O_WRONLY | os.O_NONBLOCK):
        try:
            os.close(os.open(path, flags))
        except OSError:
            pass  # O_WRONLY without a reader waiting: ENXIO
    os.unlink(path)


def _within(seconds: float, hung: str, marker: str, call, *args):
    """call(*args) in a thread. A hang fails the test, not the run (the red
    check on the code before stops at a timeout, which is no failure): the
    FIFO at the marker is opened from the other end and removed."""
    box: dict = {}

    def run():
        try:
            box["result"] = call(*args)
        except BaseException as exc:  # noqa: BLE001 - reported by the test
            box["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        _unblock(marker)
        pytest.fail(hung)
    assert "error" not in box, repr(box.get("error"))
    return box["result"]


def _brake_within(vault, seconds: float):
    return _within(seconds, "'ai off' hung on what the agent put at the marker", _marker(vault),
                   control.pull_brake, vault, "cli")


def test_a_directory_at_the_marker_does_not_stop_the_brake(laptop, told):  # noqa: F811
    os.mkdir(_marker(laptop))
    result = _brake_within(laptop, 20)
    assert told == ["ai_off"]
    assert not result.state.enabled
    assert not ai_access.read_state(Vault(laptop.path)).enabled


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_a_fifo_at_the_marker_neither_hangs_the_brake_nor_a_broker(laptop, told):  # noqa: F811
    os.mkfifo(_marker(laptop))
    result = _brake_within(laptop, 20)
    assert told == ["ai_off"]
    assert not result.state.enabled
    off = _within(10, "reading the switch hung on a FIFO", _marker(laptop), ai_access.marked_off, laptop.db.path)
    assert off is True


@pytest.mark.parametrize("planted", ["directory", "fifo"])
def test_ai_on_with_the_password_clears_what_the_agent_planted(tmp_path, planted, told):
    from tests.test_integration_client_server import _vault

    if planted == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are POSIX")
    vault = _vault(tmp_path / "alone", "solo")
    try:
        ai_access.disable(vault, "cli")
        os.unlink(_marker(vault))
        (os.mkdir if planted == "directory" else os.mkfifo)(_marker(vault))
        marker = _marker(vault)
        assert not _within(20, "reading the switch hung on what the agent planted", marker,
                           ai_access.read_state, vault).enabled
        state = _within(20, "'ai on' hung on what the agent put at the marker", marker, ai_access.enable, vault, "cli")
        assert state.enabled and ai_access.read_state(vault).enabled
        assert not os.path.lexists(_marker(vault))
    finally:
        vault.lock()


def _symlink(target: str, link: str) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no symlinks here: {exc}")


def test_a_dangling_symlink_at_the_marker_counts_as_off(laptop, told, tmp_path):  # noqa: F811
    _symlink(str(tmp_path / "gone"), _marker(laptop))
    assert ai_access.marked_off(laptop.db.path)
    result = _brake_within(laptop, 20)
    assert told == ["ai_off"]
    # Not written through the link: the agent would delete the target and
    # leave a link that reads as no marker.
    assert not (tmp_path / "gone").exists()
    assert not result.state.enabled
