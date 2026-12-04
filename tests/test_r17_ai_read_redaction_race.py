"""Review 10 A4 (R17-R9c, AI broker): a race between reading and redaction.

ssh_session_read takes the output off the channel, then feeds it through the
session's redacting filter. Two reads side by side each took a part of a
secret off the channel and fed it after the other's, so the filter saw
'word' before 'pass' and let both halves out. One read at a time now holds
the session from the channel through the filter.

Red on cd32be4: python -m pytest -q tests/test_r17_ai_read_redaction_race.py
"""

from __future__ import annotations

import threading
import time

from sezam.mcp.redact import RedactingStream, Redactor
from sezam.mcp.ssh import SSHManager, _Session

SECRET = "hunter2-password-xyz"


class _Channel:
    """Hands out queued chunks; the first reader is slow after its recv."""

    closed = False
    exit_status = None

    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self.slow = threading.Event()

    def recv_ready(self) -> bool:
        return bool(self.chunks)

    def recv(self, _n: int) -> bytes:
        return self.chunks.pop(0)

    def recv_stderr_ready(self) -> bool:
        return False

    def exit_status_ready(self) -> bool:
        if threading.current_thread().name == "first" and self.slow.is_set():
            time.sleep(0.3)  # between taking the data and filtering it
        return False

    def close(self) -> None:
        pass


class _Client:
    def close(self) -> None:
        pass


def test_two_reads_side_by_side_never_let_a_secret_out():
    manager = SSHManager()
    channel = _Channel()
    redactor = Redactor([SECRET.encode()])
    now = time.monotonic()
    manager._sessions["S"] = _Session(
        client=_Client(), channel=channel, owner="agent", entry_id="E",
        created_at=now, last_used_at=now, max_lifetime=3600,
        stdout_filter=RedactingStream(redactor), stderr_filter=RedactingStream(redactor),
    )
    half = len(SECRET) // 2
    channel.chunks.append(b"out: " + SECRET[:half].encode())
    channel.slow.set()

    outputs: dict[str, str] = {}

    def read(name: str) -> None:
        outputs[name] = manager.read_session("S", owner="agent")["stdout"]

    first = threading.Thread(target=read, args=("first",), name="first")
    first.start()
    while channel.chunks:
        time.sleep(0.01)
    channel.chunks.append(SECRET[half:].encode() + b" done\n")
    second = threading.Thread(target=read, args=("second",), name="second")
    second.start()
    first.join(5)
    second.join(5)
    channel.slow.clear()
    rest = manager.read_session("S", owner="agent")["stdout"]

    seen = outputs["first"] + outputs["second"] + rest
    assert SECRET[:half] not in seen and SECRET[half:] not in seen, outputs
    assert "[REDACTED] done" in seen
