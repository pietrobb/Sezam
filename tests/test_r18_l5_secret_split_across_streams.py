"""R18-L5 (review f474fc4): a secret split between stdout and stderr.

ssh_execute redacted each stream on its own, so a command printing the start
of a secret to stdout and the rest to stderr returned both halves. Redaction
stays a guard against accidental leaks, not a boundary (TECHNICKA_DOKUMENTACIA
17.6: a secret split over two commands still passes), but one command's two
streams are now read together at their edges.
"""

from __future__ import annotations

import pytest

from sezam.mcp.redact import Redactor
from sezam.mcp.ssh import SSHManager, _fingerprint
from tests.test_ai_s7_redaction import PASSWORD, _entry, srv  # noqa: F401  (fixture)


@pytest.mark.parametrize("cut", [1, 5, len(PASSWORD) - 1])
def test_execute_does_not_return_a_secret_split_between_stdout_and_stderr(srv, cut):  # noqa: F811
    entry = _entry(srv.port, _fingerprint(srv.host_key))
    out = SSHManager().execute(entry, f"split ok {PASSWORD[:cut]}|{PASSWORD[cut:]} done", timeout=10)
    assert out["stdout"] == "ok [REDACTED]"
    assert out["stderr"] == "[REDACTED] done"


@pytest.mark.parametrize("cut", [1, 7])
def test_either_order_is_redacted_and_other_output_is_kept(cut):
    redactor = Redactor.for_entry(_entry(22, "x"))
    # stderr ends with the start of the secret, stdout starts with the rest
    first, second = redactor.redact_split(PASSWORD[cut:].encode() + b" a", b"b " + PASSWORD[:cut].encode())
    assert (first, second) == (b"[REDACTED] a", b"b [REDACTED]")
    assert redactor.redact_split(b"plain out", b"plain err") == (b"plain out", b"plain err")
