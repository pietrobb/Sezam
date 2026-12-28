"""The one clock the numbers of rows and login records are made from (SPEC G6)."""

from __future__ import annotations

import time

EPOCH_2026 = 1_767_225_600  # 1 January 2026, 00:00 UTC


def now_s() -> int:
    """Seconds since 1 January 2026; a clock before that says 0.

    Every answer carries it (main.SecurityHeadersMiddleware, ``Sezam-Time``),
    so that no program has to trust the clock of its own machine. Always asked
    as ``clock.now_s()``: a test sets it here.
    """
    return max(0, int(time.time()) - EPOCH_2026)
