"""The copy a full resync saves, as a way out that finishes in one restore.

R13 d13-sae1 (SecondAdminMachine; triage tri-d13-sae1): RC1 rule (b) saves
this device's whole copy before a full resync takes the server's state, and
'sezam restore PATH' opens it. A copy saved while this device's rollback flag
stood restores as a copy from before a server that went back
(snapshots._forget_server_that_went_back): it syncs from scratch and first
queues again what it sent and the server lost (lost_by_server). A full resync
run without a pull first (step 3 of the recovery the rollback message names,
and what every device but the one that saw the rollback runs after another
device's reseed) saved a copy without the flag. Restored, it only said 'the
server went back' again; the item came back after a second full resync and a
second restore.

The full resync's own reply from 0, asked with this device's anchor, answers
the pull's question (the core's gate, R11-P0-4: one reply that shows a
rollback is asked again, and a wrong push answer is no rollback,
_settle_push_anchor). Only when it shows the server went back is the flag
written into the saved copies. Every copy is not marked: lost_by_server sends
again an own sent copy the server does not hold at all, so a copy saved
against a server that did not go back would, restored, bring back what
another device deleted meanwhile and the server's GC collected.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

ROLLBACK_SHOWN = ("head_behind", "reissued")


def fetch_and_judge(client, anchor: tuple[int, Optional[str]], fetch) -> tuple[dict, Optional[int]]:
    """The full resync's snapshot from 0, and the server head when that reply
    shows the server went back from this device's checkpoint or anchor (else None).

    The same gate as a pull's: a first reply that shows a rollback is fetched
    again (recheck), and an anchor only a push answer named is settled first.
    ``fetch`` is the client's ``_fetch_pull_pages``, named at the call site so
    the full resync still names its own request (tests/test_authority_map.py).
    """
    from .sync_common import REJOINED_META, SERVER_ROLLBACK_META
    from .sync_pull import pull_gate

    last_seq = int(client._db.get_meta("last_known_commit_seq") or "0")
    resp = fetch(0, full_resync=True, check=anchor)
    flagged = client._db.get_meta(SERVER_ROLLBACK_META)
    if flagged is not None:
        # The copy saved before the fetch carries the flag a pull set.
        return resp, None
    if client._db.get_meta(REJOINED_META):
        # R13 i9: the rejoin took this server from 0, so nothing shows any more
        # that it went back; a member's copy, restored, sent nothing again.
        return resp, int(resp.get("head_commit_seq") or 0)

    def judge(reply: dict, recheck: bool) -> str:
        return pull_gate(last_seq, anchor[1], reply, rollback_pending=False, recheck=recheck)

    verdict = judge(resp, False)
    if verdict == "recheck":
        resp = fetch(0, full_resync=True, check=anchor)
        verdict = judge(resp, True)
    _settled, verdict = client._settle_push_anchor(resp, verdict, 0, last_seq)
    client._push_answer_was_wrong = False  # the full resync resets the anchor anyway
    if verdict not in ROLLBACK_SHOWN:
        return resp, None
    head = resp.get("head_commit_seq")
    return resp, head if isinstance(head, int) and not isinstance(head, bool) else 0


def mark_from_before_rollback(paths: list[Path], head: int) -> None:
    """Write the rollback flag into each saved copy: restored, it is a copy
    from before a server that went back (snapshots._forget_server_that_went_back)."""
    from .snapshots import mark_copy_before_rollback

    for path in paths:
        mark_copy_before_rollback(path, head)
