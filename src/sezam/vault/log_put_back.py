"""A refused full resync still puts back the team log the server lost.

R13 reseed-authority (triage d13-sae1, "out of scope, for the operator"):
the admin's device B removed member m6 (confirmed: the server's log held
the removal) and then held a re-key that had not gone out. The server lost
its database; the admin's device A, which had not pulled the removal,
reseeded it from its older log. Step 3 of the recovery, 'sezam pull
--full-resync' on B, was refused on the device (the pending re-key) before
it asked the server anything, so B never put back the records the server
had lost - its removal of m6 among them. m6 rejoined the reseeded server as
a member, A (honestly, from its older log) granted m6 a folder, and m6 read
what was written there after B had removed it.

Putting back the lost records is no merge of data (RC1 rule (b) stays): it
uploads the admin-signed records this device holds confirmed, onto a server
log that is a prefix of its copy only (same genesis, same hash at the
server's head; ``_restore_server_team_log``), and the server takes them
through the same rules as any restore. A pull or a push of the device
already does it when it meets the server that went back; the refusal now
does it too, before it names the way out.
"""

from __future__ import annotations

import logging
from contextlib import nullcontext
from typing import Optional

from . import oplock

logger = logging.getLogger(__name__)


def put_back_lost_team_log(client) -> None:
    """Upload the team log records the server lost from this device's copy.

    A server that is unreachable or refuses is logged and left: the caller
    goes on to its refusal, which is what the user has to act on.

    INV-6 (R16-M3, R17-L): a team-log restore holds the vault's sync lock
    for its whole duration, from any caller - the head it reads, the
    restore it posts and the local writes after it (the accepted own log,
    the dropped identity continuation). 'sezam pull --full-resync' calls
    this outside SyncClient's own hold; in SyncClient.full_resync the hold
    is re-entered. A vault busy in another process is a RuntimeError
    (oplock.VaultBusy): logged, and the refusal is reported as before.
    """
    if client.team_state() is None:
        return
    path = getattr(client._db, "path", None)
    try:
        with oplock.exclusive(path) if path is not None else nullcontext():
            head = client._request("GET", f"/api/team-log?since={client._local_head_seq()}", auth=True).get("head")
            client._put_back_lost_team_log(head)
    except (RuntimeError, OSError) as exc:
        logger.warning("Could not put back the team log the server lost before refusing the full resync: %s", exc)


def full_resync_refusal(client) -> Optional[str]:
    """Why the full resync is refused here, or None; a refusal first puts
    back the team log records the server lost (module docstring)."""
    blocker = client.full_resync_blocker()
    if blocker:
        put_back_lost_team_log(client)
    return blocker
